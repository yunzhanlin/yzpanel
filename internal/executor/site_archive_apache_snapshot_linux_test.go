//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type archiveApacheUnitModel struct {
	active, enabled  bool
	calls            []string
	refuseRestart    bool
	restartFailures  int
	refuseValidation bool
}

func (m *archiveApacheUnitModel) run(ctx context.Context, bin string, args ...string) (string, error) {
	if bin != "/usr/bin/systemctl" || len(args) != 2 || args[1] != "panel-apache" {
		return "", errors.New("unexpected Apache snapshot command")
	}
	m.calls = append(m.calls, args[0])
	switch args[0] {
	case "is-active":
		if m.active {
			return "active", nil
		}
		return "inactive", nil
	case "is-enabled":
		if m.enabled {
			return "enabled", nil
		}
		return "disabled", nil
	case "enable":
		m.enabled = true
	case "disable":
		m.enabled = false
	case "restart":
		if m.refuseRestart || m.restartFailures > 0 {
			if m.restartFailures > 0 {
				m.restartFailures--
			}
			return "", errors.New("actual service restoration unavailable")
		}
		m.active = true
	case "stop":
		m.active = false
	default:
		return "", errors.New("unexpected action")
	}
	return "", nil
}

func apacheArchiveSnapshotFixture(t *testing.T, active, enabled bool) (*siteArchiveTransition, runtimecatalog.Release, *archiveApacheUnitModel) {
	t.Helper()
	return apacheArchiveSnapshotFixtureForRelease(t, active, enabled, runtimecatalog.Apache[0])
}

func apacheArchiveSnapshotFixtureForRelease(t *testing.T, active, enabled bool, r runtimecatalog.Release) (*siteArchiveTransition, runtimecatalog.Release, *archiveApacheUnitModel) {
	t.Helper()
	s, target := archiveFixture(t, nil)
	target.Status = "running"
	target.Settings.WebServer = "apache"
	target.Settings.IndexFiles = []string{"target.html"}
	peer := core.Site{ID: core.ID(), Name: "peer", Slug: "peer-site", Domain: "peer.example.test", Status: "running", Settings: core.DefaultSiteSettings(core.SiteSettings{WebServer: "apache", IndexFiles: []string{"peer.html"}})}
	for _, site := range []core.Site{target, peer} {
		if e := os.MkdirAll(filepath.Join(s.Config.SitesDir, site.ID, "public"), 0755); e != nil {
			t.Fatal(e)
		}
	}
	s.Config.ApacheSiteConfig = filepath.Join(t.TempDir(), "apache", "httpd.conf")
	if e := os.MkdirAll(filepath.Dir(s.Config.ApacheSiteConfig), 0755); e != nil {
		t.Fatal(e)
	}
	content, _, e := renderApacheSitesForRelease(r, []core.Site{peer, target}, s.Config.SitesDir)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(s.Config.ApacheSiteConfig, []byte(content), 0640); e != nil {
		t.Fatal(e)
	}
	m := &archiveApacheUnitModel{active: active, enabled: enabled}
	in := core.ApplyRequest{Operation: "archive", AttemptID: core.ID(), JobID: core.ID(), Site: target, Sites: []core.Site{target, peer}, Enabled: true}
	tr := &siteArchiveTransition{s: s, record: siteArchiveRecord{Request: in}}
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == r.CLI() && len(args) == 3 && args[0] == "-t" && args[1] == "-f" && (args[2] == tr.apacheStageFile() || args[2] == s.Config.ApacheSiteConfig) {
			m.calls = append(m.calls, "validate-candidate")
			if m.refuseValidation {
				return "", errors.New("candidate validation failed")
			}
			return "", nil
		}
		if bin == s.Config.NginxBin && len(args) == 1 && args[0] == "-t" || bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "nginx" {
			return "", nil
		}
		return m.run(ctx, bin, args...)
	}
	var err error
	tr.record.Config, err = os.ReadFile(tr.config())
	if err != nil {
		t.Fatal(err)
	}
	tr.record.ConfigIdentity, err = archiveIdentity(tr.config(), false)
	if err != nil {
		t.Fatal(err)
	}
	tr.record.DirectoryIdentity, err = archiveIdentity(tr.directory(), true)
	if err != nil {
		t.Fatal(err)
	}
	tr.record.Marker, err = os.ReadFile(filepath.Join(tr.directory(), ".panel-site.json"))
	if err != nil {
		t.Fatal(err)
	}
	return tr, r, m
}

func TestApacheArchiveSnapshotSurvivesExchangeAndRestart(t *testing.T) {
	for _, intent := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
		t.Run(strings.Join([]string{boolWord(intent[0]), boolWord(intent[1])}, "/"), func(t *testing.T) {
			tr, r, m := apacheArchiveSnapshotFixture(t, intent[0], intent[1])
			original, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			originalID, _ := archiveIdentity(tr.s.Config.ApacheSiteConfig, false)
			if e := tr.prepareApacheSnapshot(context.Background(), r); e != nil {
				t.Fatal(e)
			}
			candidate := tr.record.Apache.Candidate
			if bytes.Contains(candidate, []byte("ServerName "+tr.record.Request.Site.Domain)) || !bytes.Contains(candidate, []byte("ServerName peer.example.test")) || !bytes.Contains(candidate, []byte("DirectoryIndex peer.html")) {
				t.Fatal("archive candidate changed the peer or retained the target")
			}
			tr.record.SHA = archiveSnapshotHash(tr.record)
			if e := tr.phase("prepared"); e != nil {
				t.Fatal(e)
			}
			if e := tr.phase("publishing"); e != nil {
				t.Fatal(e)
			}
			if e := tr.exchangeApacheSnapshot(true); e != nil {
				t.Fatal(e)
			}
			// The process may stop after exchange but before any later journal
			// write. Resume only from the actual private publishing record.
			records, e := readSiteArchiveTransactions(tr.s.siteArchiveTransactionDir())
			if e != nil || len(records) != 1 || records[0].Phase != "publishing" {
				t.Fatal("private durable journal unavailable", e)
			}
			fresh := &siteArchiveTransition{s: tr.s, record: records[0]}
			m.active, m.enabled = !intent[0], !intent[1]
			if e = fresh.restoreApacheSnapshot(context.Background()); e != nil {
				t.Fatal(e)
			}
			actual, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			actualID, _ := archiveIdentity(tr.s.Config.ApacheSiteConfig, false)
			if !bytes.Equal(actual, original) || actualID != originalID || m.active != intent[0] || m.enabled != intent[1] {
				t.Fatal("original config/inode or service intention lost")
			}
			if e = fresh.restoreApacheSnapshot(context.Background()); e != nil {
				t.Fatal("same recovery was not idempotent", e)
			}
		})
	}
}

func boolWord(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func TestApacheArchiveSnapshotAfterDirectoryMove(t *testing.T) {
	tr, r, _ := apacheArchiveSnapshotFixture(t, true, true)
	if e := tr.prepareApacheSnapshot(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	tr.record.SHA = archiveSnapshotHash(tr.record)
	if e := tr.phase("publishing"); e != nil {
		t.Fatal(e)
	}
	if e := tr.exchangeApacheSnapshot(true); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Dir(tr.archivedDirectory()), 0700); e != nil {
		t.Fatal(e)
	}
	if e := archiveRename(tr.directory(), tr.archivedDirectory()); e != nil {
		t.Fatal(e)
	}
	records, e := readSiteArchiveTransactions(tr.s.siteArchiveTransactionDir())
	if e != nil || len(records) != 1 {
		t.Fatal("durable record unavailable", e)
	}
	fresh := &siteArchiveTransition{s: tr.s, record: records[0]}
	if e := fresh.checkApacheSnapshot(); e != nil {
		t.Fatal("known archived directory prevented source verification", e)
	}
	if e := archiveRename(fresh.archivedDirectory(), fresh.directory()); e != nil {
		t.Fatal(e)
	}
	if e := fresh.restoreApacheSnapshot(context.Background()); e != nil {
		t.Fatal(e)
	}
}

type archiveApacheProcessPaths struct {
	Sites, Conf, State, System, Apache string
}

// Run only as this test's disposable subprocess. The parent really kills it
// after the selected durable boundary; no shared installed service is touched.
func TestApacheArchiveSnapshotProcessHelper(t *testing.T) {
	ready := os.Getenv("PANEL_ARCHIVE_SNAPSHOT_CHILD")
	if ready == "" {
		return
	}
	tr, r, _ := apacheArchiveSnapshotFixture(t, true, true)
	if e := tr.prepareApacheSnapshot(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	tr.record.SHA = archiveSnapshotHash(tr.record)
	if e := tr.phase("prepared"); e != nil {
		t.Fatal(e)
	}
	stage := os.Getenv("PANEL_ARCHIVE_SNAPSHOT_STAGE")
	if stage != "prepared" {
		if e := tr.phase("publishing"); e != nil {
			t.Fatal(e)
		}
		if e := tr.exchangeApacheSnapshot(true); e != nil {
			t.Fatal(e)
		}
	}
	if stage == "directory-moved" {
		if e := os.MkdirAll(filepath.Dir(tr.archivedDirectory()), 0700); e != nil {
			t.Fatal(e)
		}
		if e := archiveRename(tr.directory(), tr.archivedDirectory()); e != nil {
			t.Fatal(e)
		}
	}
	c := tr.s.Config
	b, e := json.Marshal(archiveApacheProcessPaths{c.SitesDir, c.ConfDir, c.StateDir, c.SystemRoot, c.ApacheSiteConfig})
	if e != nil {
		t.Fatal(e)
	}
	if e := atomicWrite(ready, b, 0600); e != nil {
		t.Fatal(e)
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestApacheArchiveSnapshotAfterActualProcessKill(t *testing.T) {
	for _, stage := range []string{"prepared", "exchanged", "directory-moved"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			ready := filepath.Join(dir, "ready.json")
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestApacheArchiveSnapshotProcessHelper$", "-test.timeout", "30s")
			cmd.Env = append(os.Environ(), "TMPDIR="+dir, "PANEL_ARCHIVE_SNAPSHOT_CHILD="+ready, "PANEL_ARCHIVE_SNAPSHOT_STAGE="+stage)
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			waited := false
			defer func() {
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			deadline := time.Now().Add(8 * time.Second)
			for !exists(ready) {
				if time.Now().After(deadline) {
					t.Fatal("child never reached its durable boundary")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if e := cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			e := cmd.Wait()
			waited = true
			var killed *exec.ExitError
			if !errors.As(e, &killed) || !killed.Sys().(syscall.WaitStatus).Signaled() || killed.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("child was not actually killed", e, output.String())
			}
			b, e := os.ReadFile(ready)
			if e != nil {
				t.Fatal(e)
			}
			var p archiveApacheProcessPaths
			if e := json.Unmarshal(b, &p); e != nil {
				t.Fatal(e)
			}
			m := &archiveApacheUnitModel{}
			fresh := New(Config{SitesDir: p.Sites, ConfDir: p.Conf, StateDir: p.State, SystemRoot: p.System, ApacheSiteConfig: p.Apache, Run: m.run})
			records, e := readSiteArchiveTransactions(fresh.siteArchiveTransactionDir())
			if e != nil || len(records) != 1 {
				t.Fatal("killed process journal unreadable", e)
			}
			tr := &siteArchiveTransition{s: fresh, record: records[0]}
			if e := tr.checkApacheSnapshot(); e != nil {
				t.Fatal(e)
			}
			if stage == "directory-moved" {
				if e := archiveRename(tr.archivedDirectory(), tr.directory()); e != nil {
					t.Fatal(e)
				}
			}
			if e := tr.restoreApacheSnapshot(context.Background()); e != nil {
				t.Fatal(e)
			}
			actual, e := archiveIdentity(p.Apache, false)
			if e != nil || actual != tr.record.Apache.OriginalIdentity || !m.active || !m.enabled {
				t.Fatal("killed-process recovery lost original identity or intention", e)
			}
			t.Logf("actual child PID %d killed with SIGKILL; %s journal, exact original inode and modeled service intention recovered", cmd.Process.Pid, stage)
		})
	}
}

func TestApacheArchiveSnapshotRejectsChangedSourcesBeforeAnyOverwrite(t *testing.T) {
	for _, fault := range []string{"global-content", "global-inode", "stage-content", "stage-link", "global-mode", "snapshot-candidate", "snapshot-identity", "peer-settings", "missing-stage", "target-marker", "target-directory", "peer-directory-link"} {
		t.Run(fault, func(t *testing.T) {
			tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
			if e := tr.prepareApacheSnapshot(context.Background(), r); e != nil {
				t.Fatal(e)
			}
			if e := tr.exchangeApacheSnapshot(true); e != nil {
				t.Fatal(e)
			}
			switch fault {
			case "global-content":
				if e := os.WriteFile(tr.s.Config.ApacheSiteConfig, []byte("foreign global config"), 0640); e != nil {
					t.Fatal(e)
				}
			case "global-inode":
				if e := atomicWrite(tr.s.Config.ApacheSiteConfig, tr.record.Apache.Candidate, 0640); e != nil {
					t.Fatal(e)
				}
			case "stage-content":
				if e := os.WriteFile(tr.apacheStageFile(), []byte("foreign staged config"), 0640); e != nil {
					t.Fatal(e)
				}
			case "stage-link":
				if e := os.Remove(tr.apacheStageFile()); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(tr.s.Config.ApacheSiteConfig, tr.apacheStageFile()); e != nil {
					t.Fatal(e)
				}
			case "global-mode":
				if e := os.Chmod(tr.s.Config.ApacheSiteConfig, 0600); e != nil {
					t.Fatal(e)
				}
			case "snapshot-candidate":
				tr.record.Apache.Candidate = []byte("unchecked candidate")
			case "snapshot-identity":
				tr.record.Apache.CandidateIdentity.Inode++
			case "peer-settings":
				tr.record.Request.Sites[1].Settings.IndexFiles = []string{"changed.html"}
			case "missing-stage":
				if e := os.Remove(tr.apacheStageFile()); e != nil {
					t.Fatal(e)
				}
			case "target-marker":
				if e := os.WriteFile(filepath.Join(tr.directory(), ".panel-site.json"), []byte("foreign marker"), 0600); e != nil {
					t.Fatal(e)
				}
			case "target-directory":
				if e := os.Rename(tr.directory(), tr.directory()+".foreign"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(tr.directory(), 0755); e != nil {
					t.Fatal(e)
				}
			case "peer-directory-link":
				p := filepath.Join(tr.s.Config.SitesDir, tr.record.Request.Sites[1].ID, "public")
				if e := os.Rename(p, p+".foreign"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(p+".foreign", p); e != nil {
					t.Fatal(e)
				}
			}
			before, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			beforeID, _ := archiveIdentity(tr.s.Config.ApacheSiteConfig, false)
			calls := len(m.calls)
			if e := tr.restoreApacheSnapshot(context.Background()); e == nil {
				t.Fatal("foreign state accepted")
			}
			after, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			afterID, _ := archiveIdentity(tr.s.Config.ApacheSiteConfig, false)
			if !bytes.Equal(before, after) || beforeID != afterID || len(m.calls) != calls {
				t.Fatal("failed validation wrote shared config or changed the service")
			}
		})
	}
}

func TestApacheArchiveSnapshotRefusesIncompleteOrConflictingPeers(t *testing.T) {
	for _, fault := range []string{"missing-peer", "missing-target", "duplicate-id", "duplicate-domain", "changed-target", "invalid-peer", "unknown-runtime"} {
		t.Run(fault, func(t *testing.T) {
			tr, r, _ := apacheArchiveSnapshotFixture(t, true, true)
			switch fault {
			case "missing-peer":
				tr.record.Request.Sites = tr.record.Request.Sites[:1]
			case "missing-target":
				tr.record.Request.Sites = tr.record.Request.Sites[1:]
			case "duplicate-id":
				tr.record.Request.Sites = append(tr.record.Request.Sites, tr.record.Request.Sites[1])
			case "duplicate-domain":
				tr.record.Request.Sites[1].Domain = tr.record.Request.Site.Domain
			case "changed-target":
				tr.record.Request.Sites[0].Settings.IndexFiles = []string{"foreign.html"}
			case "invalid-peer":
				tr.record.Request.Sites[1].Status = "creating"
			case "unknown-runtime":
				r.URL = "https://unreviewed.invalid/httpd.tar.gz"
			}
			old, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			if e := tr.prepareApacheSnapshot(context.Background(), r); e == nil {
				t.Fatal("invalid frozen source accepted")
			}
			current, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			if !bytes.Equal(old, current) || exists(tr.apacheStageDir()) {
				t.Fatal("preflight failure made a shared or staged write")
			}
		})
	}
}

func TestApacheArchiveSnapshotFailedServiceRecoveryDoesNotClaimRestored(t *testing.T) {
	tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
	if e := tr.prepareApacheSnapshot(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	if e := tr.exchangeApacheSnapshot(true); e != nil {
		t.Fatal(e)
	}
	m.active = false
	m.refuseRestart = true
	if e := tr.restoreApacheSnapshot(context.Background()); e == nil || m.active {
		t.Fatal("unproven service recovery reported success", e)
	}
	if e := tr.checkApacheSnapshot(); e != nil {
		t.Fatal("known files were lost on failed recovery", e)
	}
	m.refuseRestart = false
	if e := tr.restoreApacheSnapshot(context.Background()); e != nil {
		t.Fatal(e)
	}
}

func prepareApacheArchiveFixture(t *testing.T, tr *siteArchiveTransition, r runtimecatalog.Release) {
	t.Helper()
	for _, dir := range []string{filepath.Dir(tr.archivedConfig()), filepath.Dir(tr.archivedDirectory())} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := tr.prepareApacheSnapshot(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	tr.record.SHA = archiveSnapshotHash(tr.record)
	if e := tr.phase("prepared"); e != nil {
		t.Fatal(e)
	}
}

func TestApacheArchiveSnapshotPublicationKeepsPeersAndLastSiteIntent(t *testing.T) {
	for _, scenario := range []string{"running-peer", "last-running", "inactive-peer-enabled", "last-stopped-stale"} {
		t.Run(scenario, func(t *testing.T) {
			tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
			if scenario == "last-running" || scenario == "last-stopped-stale" {
				tr.record.Request.Sites = tr.record.Request.Sites[:1]
			}
			if scenario == "inactive-peer-enabled" || scenario == "last-stopped-stale" {
				m.active = false
				tr.record.Request.Enabled = false
				tr.record.Request.Site.Status = "stopped"
				tr.record.Request.Sites[0].Status = "stopped"
			}
			if scenario != "last-stopped-stale" {
				text, _, e := renderApacheSitesForRelease(r, tr.record.Request.Sites, tr.s.Config.SitesDir)
				if e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(tr.s.Config.ApacheSiteConfig, []byte(text), 0640); e != nil {
					t.Fatal(e)
				}
			}
			prepareApacheArchiveFixture(t, tr, r)
			result, e := tr.publish(context.Background())
			if e != nil || result.Status != "archived" || result.Restored || tr.record.Phase != "committed" {
				t.Fatal("private publication failed", result, e, tr.record.Phase)
			}
			wantActive := scenario == "running-peer"
			wantEnabled := scenario == "running-peer" || scenario == "inactive-peer-enabled"
			if m.active != wantActive || m.enabled != wantEnabled {
				t.Fatal("candidate peer or last-site service intent changed", m)
			}
			if !wantActive && strings.Contains(strings.Join(m.calls, "/"), "restart") {
				t.Fatal("inactive owner was started")
			}
			if e := tr.verifyTarget(context.Background()); e != nil {
				t.Fatal(e)
			}
			items, e := readSiteArchiveManifests(tr.s.siteArchiveManifestDir())
			if e != nil || len(items) != 1 || items[0].SHA != tr.record.SHA || items[0].Apache == nil {
				t.Fatal("long-term Apache evidence missing", e)
			}
			refs, e := siteArchiveRuntimeReferences(tr.s.Config.StateDir, r.ID)
			if e != nil || len(refs) != 1 || refs[0].Kind != "site_archive" || refs[0].ID != tr.record.Request.Site.ID {
				t.Fatal("Apache archive lost its runtime uninstall guard", refs, e)
			}
			fresh, e := New(tr.s.Config).siteArchiveTransaction(tr.record.Request)
			if e != nil || fresh == nil {
				t.Fatal(e)
			}
			result, e = fresh.recover(context.Background())
			if e != nil || result.Status != "archived" || exists(tr.directory()) || exists(tr.config()) {
				t.Fatal("committed reconcile reopened archived site", result, e)
			}
		})
	}
}

func TestApacheArchiveSnapshotPublicationFailureRestoresOriginalFiles(t *testing.T) {
	for _, fault := range []string{"candidate-validation", "restart-partial", "nginx-reload-once"} {
		t.Run(fault, func(t *testing.T) {
			tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
			prepareApacheArchiveFixture(t, tr, r)
			base := tr.s.Config.Run
			switch fault {
			case "candidate-validation":
				m.refuseValidation = true
			case "restart-partial":
				m.restartFailures = 1
			case "nginx-reload-once":
				first := true
				tr.s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
					if first && bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "nginx" {
						first = false
						return "", errors.New("Nginx reload partial failure")
					}
					return base(ctx, bin, args...)
				}
			}
			result, e := tr.publish(context.Background())
			if e == nil || !result.Restored || result.Status != "running" || tr.record.Phase != "restored" || !m.active || !m.enabled {
				t.Fatal("failed publication was not actually compensated", result, e, tr.record.Phase, m)
			}
			id, e := archiveIdentity(tr.s.Config.ApacheSiteConfig, false)
			if e != nil || id != tr.record.Apache.OriginalIdentity {
				t.Fatal("original Apache inode lost", e)
			}
			if e := tr.verifyFiles(false); e != nil {
				t.Fatal(e)
			}
			if items, e := readSiteArchiveManifests(tr.s.siteArchiveManifestDir()); e != nil || len(items) != 0 {
				t.Fatal("failed archive published a long-term success", e)
			}
		})
	}
}

func TestApacheArchiveSnapshotRetainsHistoricalNginxHashes(t *testing.T) {
	if os.Getenv("PANEL_ARCHIVE_LEGACY_ACCEPT") != "1" {
		// Omitting the new field is necessary for all pre-existing snapshots.
		b, e := json.Marshal(siteArchiveRecord{})
		if e != nil || bytes.Contains(b, []byte(`"apache"`)) {
			t.Fatal("legacy serialization changed", string(b), e)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit legacy acceptance needs the isolated Root account")
	}
	items, e := readSiteArchiveManifests("/var/lib/panel-executor/site-archive-manifests")
	if e != nil || len(items) < 1 {
		t.Fatal("no actual old Nginx evidence", e)
	}
	legacy, apache := 0, 0
	for _, v := range items {
		if archiveSnapshotHash(v) != v.SHA {
			t.Fatal("actual retained historical hash changed", v.Request.Site.ID)
		}
		switch v.Request.Site.Settings.WebServer {
		case "nginx":
			if v.Apache != nil {
				t.Fatal("Nginx evidence contains an Apache snapshot", v.Request.Site.ID)
			}
			legacy++
		case "apache":
			if v.Apache == nil {
				t.Fatal("Apache evidence lacks its shared snapshot", v.Request.Site.ID)
			}
			apache++
		default:
			t.Fatal("unknown archived web server", v.Request.Site.ID)
		}
	}
	if legacy == 0 {
		t.Fatal("no actual historical Nginx evidence was verified")
	}
	t.Logf("actual retained pre-Apache-snapshot Nginx manifests verified: %d; current Apache manifests also verified: %d", legacy, apache)
}

func TestApacheArchiveObservesPublishedVhostOrderAndRewrite(t *testing.T) {
	tr, release, _ := apacheArchiveSnapshotFixture(t, true, true)
	target := &tr.record.Request.Sites[0]
	target.Settings.Rewrite = "spa"
	tr.record.Request.Site.Settings.Rewrite = "spa"
	peer := tr.record.Request.Sites[1]
	live, _, err := renderApachePublishedSites(release, []core.Site{peer, *target}, tr.s.Config.SitesDir, apachePublishedRemoteIP(release), websiteRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(tr.s.Config.ApacheSiteConfig, []byte(live), 0640); err != nil {
		t.Fatal(err)
	}
	if err = tr.prepareApacheSnapshot(context.Background(), release); err != nil {
		t.Fatal(err)
	}
	got := tr.record.Apache
	if got.Format != apacheArchivePublishedFormat || !bytes.Equal(got.Original, []byte(live)) ||
		!strings.Contains(string(got.Original), "RewriteRule ^/ /index.html [PT,L,NS]") ||
		!strings.Contains(string(got.Candidate), "ServerName "+peer.Domain) ||
		strings.Contains(string(got.Candidate), "ServerName "+target.Domain) || !tr.validApacheSnapshot() {
		t.Fatal("archive failed to preserve the observed shared Apache configuration")
	}
	got.Original = []byte(strings.Replace(string(got.Original), "Options -Indexes -FollowSymLinks", "Options -Indexes +FollowSymLinks", 1))
	if tr.validApacheSnapshot() {
		t.Fatal("changed original file was incorrectly admitted as the published configuration")
	}
}

func TestApacheArchiveKeepsHistoricalSnapshotReadable(t *testing.T) {
	tr, release, _ := apacheArchiveSnapshotFixture(t, true, true)
	if err := tr.prepareApacheSnapshot(context.Background(), release); err != nil {
		t.Fatal(err)
	}
	older, _, candidate, _, err := archiveApacheConfigurations(tr.record.Request, release, tr.s.Config.SitesDir, apacheArchiveHistoricalFormat, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := tr.record.Apache
	v.Format, v.RemoteIP = apacheArchiveHistoricalFormat, false
	v.Original, v.Candidate = []byte(older), []byte(candidate)
	if err := os.WriteFile(tr.s.Config.ApacheSiteConfig, v.Original, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.apacheStageFile(), v.Candidate, 0640); err != nil {
		t.Fatal(err)
	}
	if err := tr.checkApacheSnapshot(); err != nil {
		t.Fatal("format-1 archive record is no longer recoverable", err)
	}
}
