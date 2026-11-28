//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func normalApacheRestoreFixture(t *testing.T, scenario string, php bool) (*Service, core.ApplyRequest, *archiveApacheUnitModel, *bindingPoolModel) {
	t.Helper()
	old, release, model := apacheArchiveSnapshotFixture(t, true, true)
	s := old.s
	s.Config.SystemRoot = t.TempDir()
	target := &old.record.Request.Site
	target.RuntimeInstanceID = core.PHPInstanceID(*target)
	if scenario == "last" || scenario == "last-stopped" {
		old.record.Request.Sites = old.record.Request.Sites[:1]
	}
	if scenario == "inactive" || scenario == "last-stopped" {
		model.active = false
		if scenario == "last-stopped" {
			target.Status, old.record.Request.Enabled = "stopped", false
		}
	}
	var pool *bindingPoolModel
	if php {
		target.PHPVersionID = "php-8.4.25"
		target.RuntimeInstanceID = core.PHPInstanceID(*target)
		s.Config.SystemRoot = workerCgroupTestRoot(t)
		if err := os.Mkdir(filepath.Join(s.Config.SystemRoot, "sys/fs/cgroup/system.slice/system-panel\\x2dphp.slice"), 0700); err != nil {
			t.Fatal(err)
		}
		pool = &bindingPoolModel{old: poolUnit(*target), states: map[string]phpPoolIntent{poolUnit(*target): {model.active, model.enabled}}}
		s.Config.RunWait = pool.mutate
		if err := os.MkdirAll(filepath.Dir(old.binding()), 0700); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(*target)
		if err := os.WriteFile(old.binding(), data, 0600); err != nil {
			t.Fatal(err)
		}
		old.record.Binding = workerFileSnapshot{Exists: true, Data: data}
		old.record.PoolActive, old.record.PoolEnabled = model.active, model.enabled
		archivePreviewRuntimeFixture(t, s, target.PHPVersionID)
	}
	old.record.Request.Sites[0] = *target
	// Read-only runtime preflight uses a precise manifest and executable
	// fixture. Actual standalone HTTP separately uses the installed CLI.
	prefix := filepath.Join(s.Config.SystemRoot, release.Prefix())
	if err := os.MkdirAll(filepath.Join(s.Config.SystemRoot, filepath.Dir(release.CLI())), 0755); err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.Marshal(RuntimeManifest{Release: release, Architecture: runtime.GOARCH})
	if err := os.WriteFile(filepath.Join(prefix, ".panel-runtime.json"), manifest, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Config.SystemRoot, release.CLI()), []byte("never executed runtime preflight fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == release.CLI() && len(args) == 3 && args[0] == "-t" && args[1] == "-f" {
			model.calls = append(model.calls, "validate-candidate")
			if model.refuseValidation {
				return "", errors.New("candidate validation failed")
			}
			return "", nil
		}
		if bin == s.Config.NginxBin || bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "nginx" {
			return "", nil
		}
		if pool != nil && bin == "/usr/bin/systemctl" && len(args) > 1 && args[len(args)-1] != "panel-apache" {
			return pool.run(ctx, bin, args...)
		}
		return model.run(ctx, bin, args...)
	}
	if scenario != "last-stopped" {
		content, _, err := renderApacheSitesForRelease(release, old.record.Request.Sites, s.Config.SitesDir)
		if err != nil {
			t.Fatal(err)
		}
		if err = atomicWrite(s.Config.ApacheSiteConfig, []byte(content), 0640); err != nil {
			t.Fatal(err)
		}
	}
	prepareApacheArchiveFixture(t, old, release)
	if result, err := old.publish(context.Background()); err != nil || result.Status != "archived" {
		t.Fatal(result, err)
	}
	peers := append([]core.Site{}, old.record.Request.Sites[1:]...)
	if len(peers) > 0 {
		// Both an edited existing site and a new site appeared after archiving.
		peers[0].Domain = "changed-peer.example.test"
		peers[0].Settings.Domains = []string{"changed-peer-alias.example.test"}
		peers[0].Settings.IndexFiles = []string{"new-peer-index.html"}
		added := core.Site{ID: core.ID(), Name: "new peer", Slug: "new-peer", Domain: "new-peer.example.test", Status: "running", RuntimeInstanceID: "static", Settings: core.DefaultSiteSettings(core.SiteSettings{WebServer: "apache"})}
		if err := os.MkdirAll(filepath.Join(s.Config.SitesDir, added.ID, "public"), 0755); err != nil {
			t.Fatal(err)
		}
		peers = append(peers, added)
		current, _, err := renderApacheSitesForRelease(release, peers, s.Config.SitesDir)
		if err != nil {
			t.Fatal(err)
		}
		if err = atomicWrite(s.Config.ApacheSiteConfig, []byte(current), 0640); err != nil {
			t.Fatal(err)
		}
	}
	in := core.ApplyRequest{Operation: "restore_archive", AttemptID: core.ID(), JobID: core.ID(), Site: *target, Sites: peers, Enabled: old.record.Request.Enabled, ArchiveRestore: &core.ArchiveRestoreIntent{Source: "manifest", SnapshotSHA: old.record.SHA, SourceJobID: old.record.Request.JobID, SourceAttempt: old.record.Request.AttemptID, PoolActive: old.record.PoolActive, PoolEnabled: old.record.PoolEnabled}}
	in.ArchiveRestore.ApacheReleaseID = release.ID
	if !core.ValidSiteArchiveRestoreRequest(in) {
		t.Fatal("invalid independent Apache restore fixture")
	}
	return s, in, model, pool
}

func TestNormalApacheRestorePreservesCurrentPeersAndOriginalPool(t *testing.T) {
	for _, scenario := range []string{"peer", "last", "inactive", "last-stopped"} {
		for _, php := range []bool{false, true} {
			t.Run(scenario+"/"+boolWord(php), func(t *testing.T) {
				s, in, model, pool := normalApacheRestoreFixture(t, scenario, php)
				tr := normalRestorePrepare(t, s, in)
				oldSHA := tr.record.Source.SHA
				if tr.record.Apache.OriginalIdentity == tr.record.Source.Apache.OriginalIdentity || bytes.Equal(tr.record.Apache.Original, tr.record.Source.Apache.Original) {
					t.Fatal("restore reused historical shared configuration")
				}
				result, err := tr.publish(context.Background())
				if err != nil || result.Status != in.Site.Status || result.Restored || tr.record.Phase != "awaiting_core" {
					t.Fatal(result, err, tr.record.Phase)
				}
				if err = tr.verifyLiveReadOnly(context.Background()); err != nil {
					t.Fatal(err)
				}
				if len(in.Sites) > 0 && (!strings.Contains(string(tr.record.Apache.Candidate), "changed-peer-alias.example.test") || !strings.Contains(string(tr.record.Apache.Candidate), "new-peer-index.html") || !strings.Contains(string(tr.record.Apache.Candidate), "new-peer.example.test")) {
					t.Fatal("current peer changes were lost")
				}
				if model.active != (scenario == "peer" || scenario == "last") || model.enabled != (scenario != "last-stopped") {
					t.Fatal("shared service intent changed", model)
				}
				if pool != nil && pool.states[pool.old] != (phpPoolIntent{in.ArchiveRestore.PoolActive, in.ArchiveRestore.PoolEnabled}) {
					t.Fatal("original target pool intent changed", pool.states)
				}
				if err = s.sharedSiteOperationsGuard(); err == nil {
					t.Fatal("unacknowledged restore released global protection")
				}
				refs, err := siteArchiveRestoreRuntimeReferences(s.Config.StateDir, tr.record.Apache.ReleaseID)
				if err != nil || len(refs) != 1 {
					t.Fatal("Apache runtime retirement protection missing", refs, err)
				}
				normalRestoreACK(t, tr)
				if tr.record.Source.SHA != oldSHA || tr.record.ApacheCleanup != "removed" || tr.record.SourceCleanup != "removed" || exists(tr.apache().apacheStageDir()) || exists(tr.archive().apacheStageDir()) {
					t.Fatal("ack changed original digest or left exchange material")
				}
				if err = s.sharedSiteOperationsGuard(); err != nil {
					t.Fatal("full ACK did not release protection", err)
				}
				fresh, err := New(s.Config).siteArchiveRestoreTransaction(in)
				if err != nil || fresh == nil {
					t.Fatal(err)
				}
				if _, err = fresh.recover(context.Background()); err != nil {
					t.Fatal("finalized replay mutated newer lifecycle", err)
				}
			})
		}
	}
}

func TestNormalApacheRestoreFailureAndRestartKeepCurrentConfiguration(t *testing.T) {
	for _, fault := range []string{"validation", "restart-once", "before-directory", "after-directory", "after-exchange", "nginx-reload-once"} {
		t.Run(fault, func(t *testing.T) {
			s, in, model, _ := normalApacheRestoreFixture(t, "peer", false)
			tr := normalRestorePrepare(t, s, in)
			id, data := tr.record.Apache.OriginalIdentity, tr.record.Apache.Original
			var result core.ApplyResult
			var err error
			switch fault {
			case "validation":
				model.refuseValidation = true
			case "restart-once":
				model.restartFailures = 1
			case "nginx-reload-once":
				base, first := s.Config.Run, true
				s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
					if first && bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "reload" {
						first = false
						return "", errors.New("reload failed once")
					}
					return base(ctx, bin, args...)
				}
			default:
				if err = tr.phase("restoring"); err != nil {
					t.Fatal(err)
				}
				if fault != "before-directory" {
					if err = archiveRename(tr.archive().archivedDirectory(), tr.archive().directory()); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "after-exchange" {
					if err = tr.apache().exchangeApacheSnapshot(true); err != nil {
						t.Fatal(err)
					}
				}
			}
			if strings.HasPrefix(fault, "after-") || fault == "before-directory" {
				fresh, e := New(s.Config).siteArchiveRestoreTransaction(in)
				if e != nil {
					t.Fatal(e)
				}
				tr = fresh
				result, err = tr.recover(context.Background())
			} else {
				result, err = tr.publish(context.Background())
			}
			if err == nil || !result.Restored || result.Status != "archived" || tr.record.Phase != "compensated" {
				t.Fatal(result, err, tr.record.Phase)
			}
			got, e := archiveIdentity(s.Config.ApacheSiteConfig, false)
			b, _ := os.ReadFile(s.Config.ApacheSiteConfig)
			if e != nil || got != id || !bytes.Equal(b, data) {
				t.Fatal("compensation overwrote current peers", e)
			}
			normalRestoreACK(t, tr)
			if tr.record.SourceCleanup != "" || !exists(tr.archive().apacheStageDir()) {
				t.Fatal("failed restore consumed original archive stage")
			}
			if sources, e := s.trustedSiteArchiveSources(); e != nil || len(sources) != 1 {
				t.Fatal("failed restore consumed original evidence", sources, e)
			}
		})
	}
}

func TestNormalApacheRestoreRejectsChangedPeerAndForeignSharedInode(t *testing.T) {
	for _, fault := range []string{"duplicate-id", "target-in-peers", "conflicting-domain", "peer-symlink", "config-replaced", "config-edited", "stage-replaced"} {
		t.Run(fault, func(t *testing.T) {
			s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
			switch fault {
			case "duplicate-id":
				in.Sites = append(in.Sites, in.Sites[0])
			case "target-in-peers":
				in.Sites = append(in.Sites, in.Site)
			case "conflicting-domain":
				in.Sites[0].Settings.Domains = append(in.Sites[0].Settings.Domains, in.Site.Domain)
			case "peer-symlink":
				path := filepath.Join(s.Config.SitesDir, in.Sites[0].ID)
				if e := os.Rename(path, path+"-moved"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(path+"-moved", path); e != nil {
					t.Fatal(e)
				}
			}
			if !strings.HasPrefix(fault, "config-") && fault != "stage-replaced" {
				if _, err := s.prepareSiteArchiveRestore(context.Background(), in); err == nil {
					t.Fatal("invalid current peer accepted")
				}
				if exists(filepath.Join(s.Config.SitesDir, in.Site.ID)) {
					t.Fatal("rejected request opened target")
				}
				return
			}
			tr := normalRestorePrepare(t, s, in)
			switch fault {
			case "config-replaced":
				if e := atomicWrite(s.Config.ApacheSiteConfig, tr.record.Apache.Original, 0640); e != nil {
					t.Fatal(e)
				}
			case "config-edited":
				if e := os.WriteFile(s.Config.ApacheSiteConfig, []byte("foreign config"), 0640); e != nil {
					t.Fatal(e)
				}
			case "stage-replaced":
				path := tr.apache().apacheStageDir()
				if e := os.Rename(path, path+"-moved"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
			}
			before, _ := os.ReadFile(s.Config.ApacheSiteConfig)
			result, err := tr.publish(context.Background())
			after, _ := os.ReadFile(s.Config.ApacheSiteConfig)
			if err == nil || result.Restored || !bytes.Equal(before, after) || exists(tr.archive().directory()) {
				t.Fatal("foreign config overwritten or false recovery", result, err)
			}
		})
	}
}

func TestNormalApacheRestoreCleanupResumesAfterPartialUnlink(t *testing.T) {
	for _, compensate := range []bool{false, true} {
		for _, point := range []string{"intent", "file", "directory"} {
			t.Run(boolWord(compensate)+"/"+point, func(t *testing.T) {
				s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
				tr := normalRestorePrepare(t, s, in)
				if compensate {
					if result, err := tr.compensate(context.Background(), errors.New("before publication")); err == nil || !result.Restored {
						t.Fatal(result, err)
					}
				} else if _, err := tr.publish(context.Background()); err != nil {
					t.Fatal(err)
				}
				tr.record.ApacheCleanup = "removing"
				if err := tr.phase(tr.record.Phase); err != nil {
					t.Fatal(err)
				}
				if point != "intent" {
					if err := os.Remove(tr.apache().apacheStageFile()); err != nil {
						t.Fatal(err)
					}
				}
				if point == "directory" {
					if err := os.Remove(tr.apache().apacheStageDir()); err != nil {
						t.Fatal(err)
					}
				}
				fresh, err := New(s.Config).siteArchiveRestoreTransaction(in)
				if err != nil || fresh == nil {
					t.Fatal(err)
				}
				normalRestoreACK(t, fresh)
				if fresh.record.Phase != "finalized" || fresh.record.ApacheCleanup != "removed" {
					t.Fatal("partial cleanup lost final acknowledgement")
				}
			})
		}
	}
}

// This exercises actual Apache requests against the restore candidate, using
// only disposable loopback/standalone resources. Managed systemd intent above
// remains modeled; this is not installed executor queue or reboot acceptance.
func TestNormalApacheRestoreNativeHTTPCurrentPeers(t *testing.T) {
	if os.Getenv("PANEL_ARCHIVE_APACHE_NATIVE_ACCEPT") != "1" {
		t.Skip("explicit isolated native Apache acceptance required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native acceptance requires isolated Root")
	}
	s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
	tr := normalRestorePrepare(t, s, in)
	if _, err := tr.publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	release, ok := runtimecatalog.Find(tr.record.Apache.ReleaseID)
	if !ok {
		t.Fatal("audited original Apache release missing")
	}
	parent := "/srv/panel-m171-native-proof"
	if err := os.MkdirAll(parent, 0755); err != nil {
		t.Fatal(err)
	}
	if err := archiveOwnedDirectoryAncestors(parent); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, core.ID())
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root) // exclusively created disposable native test tree
	want := map[string]string{}
	for _, site := range append(append([]core.Site{}, in.Sites...), in.Site) {
		public := filepath.Join(root, site.ID, "public")
		if err := os.MkdirAll(public, 0755); err != nil {
			t.Fatal(err)
		}
		index := "index.html"
		for _, name := range site.Settings.IndexFiles {
			if strings.HasSuffix(name, ".html") {
				index = name
				break
			}
		}
		body := "M171 current restore " + site.Domain + "\n"
		if err := os.WriteFile(filepath.Join(public, index), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		for _, host := range append([]string{site.Domain}, site.Settings.Domains...) {
			want[host] = body
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	tmp := t.TempDir()
	content := strings.ReplaceAll(string(tr.record.Apache.Candidate), s.Config.SitesDir, root)
	content = strings.ReplaceAll(content, "127.0.0.1:19080", "127.0.0.1:"+port)
	content = strings.ReplaceAll(content, "PidFile /run/panel-apache.pid", "PidFile "+strconv.Quote(filepath.Join(tmp, "httpd.pid")))
	content = strings.ReplaceAll(content, "ErrorLog /var/log/apache2/panel-error.log", "ErrorLog "+strconv.Quote(filepath.Join(tmp, "error.log")))
	content = strings.ReplaceAll(content, "/var/log/apache2/panel-", filepath.Join(tmp, "site-"))
	path := filepath.Join(tmp, "httpd.conf")
	if err = os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if out, e := exec.Command(release.CLI(), "-t", "-f", path).CombinedOutput(); e != nil {
		t.Fatal("native restore candidate rejected", e, string(out))
	}
	output, err := os.OpenFile(filepath.Join(tmp, "process.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	cmd := exec.Command(release.CLI(), "-DFOREGROUND", "-f", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout, cmd.Stderr = output, output
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
	}()
	address := "127.0.0.1:" + port
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			b, _ := os.ReadFile(filepath.Join(tmp, "process.log"))
			t.Fatal("native Apache failed to listen", string(b))
		}
		time.Sleep(50 * time.Millisecond)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	for host, body := range want {
		req, _ := http.NewRequest("GET", "http://"+address+"/", nil)
		req.Host = host
		response, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(response.Body)
		response.Body.Close()
		if e != nil || response.StatusCode != 200 || string(b) != body {
			t.Fatal("current peer or restored target routing differs", host, response.StatusCode, string(b), e)
		}
	}
	for _, host := range []string{tr.record.Source.Request.Sites[1].Domain, "unknown.m171.invalid"} {
		req, _ := http.NewRequest("GET", "http://"+address+"/", nil)
		req.Host = host
		response, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != 403 || strings.Contains(string(b), "M171 current restore") {
			t.Fatal("old or unknown domain leaked a peer", host, response.StatusCode, string(b))
		}
	}
	normalRestoreACK(t, tr)
	t.Logf("Actual Apache %s: %d target/current-peer primary and alias routes; 2 unknown/old hosts denied", release.Version, len(want))
}

func TestNormalApacheRestoreAcceptsRetainedSourceAfterOldStagePruning(t *testing.T) {
	s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
	if err := s.removeSiteArchiveTransaction(in.ArchiveRestore.SourceAttempt); err != nil {
		t.Fatal(err)
	}
	tr := normalRestorePrepare(t, s, in)
	if len(tr.record.Files) != 1 || exists(tr.archive().apacheStageDir()) {
		t.Fatal("old pruned transaction unexpectedly retained")
	}
	if _, err := tr.publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	normalRestoreACK(t, tr)
}

func TestNormalApacheRestoreCleanupRefusesUnknownMaterial(t *testing.T) {
	for _, source := range []bool{false, true} {
		t.Run(boolWord(source), func(t *testing.T) {
			s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
			tr := normalRestorePrepare(t, s, in)
			if _, err := tr.publish(context.Background()); err != nil {
				t.Fatal(err)
			}
			a := tr.apache()
			if source {
				a = tr.archive()
			}
			path := filepath.Join(a.apacheStageDir(), "foreign.keep")
			if err := os.WriteFile(path, []byte("external data"), 0600); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(s.Config.ApacheSiteConfig)
			if err := tr.cleanupApacheStages(); err == nil {
				t.Fatal("unknown stage data removed")
			}
			after, _ := os.ReadFile(s.Config.ApacheSiteConfig)
			if !bytes.Equal(before, after) || !exists(path) || tr.record.Phase != "awaiting_core" {
				t.Fatal("cleanup overwrote peers or released protection")
			}
		})
	}
}

type apacheRestoreChildInput struct {
	Paths   archiveApacheProcessPaths `json:"paths"`
	Request core.ApplyRequest         `json:"request"`
	Point   string                    `json:"point"`
	Ready   string                    `json:"ready"`
}

func TestNormalApacheRestorePublicQueueDispatchesAndRequiresFullACK(t *testing.T) {
	s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
	restoreQueueStart(t, s)
	accepted, err := s.enqueueSiteApply(in)
	if err != nil || accepted.RequestSHA != siteApplyHash(in) {
		t.Fatal(accepted, err)
	}
	v := restoreQueueWait(t, s, in)
	if v.State != "succeeded" || v.Result.Status != "running" || v.Acknowledged {
		t.Fatal(v)
	}
	if err = s.sharedSiteOperationsGuard(); err == nil {
		t.Fatal("unacknowledged restore lost shared guard")
	}
	if _, err = s.ackSiteApply(v.ID, v.JobID); err == nil {
		t.Fatal("job-only restore ACK accepted")
	}
	acked, err := s.ackSiteApply(v.ID, v.JobID, restoreQueueACK(v))
	if err != nil || !acked.Acknowledged {
		t.Fatal(acked, err)
	}
	if err = s.sharedSiteOperationsGuard(); err != nil {
		t.Fatal(err)
	}
	tr, err := s.siteArchiveRestoreTransaction(in)
	if err != nil || tr.record.Phase != "finalized" || tr.record.ApacheCleanup != "removed" || tr.record.SourceCleanup != "removed" {
		t.Fatal("complete ACK did not finalize exact source cleanup", err)
	}
	if _, err = s.enqueueSiteApply(in); err != nil {
		t.Fatal("cached replay failed", err)
	}
	for _, fault := range []string{"release", "peer-target", "source-sha"} {
		bad := in
		intent := *in.ArchiveRestore
		bad.ArchiveRestore = &intent
		bad.AttemptID, bad.JobID = core.ID(), core.ID()
		switch fault {
		case "release":
			intent.ApacheReleaseID = "apache-unknown"
		case "peer-target":
			bad.Sites = append(append([]core.Site{}, in.Sites...), in.Site)
		case "source-sha":
			intent.SnapshotSHA = "invalid"
		}
		if _, err = s.enqueueSiteApply(bad); err == nil {
			t.Fatal("invalid Apache request admitted", fault)
		}
	}
}

func TestNormalApacheRestoreSIGKILLChild(t *testing.T) {
	path := os.Getenv("PANEL_APACHE_RESTORE_CHILD")
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in apacheRestoreChildInput
	if err = json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	model := &archiveApacheUnitModel{active: true, enabled: true}
	s := New(Config{SitesDir: in.Paths.Sites, ConfDir: in.Paths.Conf, StateDir: in.Paths.State, SystemRoot: in.Paths.System, ApacheSiteConfig: in.Paths.Apache, Run: func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == "/usr/sbin/nginx" || bin == "/usr/bin/systemctl" && len(args) == 2 && args[1] == "nginx" {
			return "", nil
		}
		return model.run(ctx, bin, args...)
	}})
	tr, err := s.siteArchiveRestoreTransaction(in.Request)
	if err != nil || tr == nil {
		t.Fatal(err)
	}
	if in.Point != "prepared" {
		if err = tr.phase("restoring"); err != nil {
			t.Fatal(err)
		}
		if err = archiveRename(tr.archive().archivedDirectory(), tr.archive().directory()); err != nil {
			t.Fatal(err)
		}
	}
	if in.Point == "exchange" || in.Point == "committing" || in.Point == "source-partial" {
		if err = tr.apache().exchangeApacheSnapshot(true); err != nil {
			t.Fatal(err)
		}
	}
	if in.Point == "committing" || in.Point == "source-partial" {
		if err = archiveRename(tr.archive().archivedConfig(), tr.archive().config()); err != nil {
			t.Fatal(err)
		}
		tr.record.Result.Status = tr.record.Request.Site.Status
		if err = tr.phase("committing"); err != nil {
			t.Fatal(err)
		}
	}
	if in.Point == "source-partial" {
		for _, dir := range []string{filepath.Dir(tr.sourceHistoryDir()), tr.sourceHistoryDir()} {
			if err = os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		locations, e := tr.sourceLocations()
		if e != nil {
			t.Fatal(e)
		}
		if err = tr.phase("consuming"); err != nil {
			t.Fatal(err)
		}
		if err = archiveRename(locations[0][0], locations[0][1]); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(in.Ready, []byte("durable"), 0600); err != nil {
		t.Fatal(err)
	}
	for {
		time.Sleep(time.Second)
	}
}

func TestNormalApacheRestoreSIGKILLRecoversFromDurablePhases(t *testing.T) {
	for _, point := range []string{"prepared", "directory", "exchange", "committing", "source-partial"} {
		t.Run(point, func(t *testing.T) {
			s, in, _, _ := normalApacheRestoreFixture(t, "peer", false)
			tr := normalRestorePrepare(t, s, in)
			tmp := t.TempDir()
			ready := filepath.Join(tmp, "ready")
			path := filepath.Join(tmp, "input.json")
			data, _ := json.Marshal(apacheRestoreChildInput{archiveApacheProcessPaths{s.Config.SitesDir, s.Config.ConfDir, s.Config.StateDir, s.Config.SystemRoot, s.Config.ApacheSiteConfig}, in, point, ready})
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run", "^TestNormalApacheRestoreSIGKILLChild$", "-test.timeout", "30s")
			cmd.Env = append(os.Environ(), "PANEL_APACHE_RESTORE_CHILD="+path)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			defer func() {
				_ = cmd.Process.Kill()
				select {
				case <-done:
				case <-time.After(time.Second):
				}
			}()
			deadline := time.Now().Add(10 * time.Second)
			for !exists(ready) {
				select {
				case err := <-done:
					t.Fatal("child ended before fault", err, out.String())
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("child did not reach durable phase")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			err := <-done
			var ended *exec.ExitError
			if !errors.As(err, &ended) || ended.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("actual SIGKILL not observed", err)
			}
			fresh, e := New(s.Config).siteArchiveRestoreTransaction(in)
			if e != nil || fresh == nil {
				t.Fatal(e)
			}
			result, e := fresh.recover(context.Background())
			forward := point == "committing" || point == "source-partial"
			if forward && (e != nil || result.Status != in.Site.Status || result.Restored) || !forward && (e == nil || !result.Restored || result.Status != "archived") {
				t.Fatal("wrong recovery direction", result, e)
			}
			if forward {
				if e = fresh.verifyLiveReadOnly(context.Background()); e != nil {
					t.Fatal(e)
				}
			} else {
				got, e := archiveIdentity(s.Config.ApacheSiteConfig, false)
				if e != nil || got != tr.record.Apache.OriginalIdentity {
					t.Fatal("current peer inode not restored", e)
				}
			}
			normalRestoreACK(t, fresh)
		})
	}
}
