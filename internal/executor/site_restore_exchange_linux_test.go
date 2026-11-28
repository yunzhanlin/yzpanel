//go:build linux

package executor

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

func requireSiteRestoreExchangeNetwork(t *testing.T) {
	t.Helper()
	if os.Getenv("PANEL_NATIVE_SITE_RESTORE_TEST") != "1" {
		t.Skip("requires private Debian 12 Nginx")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if err != nil || os.Geteuid() != 0 || self == host {
		t.Fatalf("requires root in a separate network namespace: %v", err)
	}
}

func TestSiteRestoreExchangeChild(t *testing.T) {
	path := os.Getenv("PANEL_TEST_SITE_RESTORE_ROOT")
	if path == "" {
		return
	}
	requireSiteRestoreExchangeNetwork(t)
	id, candidate := os.Getenv("PANEL_TEST_SITE_RESTORE_JOB"), os.Getenv("PANEL_TEST_SITE_RESTORE_CANDIDATE")
	if !core.ValidID(id) || !core.ValidID(filepath.Base(path)) || !filepath.IsAbs(path) ||
		(candidate != "new" && candidate != "previous") {
		t.Fatal("invalid private exchange fixture")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = exchangeSiteRestorePair(root, filePrivate+"/site-restores/"+id, candidate); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stdout.WriteString("directory exchange reached kernel\n"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func interruptSiteRestoreExchange(t *testing.T, ctx context.Context, root, job, candidate string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSiteRestoreExchangeChild$")
	cmd.Env = append(os.Environ(), "PANEL_TEST_SITE_RESTORE_ROOT="+root,
		"PANEL_TEST_SITE_RESTORE_JOB="+job, "PANEL_TEST_SITE_RESTORE_CANDIDATE="+candidate)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "directory exchange reached kernel\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child did not exchange the fixture directories: %q %v", line, err)
	}
	if err = cmd.Process.Kill(); err != nil {
		_ = cmd.Wait()
		t.Fatal(err)
	}
	exit, ok := cmd.Wait().(*exec.ExitError)
	if !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("exchange child did not die at the original boundary: %v", exit)
	}
}

func TestSiteRestoreExchangeSurvivesProducerDeath(t *testing.T) {
	requireSiteRestoreExchangeNetwork(t)
	for _, scenario := range []struct {
		name, state, candidate, retained, visible, previous string
	}{
		{"forward", "exchange_prepared", "new", "previous", "backup home", "original home"},
		{"rollback", "exchange_rollback", "previous", "failed", "original home", "backup home"},
		{"legacy_between_renames", "old_moved", "", "previous", "backup home", "original home"},
		{"failed_verification", "exchange_prepared", "new", "failed", "original home", ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			base := t.TempDir()
			for _, dir := range []string{filepath.Dir(base), base} {
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			waf := false
			site := core.Site{ID: core.ID(), Domain: "restore-exchange.example.test", Status: "running", SettingsRevision: 1,
				Settings: core.SiteSettings{WAFEnabled: &waf}}
			job := core.ID()
			request := core.SiteRestoreRequest{JobID: job, Site: site, Backup: core.SiteBackup{ID: core.ID(), SiteID: site.ID}}
			sites, state := filepath.Join(base, "sites"), filepath.Join(base, "state")
			siteDir := filepath.Join(sites, site.ID)
			public := filepath.Join(siteDir, "public")
			relative := filePrivate + "/site-restores/" + job
			directory := filepath.Join(siteDir, relative)
			original, staged := public, filepath.Join(directory, "new")
			if scenario.state == "exchange_rollback" {
				original, staged = filepath.Join(directory, "previous"), public
			}
			if scenario.state == "old_moved" {
				original = filepath.Join(directory, "previous")
			}
			for _, item := range []struct{ path, home string }{{original, "original home"}, {staged, "backup home"}} {
				if err := os.MkdirAll(item.path, 0755); err != nil {
					t.Fatal(err)
				}
				if scenario.name == "failed_verification" && item.path == staged {
					continue
				}
				if err := os.WriteFile(filepath.Join(item.path, "index.html"), []byte(item.home), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(siteDir, ".panel-site.json"), []byte(`{"id":"`+site.ID+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(siteDir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			originalName, _ := filepath.Rel(siteDir, original)
			stagedName, _ := filepath.Rel(siteDir, staged)
			old, err := siteRestoreDirectory(root, originalName)
			if err != nil || old.Inode == 0 {
				t.Fatalf("original fixture missing: %v", err)
			}
			next, err := siteRestoreDirectory(root, stagedName)
			if err != nil || next.Inode == 0 {
				t.Fatalf("backup fixture missing: %v", err)
			}
			receipt := siteRestoreReceipt{JobID: job, SiteID: site.ID, BackupID: request.Backup.ID, State: scenario.state}
			if scenario.state != "old_moved" {
				receipt.Exchange = &siteRestoreExchange{Original: old, Staged: next, RequestSHA: core.SiteRestoreRequestSHA(request)}
			}
			if scenario.state == "exchange_rollback" {
				receipt.Error = "original verification rejected"
			}
			if err = os.MkdirAll(filepath.Join(state, "site-restores"), 0700); err != nil {
				t.Fatal(err)
			}
			receiptPath := filepath.Join(state, "site-restores", job+".json")
			if err = saveSiteRestoreReceipt(receiptPath, receipt); err != nil {
				t.Fatal(err)
			}
			service := New(Config{SitesDir: sites, StateDir: state})
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			if receipt.Exchange != nil {
				altered := request
				altered.Backup.SHA256 = core.Hash("different archive")
				result, err := service.restoreSiteBackup(ctx, altered)
				if err == nil || result.Status != "needs_attention" {
					t.Fatalf("changed request accepted: %+v, %v", result, err)
				}
			}
			if scenario.state == "old_moved" {
				// Nginx already served this site before the old producer moved
				// public away. Render that definition with the original root.
				if err = os.Rename(original, public); err != nil {
					t.Fatal(err)
				}
			}
			httpClient := startSiteRestoreNativeNginx(t, base, site, public)
			if scenario.state == "old_moved" {
				checkSiteRestoreNativeHTTP(t, httpClient, site, "/", "original home")
				if err = os.Rename(public, original); err != nil {
					t.Fatal(err)
				}
			}
			if scenario.name == "forward" {
				hold := filepath.Join(directory, "known-staged")
				if err = os.Rename(staged, hold); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(staged, 0700); err != nil {
					t.Fatal(err)
				}
				result, err := service.restoreSiteBackup(ctx, request)
				if err == nil || result.Status != "needs_attention" {
					t.Fatalf("unexpected inode accepted: %+v, %v", result, err)
				}
				checkSiteRestoreNativeHTTP(t, httpClient, site, "/", "original home")
				if err = os.Remove(staged); err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(hold, staged); err != nil {
					t.Fatal(err)
				}
			}
			if scenario.candidate != "" && scenario.name != "failed_verification" {
				interruptSiteRestoreExchange(t, ctx, siteDir, job, scenario.candidate)
				checkSiteRestoreNativeHTTP(t, httpClient, site, "/", scenario.visible)
			}
			result, err := service.restoreSiteBackup(ctx, request)
			wantRollback := scenario.retained == "failed"
			if (err != nil) != wantRollback || result.Restored != wantRollback || result.Status != "running" {
				t.Fatalf("unexpected terminal result: %+v, %v", result, err)
			}
			checkSiteRestoreNativeHTTP(t, httpClient, site, "/", scenario.visible)
			expectedInode := next
			if wantRollback {
				expectedInode = old
			}
			if public, err := siteRestoreDirectory(root, "public"); err != nil || public != expectedInode {
				t.Fatalf("incorrect public inode: %+v, %v", public, err)
			}
			if scenario.previous != "" {
				before, err := os.ReadFile(filepath.Join(directory, scenario.retained, "index.html"))
				if err != nil || string(before) != scenario.previous {
					t.Fatalf("retained directory content differs: %q, %v", before, err)
				}
			}
			raw, err := os.ReadFile(receiptPath)
			if err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(raw, &receipt); err != nil || (wantRollback && receipt.State != "rolled_back") || (!wantRollback && receipt.State != "completed") {
				t.Fatalf("wrong persisted terminal receipt: %+v, %v", receipt, err)
			}
			_, replayErr := service.restoreSiteBackup(ctx, request)
			replayed, err := os.ReadFile(receiptPath)
			if (replayErr != nil) != wantRollback || err != nil || string(replayed) != string(raw) {
				t.Fatalf("same request changed terminal receipt: %v, %v", replayErr, err)
			}
		})
	}
}
