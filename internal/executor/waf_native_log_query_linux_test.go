//go:build linux

package executor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestRecoveredNativeLogQueryReadsSelectedHistoryWithoutChangingCurrentLog(t *testing.T) {
	v, r, stage, work, target := nativeLogRecoveryFixture(t)
	s := New(Config{SystemRoot: filepath.Dir(work), SecurityDir: filepath.Join(filepath.Dir(work), "security"), StateDir: filepath.Join(filepath.Dir(work), "state")})
	current := s.systemPath(wafBodyLogPath)
	data := []byte("target current log remains independent\n")
	if err := os.WriteFile(current, data, 0640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil); err != nil {
		t.Fatal(err)
	}
	groups, err := s.recoveredNativeLogGroups(context.Background())
	if err != nil || len(groups) != 1 || len(groups[0].Snapshots) != 2 || groups[0].FullSHAReadNow {
		t.Fatal(groups, err)
	}
	for _, snapshot := range []string{"current", strings.Repeat("1", 32)} {
		out, e := s.readRecoveredNativeLogSnapshot(context.Background(), r.CipherSHA256, snapshot)
		if e != nil || out["selected_snapshot_digest_verified"] != true || out["current_log_replaced"] != false {
			t.Fatal(out, e)
		}
		page := out["metadata"].(core.WAFBodyEventsPage)
		if len(page.Events) != 1 || page.Rejected != 0 {
			t.Fatal(page)
		}
	}
	for _, bad := range []struct{ group, id string }{{"../escape", "current"}, {r.CipherSHA256, "../current.log"}, {r.CipherSHA256, strings.Repeat("2", 32)}} {
		if _, e := s.readRecoveredNativeLogSnapshot(context.Background(), bad.group, bad.id); e == nil {
			t.Fatal("unknown snapshot accepted", bad)
		}
	}
	copyPath := filepath.Join(target, r.CipherSHA256, "current.log")
	contents, _ := os.ReadFile(copyPath)
	if err = os.WriteFile(copyPath, []byte(strings.Repeat("x", len(contents))), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.readRecoveredNativeLogSnapshot(context.Background(), r.CipherSHA256, "current"); err == nil {
		t.Fatal("same-size corrupt selected snapshot became empty metadata")
	}
	after, err := os.Stat(current)
	have, _ := os.ReadFile(current)
	if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || string(have) != string(data) {
		t.Fatal("historical query changed current log")
	}
}

func TestRecoveredNativeLogInventoryRejectsUnknownAndPrivateFileDrift(t *testing.T) {
	for _, kind := range []string{"unknown-group", "group-symlink", "group-mode", "group-inode", "receipt-mode", "extra-file", "linked-log", "index-drift"} {
		t.Run(kind, func(t *testing.T) {
			v, r, stage, work, target := nativeLogRecoveryFixture(t)
			s := New(Config{SystemRoot: filepath.Dir(work)})
			if _, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil); err != nil {
				t.Fatal(err)
			}
			group := filepath.Join(target, r.CipherSHA256)
			switch kind {
			case "unknown-group":
				if err := os.Mkdir(filepath.Join(target, "unknown"), 0700); err != nil {
					t.Fatal(err)
				}
			case "group-symlink":
				if err := os.Rename(group, group+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(group+"-saved", group); err != nil {
					t.Fatal(err)
				}
			case "group-mode":
				if err := os.Chmod(group, 0755); err != nil {
					t.Fatal(err)
				}
			case "group-inode":
				if err := os.Rename(group, group+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(group, 0700); err != nil {
					t.Fatal(err)
				}
			case "receipt-mode":
				if err := os.Chmod(filepath.Join(group, "native-log-recovery.json"), 0644); err != nil {
					t.Fatal(err)
				}
			case "extra-file":
				if err := os.WriteFile(filepath.Join(group, "extra"), []byte("unknown"), 0600); err != nil {
					t.Fatal(err)
				}
			case "linked-log":
				p := filepath.Join(group, "current.log")
				if err := os.Rename(p, p+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("current.log-saved", p); err != nil {
					t.Fatal(err)
				}
			case "index-drift":
				if err := os.WriteFile(filepath.Join(group, "archives", strings.Repeat("1", 32)+".json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.recoveredNativeLogGroups(context.Background()); err == nil {
				t.Fatal("invalid recovered inventory accepted")
			}
		})
	}
}

func TestRecoveredNativeLogPrivilegedRoutesRejectInjectedPaths(t *testing.T) {
	v, r, stage, work, target := nativeLogRecoveryFixture(t)
	s := New(Config{SystemRoot: filepath.Dir(work), StateDir: filepath.Join(filepath.Dir(work), "state"), SecurityDir: filepath.Join(filepath.Dir(work), "security")})
	if _, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil); err != nil {
		t.Fatal(err)
	}
	m := http.NewServeMux()
	s.recoveredNativeLogRoutes(m)
	for _, path := range []string{"/v1/software/nginx-waf/body-log/recovered", "/v1/software/nginx-waf/body-log/recovered/" + r.CipherSHA256 + "/current"} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatal("valid recovered query failed", w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/v1/software/nginx-waf/body-log/recovered?path=/etc/shadow", "/v1/software/nginx-waf/body-log/recovered/bad/current", "/v1/software/nginx-waf/body-log/recovered/" + r.CipherSHA256 + "/bad", "/v1/software/nginx-waf/body-log/recovered/" + r.CipherSHA256 + "/current?raw=true"} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code == 200 {
			t.Fatal("injected path returned success", path)
		}
	}
}
