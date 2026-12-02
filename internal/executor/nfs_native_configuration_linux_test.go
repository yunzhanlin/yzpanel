//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNFSIPv6HostMaskNativeGrammarPreservesExactPolicy(t *testing.T) {
	for _, host := range []string{"::1", "2001:db8::8", "2001:db8:12:34::abcd"} {
		cfg := defaultNFSServerConfig()
		cfg.BindAddress = "::1"
		cfg.Port = 2050
		clients := []string{"127.0.0.1/32", host + "/128", "2001:db8:3::/64", "2001:db8:4::/127"}
		cfg.Exports = []nfsExport{{ID: "owned-export", SiteID: core.ID(), Path: "assets", Clients: append([]string{}, clients...), ReadOnly: false, ExportID: 1, UID: 989, GID: 33, Device: 1, Inode: 2}}
		text, err := renderNFSServer(cfg, appNativeRoot+"/nfs-manager/apt-0123456789abcdef/lib")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, "Clients = 127.0.0.1/32, "+host+", 2001:db8:3::/64, 2001:db8:4::/127;") || strings.Contains(text, host+"/128") || strings.Contains(text, "Clients = \"") {
			t.Fatal("native host mask was not preserved as equivalent numeric address", text)
		}
		if !reflect.DeepEqual(cfg.Exports[0].Clients, clients) {
			t.Fatal("stored policy changed")
		}
		if !strings.Contains(text, "COMPONENTS { INIT = EVENT; }") || !strings.Contains(text, "Access_Type = None") || !strings.Contains(text, "Anonymous_uid = 989") || !strings.Contains(text, "Squash = all_squash") {
			t.Fatal("startup completion or existing isolation missing")
		}
	}
}

func nfsJournalFixture(id, message string) string {
	b, _ := json.Marshal(map[string]string{"MESSAGE": message, "_SYSTEMD_INVOCATION_ID": id})
	return string(b) + "\n"
}

func TestNFSNativeConfigurationJournalRequiresCompleteCurrentNativeStartup(t *testing.T) {
	id := strings.Repeat("a", 32)
	ready := "30/11/2026 07:00:00 : epoch 1 : owned : ganesha.nfsd-1234[main] nfs_start :NFS STARTUP :EVENT :             NFS SERVER INITIALIZED"
	valid := nfsJournalFixture(id, "owned[main] gsh_dbus_pkginit :DBUS :CRIT :DBUS not initialized") + nfsJournalFixture(id, "owned[main] client_commit :CONFIG :WARN :protocol fixed") + nfsJournalFixture(id, ready)
	if err := nfsNativeConfigurationJournal(valid, id); err != nil {
		t.Fatal("benign unrelated diagnostics rejected", err)
	}
	for _, level := range []string{"MAJ", "CRIT", "FATAL"} {
		for _, component := range []string{"CONFIG", "EXPORT", "FSAL"} {
			bad := nfsJournalFixture(id, "owned[main] config_errs_to_log :"+component+" :"+level+" :Syntax error in statement")
			for _, raw := range []string{bad + valid, valid + bad} {
				if nfsNativeConfigurationJournal(raw, id) == nil {
					t.Fatal("partial native export accepted after NULL", component, level)
				}
			}
		}
	}
	cases := map[string]string{"empty": "", "no-completion": nfsJournalFixture(id, "still starting"), "other-invocation": nfsJournalFixture(strings.Repeat("b", 32), ready), "partial-json": valid + "{", "array-message": `{"MESSAGE":[],"_SYSTEMD_INVOCATION_ID":"` + id + `"}`, "wrong-marker-component": nfsJournalFixture(id, strings.ReplaceAll(ready, ":NFS STARTUP", ":DBUS")), "oversized": strings.Repeat(" ", 128<<10), "too-many": strings.Repeat(nfsJournalFixture(id, "starting"), 513) + valid}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if nfsNativeConfigurationJournal(raw, id) == nil {
				t.Fatal("unverifiable log accepted")
			}
		})
	}
	if !errors.Is(nfsNativeConfigurationJournal("", id), errNFSInitializationNotObserved) {
		t.Fatal("in-progress startup cannot be retried")
	}
}

func TestNFSNativeConfigurationReadBindsExactInvocationAndDetectsRestart(t *testing.T) {
	for _, change := range []string{"none", "pid", "invocation", "stopped", "missing-id", "duplicate-empty", "bad-journal", "journal-error"} {
		t.Run(change, func(t *testing.T) {
			s := New(Config{SystemRoot: t.TempDir()})
			id := strings.Repeat("a", 32)
			reads := 0
			calls := []string{}
			s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				switch name {
				case "/usr/bin/systemctl":
					if !reflect.DeepEqual(args, []string{"show", nfsServerUnit, "--property=InvocationID", "--property=MainPID", "--property=ActiveState"}) {
						t.Fatal("unbounded unit or identity fields", args)
					}
					reads++
					pid := 1234
					current := id
					state := "active"
					prefix := ""
					if reads > 1 {
						switch change {
						case "pid":
							pid = 1235
						case "invocation":
							current = strings.Repeat("b", 32)
						case "stopped":
							state = "inactive"
						}
					}
					if change == "missing-id" {
						current = ""
					}
					if change == "duplicate-empty" {
						prefix = "InvocationID=\n"
					}
					return prefix + fmt.Sprintf("MainPID=%d\nActiveState=%s\nInvocationID=%s\n", pid, state, current), nil
				case "/usr/bin/journalctl":
					if !reflect.DeepEqual(args, []string{"--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE,_SYSTEMD_INVOCATION_ID", "--lines=+513", "_SYSTEMD_INVOCATION_ID=" + id}) {
						t.Fatal("journal not bound to exact invocation and bounded first records", args)
					}
					if change == "journal-error" {
						return "", errors.New("unavailable")
					}
					if change == "bad-journal" {
						return nfsJournalFixture(id, "native[main] client_commit :CONFIG :CRIT :No clients specified"), nil
					}
					return nfsJournalFixture(id, "native[main] nfs_start :NFS STARTUP :EVENT :             NFS SERVER INITIALIZED"), nil
				default:
					t.Fatal("unexpected native command", name, args)
					return "", errors.New("unexpected")
				}
			}
			err := s.verifyNFSNativeConfiguration(context.Background())
			if (change == "none") != (err == nil) {
				t.Fatal(change, err, calls)
			}
			for _, call := range calls {
				if strings.Contains(call, "restart") || strings.Contains(call, "stop ") || strings.Contains(call, "reset-failed") {
					t.Fatal("verification mutated services")
				}
			}
		})
	}
}

func TestNFSNativeAppUpdatePreservesIdleStateAndUnfinishedEvidence(t *testing.T) {
	s, _, original := nfsTransactionFixture(t)
	calls := []string{}
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "inactive", nil
	}
	if err := s.prepareNFSNativeAppUpdate(context.Background(), core.NFSFixedServiceAppVersion, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.moduleDir("nfs-manager"), "server.json")
	current, _ := os.ReadFile(path)
	if !reflect.DeepEqual(current, original) || s.nfsPending() || len(calls) != 1 || calls[0] != "/usr/bin/systemctl show "+nfsServerUnit+" --property=ActiveState --value" {
		t.Fatal("idle update mutated configuration or started service", calls)
	}
	pending := filepath.Join(s.moduleDir("nfs-manager"), "pending-server.json")
	data := []byte(`{"original":"unfinished"}`)
	if err := os.WriteFile(pending, data, 0600); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if err := s.prepareNFSNativeAppUpdate(context.Background(), core.NFSFixedServiceAppVersion, true); err == nil {
		t.Fatal("application update replaced unfinished server transaction")
	}
	current, _ = os.ReadFile(pending)
	if !reflect.DeepEqual(current, data) || len(calls) != 0 {
		t.Fatal("pending evidence or stopped state changed", calls)
	}
	if err := s.prepareNFSNativeAppUpdate(context.Background(), "1.3.2", true); err != nil || len(calls) != 0 {
		t.Fatal("historical update changed")
	}
}
