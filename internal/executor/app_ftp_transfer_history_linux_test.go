//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestFTPTransferHistoryRejectsOtherServicesAndKeepsRelativePaths(t *testing.T) {
	const site = "b563202a0e974f23bc2f36cc981d733e"
	const root = "/srv/panel/sites"
	const binary = "/opt/panel/app-modules/pure-ftpd/runtime/pure-ftpd"
	const upload = "(qa-user@127.0.0.1) [NOTICE] " + root + "/" + site + "/public//目录/report 01.txt uploaded  (123 bytes, 2.75KB/sec)"
	base := ftpTransferJournalEntry{Time: "1794441600000000", Unit: ftpTransferUnit, Executable: binary,
		Identifier: "pure-ftpd", Transport: "syslog", Message: transferMessage(t, upload)}
	record, ok := parseFTPTransfer(base, []string{binary}, root)
	if !ok || record.SiteID != site || record.Path != "/目录/report 01.txt" || record.Username != "qa-user" ||
		record.ClientIP != "127.0.0.1" || record.Direction != "upload" || record.Bytes != 123 || record.KiBPerSecond != 2.75 {
		t.Fatalf("unexpected transfer: %+v, %t", record, ok)
	}
	for name, change := range map[string]func(*ftpTransferJournalEntry){
		"foreign executable": func(row *ftpTransferJournalEntry) { row.Executable = "/usr/sbin/pure-ftpd" },
		"foreign unit":       func(row *ftpTransferJournalEntry) { row.Unit = "pure-ftpd.service" },
		"foreign transport":  func(row *ftpTransferJournalEntry) { row.Transport = "journal" },
		"unmanaged home": func(row *ftpTransferJournalEntry) {
			row.Message = transferMessage(t, strings.Replace(upload, root, "/outside", 1))
		},
		"parent path": func(row *ftpTransferJournalEntry) {
			row.Message = transferMessage(t, strings.Replace(upload, "/目录/", "/../", 1))
		},
		"unrelated notice": func(row *ftpTransferJournalEntry) {
			row.Message = transferMessage(t, strings.Replace(upload, "uploaded", "removed", 1))
		},
		"binary message": func(row *ftpTransferJournalEntry) { row.Message = json.RawMessage("[0,255]") },
	} {
		t.Run(name, func(t *testing.T) {
			entry := base
			change(&entry)
			if value, ok := parseFTPTransfer(entry, []string{binary}, root); ok {
				t.Fatalf("accepted unverified transfer: %+v", value)
			}
		})
	}
}

func TestFTPTransferHistoryFiltersBoundedJournalRecords(t *testing.T) {
	const site = "b563202a0e974f23bc2f36cc981d733e"
	const root = "/srv/panel/sites"
	const binary = "/opt/panel/app-modules/pure-ftpd/runtime/pure-ftpd"
	const download = "(qa-user@127.0.0.1) [NOTICE] " + root + "/" + site + "/public//test.txt downloaded  (123 bytes, 0.00KB/sec)"
	entry := ftpTransferJournalEntry{Time: "1794441600000000", Unit: ftpTransferUnit, Executable: binary,
		Identifier: "pure-ftpd", Transport: "syslog", Message: transferMessage(t, download)}
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	journal := append(raw, '\n')
	repeated := append(append([]byte{}, journal...), journal...)
	at := time.UnixMicro(1794441600000000).UTC()
	query := core.FTPTransferQuery{Minutes: 15, Limit: 1, Direction: "download", Username: "qa-user", SiteID: site}
	report, err := ftpTransferRecords(repeated, []string{binary}, root, query, at.Add(-time.Minute), at)
	if err != nil || len(report.Events) != 1 || !report.HasMore {
		t.Fatalf("unexpected bounded result: %+v, %v", report, err)
	}
	const previous = "/opt/panel/app-modules/pure-ftpd/previous/pure-ftpd"
	entry.Executable = previous
	old, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	query.Limit = 2
	report, err = ftpTransferRecords(append(journal, append(old, '\n')...), []string{previous, binary}, root, query, at.Add(-time.Minute), at)
	if err != nil || len(report.Events) != 2 || report.HasMore {
		t.Fatalf("runtime transition lost existing records: %+v, %v", report, err)
	}
	query.Direction = "upload"
	report, err = ftpTransferRecords(repeated, []string{binary}, root, query, at.Add(-time.Minute), at)
	if err != nil || len(report.Events) != 0 || report.HasMore {
		t.Fatalf("unexpected filtered result: %+v, %v", report, err)
	}
}

func transferMessage(t *testing.T, value string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFTPTransferHistoryModulePageUsesInstalledVersion(t *testing.T) {
	for _, condition := range []struct {
		name     string
		version  string
		identity string
		want     bool
	}{
		{"missing", "", "", false},
		{"legacy", "1.0.54-compat6", "pure-ftpd", false},
		{"published", "1.0.54-compat9", "pure-ftpd", true},
		{"candidate", "1.0.54-compat10", "pure-ftpd", true},
		{"new", "1.0.54-compat11", "pure-ftpd", true},
		{"unreleased", "1.0.54-compat12", "pure-ftpd", false},
		{"foreign record", "1.0.54-compat11", "other", false},
	} {
		t.Run(condition.name, func(t *testing.T) {
			svc := New(Config{
				SecurityDir: filepath.Join(t.TempDir(), "security"),
				Run:         func(context.Context, string, ...string) (string, error) { return "inactive", nil },
			})
			if condition.version != "" {
				marker := filepath.Join(svc.moduleDir("pure-ftpd"), "installed.json")
				if err := moduleWrite(marker, map[string]any{"id": condition.identity, "version": condition.version}); err != nil {
					t.Fatal(err)
				}
			}
			mux := http.NewServeMux()
			svc.appModuleRoutes(mux)
			page := httptest.NewRecorder()
			mux.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/v1/app-modules/pure-ftpd", nil))
			var result struct {
				Available *bool `json:"ftp_transfer_history_available"`
			}
			if err := json.Unmarshal(page.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if page.Code != http.StatusOK || result.Available == nil || *result.Available != condition.want {
				t.Fatalf("unexpected module page %d: %s", page.Code, page.Body.String())
			}
		})
	}
}

func TestFTPLoginHistoryOnlyReadsVerifiedAccountEvents(t *testing.T) {
	const binary = "/opt/panel/app-modules/pure-ftpd/runtime/pure-ftpd"
	base := ftpTransferJournalEntry{Time: "1794441600000000", Unit: ftpTransferUnit, Executable: binary,
		Identifier: "pure-ftpd", Transport: "syslog"}
	var journal []byte
	for _, tc := range []struct{ message, outcome string }{
		{"(?@127.0.0.1) [INFO] qa-user is now logged in", "success"},
		{"(?@127.0.0.1) [WARNING] Authentication failed for user [qa-user]", "failed"},
		{"(qa-user@127.0.0.1) [INFO] Logout.", "logout"},
		{"(?@127.0.0.1) [INFO] Logout.", ""},
		{"(other-user@127.0.0.1) [INFO] qa-user is now logged in", ""},
		{"(?@127.0.0.1) [WARNING] Authentication failed for user [invalid\nusername]", ""},
	} {
		entry := base
		entry.Message = transferMessage(t, tc.message)
		event, ok := parseFTPLogin(entry, []string{binary})
		if ok != (tc.outcome != "") || event.Outcome != tc.outcome ||
			ok && (event.Username != "qa-user" || event.ClientIP != "127.0.0.1") {
			t.Fatalf("unexpected login event: %+v %v", event, ok)
		}
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		journal = append(journal, append(raw, '\n')...)
	}
	foreign := base
	foreign.Unit = "other-ftp.service"
	foreign.Message = transferMessage(t, "(?@127.0.0.1) [WARNING] Authentication failed for user [qa-user]")
	raw, err := json.Marshal(foreign)
	if err != nil {
		t.Fatal(err)
	}
	journal = append(journal, append(raw, '\n')...)
	at := time.UnixMicro(1794441600000000).UTC()
	query := core.FTPTransferQuery{Kind: "login", Outcome: "failed", Username: "qa-user", Limit: 10}
	report, err := ftpTransferRecords(journal, []string{binary}, "/srv/panel/sites", query, at.Add(-time.Hour), at)
	if err != nil || len(report.LoginEvents) != 1 || report.LoginEvents[0].Outcome != "failed" || len(report.Events) != 0 || report.HasMore {
		t.Fatalf("login history included an unrelated record: %+v %v", report, err)
	}
}
