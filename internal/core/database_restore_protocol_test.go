package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDatabaseRestoreRuntimeShapeAndMixedCore(t *testing.T) {
	v := DatabaseRestoreRuntime{Format: 1, Protocol: MySQLWholeRestoreProtocol, Release: "0.1.0-dev.673-m443", CoreSHA256: Hash("Core"), ExecutorSHA256: Hash("Root")}
	if e := matchDatabaseRestoreRuntime(v, v.CoreSHA256); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"version", "protocol", "release", "core", "executor", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			changed := v
			sha := v.CoreSHA256
			switch kind {
			case "version":
				changed.Format = 2
			case "protocol":
				changed.Protocol = "other"
			case "release":
				changed.Release = "../../other"
			case "core":
				changed.CoreSHA256 = ""
			case "executor":
				changed.ExecutorSHA256 = ""
			case "mixed":
				sha = Hash("other running Core")
			}
			if e := matchDatabaseRestoreRuntime(changed, sha); e == nil {
				t.Fatal("mixed or incomplete restore runtime accepted")
			}
		})
	}
}

func TestWholeRestoreKeepsActiveIndependentAccountsAndOriginalBinding(t *testing.T) {
	for _, whole := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy-keeps-quarantine-precondition", true: "whole-captures-original-accounts"}[whole], func(t *testing.T) {
			s, request := restoreStoreFixture(t)
			id := ID()
			ids, _ := json.Marshal([]string{request.Database.ID})
			account := DatabaseAccount{ID: id, ServerID: request.Server.ID, Name: "original_reader", Username: "app_" + id[:20], Role: "readonly", DatabaseIDs: []string{request.Database.ID}, Enabled: true, Status: "ready", Revision: 1, CreatedAt: Now(), UpdatedAt: Now()}
			if !ValidDatabaseAccount(account) {
				t.Fatal("invalid independent account fixture")
			}
			if _, e := s.DB.Exec(`INSERT INTO mysql_accounts VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, request.Server.ID, account.Name, account.Username, account.Role, string(ids), true, "ready", 1, account.CreatedAt, account.UpdatedAt); e != nil {
				t.Fatal(e)
			}
			if whole {
				request.Restore.Format = 2
				request.Restore.DisconnectInstanceClients = true
				request.Restore.LockInstanceAccounts = true
				request.RestoreRuntime = &DatabaseRestoreRuntime{Format: 1, Protocol: MySQLWholeRestoreProtocol, Release: "0.1.0-dev.673-m443", CoreSHA256: Hash("original Core"), ExecutorSHA256: Hash("original Root")}
			}
			job, e := s.QueueDatabase(request, "original-restore-key", "admin")
			if !whole {
				if e == nil || !strings.Contains(e.Error(), "独立账号") {
					t.Fatal("legacy precondition changed", e)
				}
				return
			}
			if e != nil {
				t.Fatal("whole restore still permanently rejects active original accounts", e)
			}
			var raw, status string
			if e = s.DB.QueryRow("SELECT payload FROM mysql_jobs WHERE id=?", job).Scan(&raw); e != nil {
				t.Fatal(e)
			}
			if e = s.DB.QueryRow("SELECT status FROM mysql_accounts WHERE id=?", id).Scan(&status); e != nil || status != "ready" {
				t.Fatal("queue changed original account", e, status)
			}
			copyBinding := *request.RestoreRuntime
			copyBinding.Release = "0.1.0-dev.674"
			copyBinding.CoreSHA256 = Hash("new Core")
			request.RestoreRuntime = &copyBinding
			again, e := s.QueueDatabase(request, "original-restore-key", "admin")
			if e != nil || again != job {
				t.Fatal("same original ID changed after package update", e)
			}
			var after string
			_ = s.DB.QueryRow("SELECT payload FROM mysql_jobs WHERE id=?", job).Scan(&after)
			if after != raw {
				t.Fatal("original installed binding replaced")
			}
		})
	}
}
