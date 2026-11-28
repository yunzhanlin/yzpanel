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
	"strings"
	"testing"
	"time"
)

type actualMySQLBackupCase struct {
	ReleaseID                   string               `json:"release_id"`
	Database                    core.Database        `json:"qa_database"`
	Mode                        string               `json:"mode"`
	Backup                      core.DatabaseBackup  `json:"backup"`
	BlockedRestores             []string             `json:"blocked_restores"`
	DataBefore                  string               `json:"data_before"`
	DataRestored                string               `json:"data_restored"`
	RestoredCharset             string               `json:"restored_charset"`
	RestoredCollation           string               `json:"restored_collation"`
	Legacy                      *core.DatabaseBackup `json:"legacy_format_simulation,omitempty"`
	LegacyRetainedTargetCharset bool                 `json:"legacy_retained_target_charset"`
}

// This opt-in test calls the same private implementations as the fixed production
// wrappers. Only freshly created, random-named QA SQL databases may be changed;
// neither the Core registry nor the registered backup root is written.
func TestMySQLBackupActualDualVersionArchiveAndRestore(t *testing.T) {
	input, base := os.Getenv("PANEL_MYSQL_ACTUAL_SOURCE_FILE"), os.Getenv("PANEL_MYSQL_ACTUAL_QA_ROOT")
	if input == "" && base == "" {
		t.Skip("explicit own Debian12 SQL rehearsal and private archive root required")
	}
	if os.Geteuid() != 0 || filepath.Dir(base) != "/var/lib/panel-m333-qa" || !strings.HasPrefix(filepath.Base(base), "m395-real-backups-") {
		t.Fatal("unbound or nonprivate real SQL rehearsal")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("wrong explicitly owned QA host", err)
	}
	root, err := openPrivateBackupRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) != 0 {
		t.Fatal("QA evidence root must be fresh; prior runs are preserved", err)
	}
	raw, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	var inputs []struct {
		Server   core.DatabaseServer `json:"server"`
		Database core.Database       `json:"database"`
	}
	if json.Unmarshal(raw, &inputs) != nil || len(inputs) != 2 {
		t.Fatal("exact two original installed identities required")
	}
	seen := map[string]bool{}
	for _, in := range inputs {
		if !core.ValidDatabaseServer(in.Server) || !core.ValidID(in.Database.ID) || in.Database.ServerID != in.Server.ID || in.Database.Name != "m338_probe" || seen[in.Server.ReleaseID] {
			t.Fatal("invalid original source binding")
		}
		seen[in.Server.ReleaseID] = true
	}
	if !seen["mysql-8.0.46"] || !seen["mysql-8.4.11"] {
		t.Fatal("required actual exact versions missing")
	}
	report := struct {
		StartedAt               string                  `json:"started_at"`
		FinishedAt              string                  `json:"finished_at,omitempty"`
		PrivateArchiveRoot      string                  `json:"private_archive_root"`
		InstalledAPITested      bool                    `json:"installed_API_tested"`
		NaturalScheduledBackups bool                    `json:"natural_scheduled_backups"`
		Cases                   []actualMySQLBackupCase `json:"cases"`
		LockProbes              []map[string]any        `json:"lock_probes"`
		Cleanup                 []map[string]any        `json:"cleanup"`
		Passed                  bool                    `json:"passed"`
	}{StartedAt: core.Now(), PrivateArchiveRoot: base, Cases: []actualMySQLBackupCase{}, LockProbes: []map[string]any{}, Cleanup: []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(filepath.Join(base, "actual-result.json"), report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report.FinishedAt = core.Now(); report.Passed = !t.Failed(); persist() }()
	for _, in := range inputs {
		t.Run(in.Server.ReleaseID, func(t *testing.T) {
			s := in.Server
			db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m395_" + core.ID()[:16], Status: "ready", CreatedAt: core.Now()}
			if db.Name == in.Database.Name || !core.ValidDatabaseName(db.Name) {
				t.Fatal("QA database is not independently named")
			}
			owner := core.ID()
			created := false
			defer func() {
				if !created {
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_, e := mysqlQuery(ctx, s, "DROP DATABASE `"+db.Name+"`;\n")
				report.Cleanup = append(report.Cleanup, map[string]any{"server_id": s.ID, "database": db.Name, "created_by_this_run": true, "dropped": e == nil})
				persist()
				if e != nil {
					t.Errorf("owned QA database cleanup failed: %v", e)
				}
			}()
			query := actualMySQLQuery(t, s)
			if query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db.Name+"';\n") != "0" {
				t.Fatal("same-name SQL database exists; refusing adoption")
			}
			claim := map[string]any{"server_id": s.ID, "release_id": s.ReleaseID, "database": db, "owner_marker": owner, "phase": "before_create"}
			claimPath := filepath.Join(base, s.ReleaseID+"-claim.json")
			if e := writeJSON(claimPath, claim); e != nil {
				t.Fatal(e)
			}
			query("CREATE DATABASE `" + db.Name + "` CHARACTER SET latin1 COLLATE latin1_swedish_ci;\n")
			created = true
			claim["phase"] = "created_by_this_run"
			if e := writeJSON(claimPath, claim); e != nil {
				t.Fatal(e)
			}
			prefix := "`" + db.Name + "`."
			query("SET NAMES utf8mb4;CREATE TABLE " + prefix + "qa_owner(token CHAR(32) PRIMARY KEY) ENGINE=InnoDB;INSERT INTO " + prefix + "qa_owner VALUES('" + owner + "');CREATE TABLE " + prefix + "txn(id INT PRIMARY KEY,label VARCHAR(40)) ENGINE=InnoDB;CREATE TABLE " + prefix + "non_txn(id INT PRIMARY KEY,label VARCHAR(40)) ENGINE=MyISAM;CREATE TABLE " + prefix + "lock_probe(id INT PRIMARY KEY) ENGINE=InnoDB;INSERT INTO " + prefix + "txn VALUES(1,'café');INSERT INTO " + prefix + "non_txn VALUES(1,'before-copy');\n")
			data := actualMySQLData(t, query, prefix)
			before := data()
			if !strings.Contains(before, "636166E9") {
				t.Fatal("real latin1 fixture not established", before)
			}
			// Exercise the real connection-scoped lock and a second SQL client.
			unlock, e := mysqlReadLock(t.Context(), s)
			if e != nil {
				t.Fatal(e)
			}
			var probeErr error
			var elapsed time.Duration
			var deadline error
			func() {
				defer unlock()
				ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
				defer cancel()
				start := time.Now()
				_, probeErr = mysqlQuery(ctx, s, "/*m395_lock_"+owner+"*/ INSERT INTO "+prefix+"lock_probe VALUES(1);\n")
				elapsed = time.Since(start)
				deadline = ctx.Err()
			}()
			if probeErr == nil || !errors.Is(deadline, context.DeadlineExceeded) || elapsed < time.Second {
				t.Fatal("actual global read lock did not hold the second writer", probeErr, deadline, elapsed)
			}
			// A canceled client is not assumed to prove server rollback. Observe
			// its own statement to finish before resetting only the QA probe table.
			until := time.Now().Add(5 * time.Second)
			for query("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID<>CONNECTION_ID() AND INFO LIKE '%m395_lock_"+owner+"%';\n") != "0" {
				if time.Now().After(until) {
					t.Fatal("old private probe still executing; no replay")
				}
				time.Sleep(50 * time.Millisecond)
			}
			query("INSERT INTO " + prefix + "lock_probe VALUES(2);DELETE FROM " + prefix + "lock_probe;\n")
			report.LockProbes = append(report.LockProbes, map[string]any{"release_id": s.ReleaseID, "writer_blocked_ms": elapsed.Milliseconds(), "writer_client_canceled": true, "old_statement_observed_finished": true, "write_after_unlock_passed": true, "server_rollback_not_assumed": true})
			persist()
			for _, mode := range []string{core.MySQLSnapshotTransaction, core.MySQLSnapshotReadLock} {
				t.Run(mode, func(t *testing.T) {
					query := actualMySQLQuery(t, s)
					data := actualMySQLData(t, query, prefix)
					b, e := runMySQLBackupAt(t.Context(), base, s, db, core.DatabaseBackup{ID: core.ID(), DatabaseID: db.ID, ServerID: s.ID, CreatedAt: core.Now()}, mode)
					if e != nil {
						t.Fatal(e)
					}
					p := b.Provenance
					if p == nil || p.CharacterSet != "latin1" || p.Collation != "latin1_swedish_ci" || p.BaseTables != 4 || p.NonTransactionalTables != 1 || p.SnapshotMode != mode || p.RequiresNoDDL != (mode == core.MySQLSnapshotTransaction) || b.Version != strings.TrimPrefix(s.ReleaseID, "mysql-") {
						t.Fatal("real source provenance mismatch", b)
					}
					archive := filepath.Join(base, s.ID, b.ID+".sql")
					meta := filepath.Join(base, s.ID, b.ID+".json")
					originalSQL, e := os.ReadFile(archive)
					if e != nil {
						t.Fatal(e)
					}
					originalMeta, e := os.ReadFile(meta)
					if e != nil {
						t.Fatal(e)
					}
					if len(originalSQL) == 0 || b.Bytes != int64(len(originalSQL)) || b.SHA256 != core.Hash(string(originalSQL)) || !bytesContainDump(originalSQL) {
						t.Fatal("real dump content/hash missing")
					}
					query("ALTER DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;UPDATE " + prefix + "txn SET label='must-survive-rejection';UPDATE " + prefix + "non_txn SET label='live-after-copy';\n")
					live := data()
					if live == before {
						t.Fatal("rejection sentinel not established")
					}
					row := actualMySQLBackupCase{ReleaseID: s.ReleaseID, Database: db, Mode: mode, Backup: b, DataBefore: before, BlockedRestores: []string{}}
					for _, bad := range []string{"invalid-source-charset", "different-recorded-charset", "different-source-name", "wrong-version", "wrong-instance", "changed-SQL"} {
						candidate := b
						copy := *p
						candidate.Provenance = &copy
						switch bad {
						case "invalid-source-charset":
							copy.CharacterSet = "latin1;DROP DATABASE forbidden"
							if e = writeJSON(meta, candidate); e != nil {
								t.Fatal(e)
							}
							candidate = b
						case "different-recorded-charset":
							copy.CharacterSet = "utf8mb4"
							copy.Collation = "utf8mb4_0900_ai_ci"
							if e = writeJSON(meta, candidate); e != nil {
								t.Fatal(e)
							}
							candidate = b
						case "different-source-name":
							copy.DatabaseName = "m395_wrong_source"
							if e = writeJSON(meta, candidate); e != nil {
								t.Fatal(e)
							}
						case "wrong-version":
							candidate.Version = "0.0.0"
						case "wrong-instance":
							candidate.ServerID = core.ID()
						case "changed-SQL":
							if e = os.WriteFile(archive, append(append([]byte{}, originalSQL...), []byte("-- corrupted private rehearsal\n")...), 0600); e != nil {
								t.Fatal(e)
							}
						}
						if e = restoreMySQLAt(t.Context(), base, s, db, candidate); e == nil {
							t.Fatal("unsafe restore accepted", bad)
						}
						if data() != live {
							t.Fatal("rejected restore changed the live sentinel", bad)
						}
						state, er := readMySQLBackupSource(t.Context(), s, db.Name)
						if er != nil || state.CharacterSet != "utf8mb4" || state.Collation != "utf8mb4_0900_ai_ci" {
							t.Fatal("rejected restore changed target defaults", bad, er)
						}
						if e = os.WriteFile(meta, originalMeta, 0600); e != nil {
							t.Fatal(e)
						}
						if e = os.WriteFile(archive, originalSQL, 0600); e != nil {
							t.Fatal(e)
						}
						row.BlockedRestores = append(row.BlockedRestores, bad)
					}
					if e = restoreMySQLAt(t.Context(), base, s, db, b); e != nil {
						t.Fatal(e)
					}
					row.DataRestored = data()
					source, e := readMySQLBackupSource(t.Context(), s, db.Name)
					if e != nil {
						t.Fatal(e)
					}
					row.RestoredCharset, row.RestoredCollation = source.CharacterSet, source.Collation
					if row.DataRestored != before || source.CharacterSet != "latin1" || source.Collation != "latin1_swedish_ci" || source.BaseTables != 4 || source.NonTransactionalTables != 1 {
						t.Fatal("real SQL/source defaults not restored", row)
					}
					if mode == core.MySQLSnapshotReadLock {
						// This is explicitly a fresh legacy-format QA manifest around
						// the real dump, not invented historical production evidence.
						legacy := b
						legacy.ID = core.ID()
						legacy.Provenance = nil
						legacy.CreatedAt = core.Now()
						if e = os.WriteFile(filepath.Join(base, s.ID, legacy.ID+".sql"), originalSQL, 0600); e != nil {
							t.Fatal(e)
						}
						if e = writeJSON(filepath.Join(base, s.ID, legacy.ID+".json"), legacy); e != nil {
							t.Fatal(e)
						}
						query("ALTER DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;UPDATE " + prefix + "txn SET label='legacy-live';\n")
						if e = restoreMySQLAt(t.Context(), base, s, db, legacy); e != nil {
							t.Fatal(e)
						}
						source, e = readMySQLBackupSource(t.Context(), s, db.Name)
						if e != nil {
							t.Fatal(e)
						}
						if data() != before || source.CharacterSet != "utf8mb4" || source.Collation != "utf8mb4_0900_ai_ci" {
							t.Fatal("legacy restore invented source defaults or lost real data")
						}
						row.Legacy = &legacy
						row.LegacyRetainedTargetCharset = true
					}
					report.Cases = append(report.Cases, row)
					persist()
					t.Logf("actual %s mode=%s SQL=%dB sha=%s charset=%s nontransactional=%d blocked=%d", s.ReleaseID, mode, b.Bytes, b.SHA256, p.CharacterSet, p.NonTransactionalTables, len(row.BlockedRestores))
				})
				if t.Failed() {
					return
				}
			}
		})
		if t.Failed() {
			break
		}
	}
	if !t.Failed() && (len(report.Cases) != 4 || len(report.Cleanup) != 2 || len(report.LockProbes) != 2) {
		t.Fatal(fmt.Sprintf("incomplete real SQL coverage: cases=%d cleanup=%d locks=%d", len(report.Cases), len(report.Cleanup), len(report.LockProbes)))
	}
}

func actualMySQLQuery(t *testing.T, s core.DatabaseServer) func(string) string {
	t.Helper()
	return func(sql string) string {
		t.Helper()
		out, e := mysqlQuery(t.Context(), s, sql)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
}

func actualMySQLData(t *testing.T, query func(string) string, prefix string) func() string {
	t.Helper()
	return func() string {
		t.Helper()
		return query("SELECT CONCAT_WS('|',(SELECT token FROM " + prefix + "qa_owner),(SELECT GROUP_CONCAT(CONCAT(id,':',HEX(label)) ORDER BY id) FROM " + prefix + "txn),(SELECT GROUP_CONCAT(CONCAT(id,':',HEX(label)) ORDER BY id) FROM " + prefix + "non_txn));\n")
	}
}

func bytesContainDump(raw []byte) bool {
	return strings.Contains(string(raw), "MySQL dump") && strings.Contains(string(raw), "CREATE TABLE")
}
