//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func wholeDataJournalFixture(t *testing.T) (mysqlWholeRestoreDataFS, mysqlOverwriteJournal) {
	t.Helper()
	fs, op, _ := cleanupPendingAuthorityFixture(t, "completed")
	j, e := readOverwriteJournal(fs.Overwrites, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	g, e := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	before := *j.Restore.Validation
	before.Rows = 3
	before.RowSum = core.Hash("original actual rows")
	j.Restore.Data = &mysqlWholeRestoreData{Format: 1, ContextBinding: j.Restore.Plan.Request.Privileges.ContextBinding, AdministratorBinding: r.Binding, MaintenanceBinding: g.Binding, Before: before}
	j.Charset, j.Collation = before.CharacterSet, before.Collation
	j.Before = mysqlWholeImageFingerprint(before)
	j.Imported = mysqlWholeImageFingerprint(*j.Restore.Validation)
	j.Grants = nil
	if !validOverwriteJournal(j) {
		t.Fatal("whole data fixture invalid")
	}
	if e = writeJSON(filepath.Join(fs.Overwrites, op.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	return mysqlWholeRestoreDataFS{Authority: fs, Plans: privateFixtureDir(t), Environments: privateFixtureDir(t)}, j
}

func TestMySQLWholeDataJournalIdentityAndRepairReceipts(t *testing.T) {
	fs, j := wholeDataJournalFixture(t)
	for _, kind := range []string{"context", "before-image", "mixed-grants", "false-fingerprint", "missing-selected-validation", "legacy-confirmation"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(j)
			var bad mysqlOverwriteJournal
			_ = json.Unmarshal(raw, &bad)
			switch kind {
			case "context":
				bad.Restore.Data.ContextBinding = core.Hash("other")
			case "before-image":
				bad.Restore.Data.Before.RowSum = core.Hash("other")
			case "mixed-grants":
				bad.Grants = map[string][]string{"localhost": {"SELECT"}, "127.0.0.1": {"SELECT"}}
			case "false-fingerprint":
				bad.Imported.Sum = core.Hash("other")
			case "missing-selected-validation":
				bad.Restore.Validation = nil
			case "legacy-confirmation":
				bad.Operation.Restore.Format = 1
				bad.Operation.Restore.LockInstanceAccounts = false
				bad.Operation.Restore.DisconnectInstanceClients = false
			}
			if validOverwriteJournal(bad) {
				t.Fatal("ambiguous whole data journal accepted")
			}
		})
	}
	j.Restore.Data.Forward = &mysqlWholeRestoreRepair{SQLSHA: core.Hash("bound original repair"), Phase: "applying"}
	if e := saveOverwriteJournal(fs.Authority.Overwrites, j); e != nil {
		t.Fatal(e)
	}
	j.Restore.Data.Forward.Phase = "applied"
	if e := saveOverwriteJournal(fs.Authority.Overwrites, j); e != nil {
		t.Fatal(e)
	}
	j.Restore.Data.Forward.Phase = "applying"
	if e := saveOverwriteJournal(fs.Authority.Overwrites, j); e == nil {
		t.Fatal("applied original repair regressed")
	}
	j.Restore.Data.Forward.Phase = "applied"
	j.Restore.Data.Forward.SQLSHA = core.Hash("different SQL")
	if e := saveOverwriteJournal(fs.Authority.Overwrites, j); e == nil {
		t.Fatal("original SQL replaced")
	}
}

func TestMySQLWholeClosedDataDoesNotScanAcceptedWrites(t *testing.T) {
	fs, j := wholeDataJournalFixture(t)
	before, _ := os.ReadFile(filepath.Join(fs.Authority.Overwrites, j.Operation.JobID+".json"))
	client := mysqlBackupClient{query: func(string) (string, error) { t.Fatal("SQL after original data closure"); return "", nil }, command: func(string, []string, io.Reader, io.Writer) error {
		t.Fatal("archive replay after original data closure")
		return nil
	}}
	if e := recoverMySQLWholeRestoreDataAt(context.Background(), fs, &j, client); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(filepath.Join(fs.Authority.Overwrites, j.Operation.JobID+".json"))
	if string(before) != string(after) {
		t.Fatal("closed data record refreshed")
	}
	wrong := j.Operation.Database
	wrong.Revision++
	_ = writeJSON(filepath.Join(fs.Authority.Config, j.Operation.Server.ID, "databases", wrong.ID+".json"), wrong)
	if recoverMySQLWholeRestoreDataAt(t.Context(), fs, &j, client) == nil {
		t.Fatal("later revision accepted")
	}
}

func TestMySQLWholeRoutineRepairIsOnlyMissingOriginalTargetRights(t *testing.T) {
	account := core.DatabaseBackupDefiner{User: "read'er", Host: "localhost"}
	node := mysqlAuthorizationNode{Account: account, Rows: []string{authorizationIdentity(account), authorizationRows([]any{"routine", "target", "f`one", "FUNCTION", "Execute,Grant"})}}
	sort.Strings(node.Rows)
	want := mysqlRehearsalPrivilegeGraph{Format: 1, Mode: mysqlAuthorizationDependencyInventory, Roots: []core.DatabaseBackupDefiner{}, Globals: []any{"8.0.46", float64(1), float64(0), ""}, Nodes: []mysqlAuthorizationNode{node}}
	for _, kind := range []string{"missing", "subset", "same", "other-schema", "extra-routine", "extra-right", "identity", "global", "table-drift", "bad-row"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(want)
			var got mysqlRehearsalPrivilegeGraph
			_ = json.Unmarshal(raw, &got)
			n := &got.Nodes[0]
			switch kind {
			case "missing":
				n.Rows = []string{authorizationIdentity(account)}
			case "subset":
				n.Rows = []string{authorizationIdentity(account), authorizationRows([]any{"routine", "target", "f`one", "FUNCTION", "Execute"})}
			case "other-schema":
				n.Rows = []string{authorizationIdentity(account), authorizationRows([]any{"routine", "outside", "f`one", "FUNCTION", "Execute"})}
			case "extra-routine":
				n.Rows = append(n.Rows, authorizationRows([]any{"routine", "target", "other", "FUNCTION", "Execute"}))
			case "extra-right":
				n.Rows = []string{authorizationIdentity(account), authorizationRows([]any{"routine", "target", "f`one", "FUNCTION", "Execute,Alter Routine,Grant"})}
			case "identity":
				n.Rows[0] = authorizationRows([]any{"identity", account.User, account.Host, strings.Repeat("Y", len(mysqlAuthorizationGlobals)), "N", nil})
			case "global":
				got.Globals[2] = float64(1)
			case "table-drift":
				n.Rows = append(n.Rows, authorizationRows([]any{"table", "target", "t", "Select", ""}))
			case "bad-row":
				n.Rows = append(n.Rows, `["routine"]`)
			}
			sort.Strings(n.Rows)
			sql, e := mysqlWholeRestoreRoutineRepairSQL(want, got, "target")
			ok := kind == "missing" || kind == "subset" || kind == "same"
			if (e == nil) != ok {
				t.Fatal(kind, e)
			}
			if kind == "missing" || kind == "subset" {
				if !strings.Contains(sql, "ON FUNCTION `target`.`f``one`") || !strings.Contains(sql, "WITH GRANT OPTION") || strings.Contains(sql, "mysql.") || strings.Contains(sql, "CREATE USER") {
					t.Fatal("unsafe repair", sql)
				}
			}
			if kind == "same" && strings.Contains(sql, "GRANT") {
				t.Fatal("unchanged grant replayed")
			}
		})
	}
}

func TestMySQLWholeImportUsesSameFileAndConnectionScopedOptions(t *testing.T) {
	for _, mode := range []string{"STRICT_TRANS_TABLES", "bad'quote", "bad\\escape"} {
		t.Run(mode, func(t *testing.T) {
			f, e := os.CreateTemp(privateFixtureDir(t), "source")
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			_, _ = f.WriteString("-- original archive bytes\nSELECT 42;\n")
			_, _ = f.Seek(0, 0)
			calls := 0
			var got string
			c := mysqlBackupClient{command: func(tool string, args []string, input io.Reader, out io.Writer) error {
				calls++
				if tool != "mysql" || strings.Join(args, " ") != "--binary-mode --local-infile=0" {
					t.Fatal("expanded credential/options surface")
				}
				b, _ := io.ReadAll(input)
				got = string(b)
				return nil
			}}
			e = importMySQLWholeRestoreFile(c, f, "target", "utf8mb4", "utf8mb4_0900_ai_ci", mode)
			if mode != "STRICT_TRANS_TABLES" {
				if e == nil || calls != 0 {
					t.Fatal("untrusted mode executed")
				}
				return
			}
			if e != nil || calls != 1 || !strings.Contains(got, "SET SESSION foreign_key_checks=0;DROP DATABASE IF EXISTS `target`;") || !strings.HasSuffix(got, "-- original archive bytes\nSELECT 42;\n") || strings.Contains(got, "SET GLOBAL") {
				t.Fatal("archive/options changed", e)
			}
		})
	}
}
