//go:build linux

package executor

import (
	"context"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func TestMySQLWholeDataHistoricalManifestLogicalIdentity(t *testing.T) {
	for _, status := range []string{"creating", "migrating", "ready"} {
		t.Run(status, func(t *testing.T) {
			fs, j := wholeDataJournalFixture(t)
			j.Phase = "rolled_back"
			old := *j.Operation.PreviousDatabase
			if old.Revision != 1 {
				t.Fatal("requires original successful create revision")
			}
			old.Status, old.Revision = status, 0
			path := filepath.Join(fs.Authority.Config, old.ServerID, "databases", old.ID+".json")
			if e := writeJSON(path, old); e != nil {
				t.Fatal(e)
			}
			before, _ := os.ReadFile(path)
			noSQL := mysqlBackupClient{query: func(string) (string, error) { t.Fatal("SQL on closed decision"); return "", nil }, command: func(string, []string, io.Reader, io.Writer) error {
				t.Fatal("archive replay on closed decision")
				return nil
			}}
			if e := recoverMySQLWholeRestoreDataAt(context.Background(), fs, &j, noSQL); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) {
				t.Fatal("logical normalization rewrote historical manifest")
			}
		})
	}
}

func TestMySQLWholeDataHistoricalManifestStillRejectsForeignIdentity(t *testing.T) {
	for _, field := range []string{"revision", "status", "id", "last-job", "username"} {
		t.Run(field, func(t *testing.T) {
			fs, j := wholeDataJournalFixture(t)
			j.Phase = "rolled_back"
			actual := *j.Operation.PreviousDatabase
			actual.Status, actual.Revision = "creating", 0
			path := filepath.Join(fs.Authority.Config, actual.ServerID, "databases", actual.ID+".json")
			switch field {
			case "revision":
				actual.Revision = 3
			case "status":
				actual.Status = "quarantined"
			case "id":
				actual.ID = core.ID()
			case "last-job":
				actual.LastJobID = core.ID()
			case "username":
				actual.Username = "db_" + core.ID()[:20]
			}
			if e := writeJSON(path, actual); e != nil {
				t.Fatal(e)
			}
			if e := recoverMySQLWholeRestoreDataAt(t.Context(), fs, &j, mysqlBackupClient{}); e == nil {
				t.Fatal("unrelated identity accepted")
			}
		})
	}
}
