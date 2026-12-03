//go:build linux

package executor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func environmentFixture(t *testing.T) (mysqlRehearsalRequest, mysqlRehearsalPrivilegeContext) {
	t.Helper()
	in, c := emptyPrivilegeFixture(t)
	e := &mysqlRehearsalEnvironment{Format: 1, Basis: mysqlEnvironmentBasis, RequestBinding: mysqlRehearsalPrivilegeRequestBinding(in), StartedAt: core.Now(), CompletedAt: core.Now(), ReadLock: true, SQLMode: "STRICT_TRANS_TABLES", ToolVersion: "mysqldump  Ver " + in.Backup.Version + " for Linux", ToolSHA256: core.Hash("tool"), Bytes: 3, SHA256: core.Hash("sql"), Schemas: []mysqlRehearsalEnvironmentSchema{{Image: mysqlRehearsalValidation{Version: in.Backup.Version, Database: in.Database.Name, CharacterSet: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", BaseTables: 1, Rows: 2, RowSum: core.Hash("rows"), DefinitionSHA256: core.Hash("DDL")}, Objects: core.DatabaseBackupStoredObjects{Format: 1, Definers: []core.DatabaseBackupDefiner{}}}}}
	e.Binding = mysqlEnvironmentBinding(*e)
	c.Environment = e
	c.Binding = mysqlRehearsalPrivilegeBinding(c)
	var err error
	in.Privileges, err = mysqlRehearsalPrivilegeReferenceFor(in, c)
	if err != nil {
		t.Fatal(err)
	}
	return in, c
}

func TestMySQLEnvironmentBindsOriginalRequestAndTotalBudget(t *testing.T) {
	in, c := environmentFixture(t)
	original := *c.Environment
	for _, fault := range []string{"basis", "request", "read-lock", "time", "order", "duplicate", "version", "missing-primary", "system-schema", "total-bytes", "objects", "tool", "unknown-definer"} {
		t.Run(fault, func(t *testing.T) {
			raw, _ := json.Marshal(original)
			var e mysqlRehearsalEnvironment
			json.Unmarshal(raw, &e)
			switch fault {
			case "basis":
				e.Basis = "backup_history"
			case "request":
				e.RequestBinding = core.Hash("other")
			case "read-lock":
				e.ReadLock = false
			case "time":
				e.CompletedAt = "bad"
			case "order":
				e.Schemas = append(e.Schemas, e.Schemas[0])
				e.Schemas[1].Image.Database = "a"
			case "duplicate":
				e.Schemas = append(e.Schemas, e.Schemas[0])
			case "version":
				e.Schemas[0].Image.Version = "8.4.0"
			case "missing-primary":
				e.Schemas[0].Image.Database = "another"
			case "system-schema":
				e.Schemas[0].Image.Database = "mysql"
			case "total-bytes":
				e.Bytes = 4<<30 - in.Backup.Bytes + 1
			case "objects":
				e.Schemas[0].Objects.Views = 1
			case "tool":
				e.ToolVersion = "wrong version"
			case "unknown-definer":
				e.Schemas[0].Objects.Definers = []core.DatabaseBackupDefiner{{User: "missing", Host: "localhost"}}
			}
			e.Binding = mysqlEnvironmentBinding(e)
			changed := c
			changed.Environment = &e
			changed.Binding = mysqlRehearsalPrivilegeBinding(changed)
			if validateMySQLRehearsalPrivileges(in, changed) == nil {
				t.Fatal("changed dependency context accepted")
			}
		})
	}
	changed := c
	changed.Environment = nil
	changed.Binding = mysqlRehearsalPrivilegeBinding(changed)
	if verifyMySQLRehearsalPrivilegeReference(in, changed) == nil {
		t.Fatal("request reference did not bind environment")
	}
}

func TestMySQLEnvironmentArchiveFDRejectsChangedBytesAndUnknownPublication(t *testing.T) {
	in, c := environmentFixture(t)
	base := privateFixtureDir(t)
	e := *c.Environment
	if err := os.WriteFile(filepath.Join(base, in.AttemptID+".sql"), []byte("sql"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(base, in.AttemptID+".json"), e); err != nil {
		t.Fatal(err)
	}
	f, err := openMySQLEnvironmentSQL(base, in, e)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(f)
	f.Close()
	if string(raw) != "sql" {
		t.Fatal("verified FD not rewound")
	}
	if err = os.WriteFile(filepath.Join(base, in.AttemptID+".sql"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = openMySQLEnvironmentSQL(base, in, e); err == nil {
		t.Fatal("same-size changed SQL accepted")
	}
	queries := 0
	client := mysqlBackupClient{query: func(string) (string, error) { queries++; return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { queries++; return nil }}
	if _, err = captureMySQLEnvironmentAt(t.Context(), base, func() mysqlRehearsalRequest { v := in; v.Privileges = nil; return v }(), client); err == nil || queries != 0 {
		t.Fatal("existing damaged environment was recaptured", err, queries)
	}
}

func TestMySQLEnvironmentRealLockProtocolNeedsLiveClient(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "held-until-unlock", true: "lost-after-marker"}[lost], func(t *testing.T) {
			ended := make(chan struct{})
			calls := 0
			client := mysqlBackupClient{command: func(tool string, args []string, input io.Reader, out io.Writer) error {
				defer close(ended)
				calls++
				r := bufio.NewReader(input)
				s, e := r.ReadString('\n')
				if e != nil || !strings.Contains(s, "FLUSH TABLES WITH READ LOCK") || tool != "mysql" {
					return errors.New("wrong lock command")
				}
				if _, e = io.WriteString(out, "panel-dependency-lock-held\n"); e != nil {
					return e
				}
				if lost {
					return errors.New("lost original client")
				}
				s, e = r.ReadString('\n')
				if e != nil || s != "UNLOCK TABLES;\n" {
					return errors.New("missing explicit unlock")
				}
				return nil
			}}
			err := withMySQLEnvironmentReadLock(context.Background(), client, func() error {
				if lost {
					<-ended
				}
				return nil
			})
			if calls != 1 || (err != nil) != lost {
				t.Fatal("dead client accepted or command replayed", err, calls)
			}
		})
	}
}

func TestMySQLEnvironmentFKChecksCompositeNullableAndOrphans(t *testing.T) {
	metadata := `["main","child","fk",1,"a","ext` + "`" + `name","parent","x"]` + "\n" + `["main","child","fk",2,"b","ext` + "`" + `name","parent","y"]`
	for _, fault := range []string{"none", "orphan", "missing-column", "outside", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			raw := metadata
			if fault == "missing-column" {
				raw = strings.Split(metadata, "\n")[1]
			}
			if fault == "outside" {
				raw = strings.ReplaceAll(raw, "ext`name", "unbound")
			}
			if fault == "duplicate" {
				raw += "\n" + strings.Split(metadata, "\n")[1]
			}
			checks := 0
			err := verifyMySQLEnvironmentForeignKeys([]string{"main", "ext`name"}, func(sql string) (string, error) {
				if strings.HasPrefix(sql, "SELECT JSON_ARRAY(") {
					return raw, nil
				}
				checks++
				if !strings.Contains(sql, "c.`a`=p.`x` AND c.`b`=p.`y`") || !strings.Contains(sql, "c.`a` IS NOT NULL AND c.`b` IS NOT NULL") || !strings.Contains(sql, "`ext``name`.`parent`") {
					t.Fatal("FK identity or nullable tuple semantics lost", sql)
				}
				if fault == "orphan" {
					return "1", nil
				}
				return "0", nil
			})
			if (err == nil) != (fault == "none") || (fault == "none" && checks != 1) {
				t.Fatal("foreign key not fully checked", err, checks)
			}
		})
	}
}
