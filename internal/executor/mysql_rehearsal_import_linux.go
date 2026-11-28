//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
)

type mysqlRehearsalValidation struct {
	Version                string `json:"version"`
	Database               string `json:"database"`
	CharacterSet           string `json:"character_set"`
	Collation              string `json:"collation"`
	BaseTables             int64  `json:"base_tables"`
	NonTransactionalTables int64  `json:"non_transactional_tables"`
	Views                  int64  `json:"views"`
	Routines               int64  `json:"routines"`
	Triggers               int64  `json:"triggers"`
	Events                 int64  `json:"events"`
	Rows                   int64  `json:"rows"`
	RowSum                 string `json:"row_sum"`
	DefinitionSHA256       string `json:"definition_sha256"`
}

// A successful isolated import produces a bound comparison image. It does not
// authorize DROP/CREATE on the original server or claim business acceptance.
func importMySQLRehearsalAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest) (mysqlRehearsalRecord, error) {
	return importMySQLRehearsalModeAt(ctx, base, backups, in, nil, nil)
}

// Opt-in internal integration; normal restore dispatch stays on its existing
// format until the whole guarded cutover contract is accepted.
func importMySQLRehearsalWithPrivilegesAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
	return importMySQLRehearsalModeAt(ctx, base, backups, in, &c, nil)
}

func importMySQLRehearsalModeAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest, c *mysqlRehearsalPrivilegeContext, checkpoint func() error) (mysqlRehearsalRecord, error) {
	return importMySQLRehearsalEnvironmentAt(ctx, base, backups, mysqlRestoreEnvironments, in, c, checkpoint)
}

func importMySQLRehearsalEnvironmentAt(ctx context.Context, base, backups, environments string, in mysqlRehearsalRequest, c *mysqlRehearsalPrivilegeContext, checkpoint func() error) (mysqlRehearsalRecord, error) {
	var environmentSQL *os.File
	if c != nil && c.Environment != nil {
		if err := verifyMySQLRehearsalPrivilegeReference(in, *c); err != nil {
			return mysqlRehearsalRecord{}, err
		}
		e, err := readMySQLEnvironmentAt(environments, in)
		if err != nil || e.Binding != c.Environment.Binding {
			return mysqlRehearsalRecord{}, errors.New("原依赖环境缺失或与原权限计划不同，未启动实例")
		}
		environmentSQL, err = openMySQLEnvironmentSQL(environments, in, e)
		if err != nil {
			return mysqlRehearsalRecord{}, err
		}
		defer environmentSQL.Close()
	}
	rec, err := prepareMySQLRehearsalModeAt(ctx, base, backups, in, c, nil, nil)
	if err != nil {
		return rec, err
	}
	p, _ := planMySQLRehearsal(in)
	dir := filepath.Join(base, in.AttemptID)
	lock, err := runtimeUseLock()
	if err != nil {
		return rec, err
	}
	defer lock.Close()
	fd, err := mysqlRehearsalLock(dir)
	if err != nil {
		return rec, err
	}
	defer fd.Close()
	rec, err = readMySQLRehearsal(dir, in)
	if err != nil {
		return rec, err
	}
	if rec, err = observeMySQLRehearsal(ctx, p, rec); err != nil {
		return rec, err
	}
	if rec.Phase == "validated" {
		actual, e := validateMySQLRehearsal(ctx, dir, p, in)
		if e != nil || rec.Validation == nil || actual != *rec.Validation {
			return rec, errors.New("原演练核验图像变化；没有重新导入")
		}
		return rec, nil
	}
	if rec.Phase != "ready" {
		return rec, errors.New("原演练不处于可导入阶段，未重放 SQL")
	}
	file, actual, err := openVerifiedBackup(ctx, backups, in.Backup)
	if err != nil {
		return rec, err
	}
	defer file.Close()
	if !core.SameDatabaseBackup(actual, in.Backup) {
		return rec, errors.New("原演练归档来源发生变化")
	}
	got, err := mysqlRehearsalQuery(ctx, dir, p, true, "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+in.Database.Name+"';\n")
	if err != nil || got != "0" {
		return rec, errors.New("独立演练中已存在同名库，拒绝覆盖或接管")
	}
	// Persist before the first SQL mutation. If the client/Root dies, this attempt
	// remains importing and is observed/stopped; it is never silently replayed.
	rec.Phase, rec.UpdatedAt = "importing", core.Now()
	if err = writeJSON(filepath.Join(dir, "record.json"), rec); err != nil {
		return rec, err
	}
	if c == nil {
		err = provisionMySQLRehearsalDefiners(ctx, dir, p, &rec)
	} else {
		err = applyMySQLRehearsalPrivileges(ctx, dir, p, rec, *c, false, checkpoint)
	}
	if err != nil {
		return rec, err
	}
	if environmentSQL != nil {
		if _, err = mysqlRehearsalQuery(ctx, dir, p, true, "SET GLOBAL sql_mode="+mysqlUTF8Literal(c.Environment.SQLMode)+";\n"); err != nil {
			return rec, err
		}
		if err = mysqlRehearsalCommand(ctx, dir, p, "mysql", true, []string{"--binary-mode", "--local-infile=0"}, environmentSQL, io.Discard); err != nil {
			return rec, err
		}
		if err = verifyPrivateMySQLEnvironment(ctx, dir, p, *c.Environment, ""); err != nil {
			return rec, err
		}
		// This database was created by the bound context import just verified
		// above. Foreign keys in other private schemas keep their definitions;
		// the explicit row-integrity check below rejects dangling references.
		if _, err = mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION foreign_key_checks=0;DROP DATABASE `"+in.Database.Name+"`;SET SESSION foreign_key_checks=1;\n"); err != nil {
			return rec, err
		}
	}
	_, charset, collation, mode, _, _ := mySQLRehearsalSchemaConditions(in)
	_, err = mysqlRehearsalQuery(ctx, dir, p, true, "SET GLOBAL sql_mode='"+mode+"';CREATE DATABASE `"+in.Database.Name+"` CHARACTER SET "+charset+" COLLATE "+collation+";\n")
	if err != nil {
		return rec, err
	}
	if err = mysqlRehearsalCommand(ctx, dir, p, "mysql", true, []string{"--binary-mode", "--local-infile=0", "--database=" + in.Database.Name}, file, io.Discard); err != nil {
		return rec, err
	}
	if c != nil {
		if err = applyMySQLRehearsalPrivileges(ctx, dir, p, rec, *c, true, nil); err != nil {
			return rec, err
		}
	}
	validation, err := validateMySQLRehearsal(ctx, dir, p, in)
	if err != nil {
		return rec, err
	}
	rec.Phase, rec.Validation, rec.UpdatedAt = "validated", &validation, core.Now()
	return rec, writeJSON(filepath.Join(dir, "record.json"), rec)
}

func validateMySQLRehearsal(ctx context.Context, dir string, p mysqlRehearsalPlan, in mysqlRehearsalRequest) (mysqlRehearsalValidation, error) {
	record, e := readMySQLRehearsal(dir, in)
	if e != nil {
		return mysqlRehearsalValidation{}, e
	}
	if record.Format == 2 {
		e = verifyMySQLRehearsalApplication(ctx, dir, p, record)
	} else {
		e = validateMySQLRehearsalDefinerCopies(ctx, dir, p, record)
	}
	if e != nil {
		return mysqlRehearsalValidation{}, e
	}
	if record.Format == 2 {
		c, err := readMySQLRehearsalPrivilegeContext(dir, in)
		if err != nil {
			return mysqlRehearsalValidation{}, err
		}
		if c.Environment != nil {
			if err = verifyPrivateMySQLEnvironment(ctx, dir, p, *c.Environment, in.Database.Name); err != nil {
				return mysqlRehearsalValidation{}, err
			}
		}
	}
	return inspectMySQLRestoreImage(in, func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }, func(tool string, args []string, input io.Reader, output io.Writer) error {
		return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, input, output)
	})
}

// The exact same row/DDL/table verification is used for the private rehearsal
// and the real target. No rewritten schema names or self-only target hash.
func inspectMySQLRestoreImage(in mysqlRehearsalRequest, query func(string) (string, error), command func(string, []string, io.Reader, io.Writer) error) (mysqlRehearsalValidation, error) {
	var v mysqlRehearsalValidation
	if err := mysqlRehearsalContract(in); err != nil {
		return v, err
	}
	v, err := inspectMySQLSchemaImage(in.Database.Name, query, command)
	if err != nil {
		return v, err
	}
	version, charset, collation, _, base, nonTxn := mySQLRehearsalSchemaConditions(in)
	if v.Version != version || v.Database != in.Database.Name || v.CharacterSet != charset || v.Collation != collation || base >= 0 && v.BaseTables != base || nonTxn >= 0 && v.NonTransactionalTables != nonTxn {
		return v, errors.New("独立演练的版本、字符集或存储引擎清单与归档来源不符")
	}
	objects, _, e := mySQLRehearsalDefinerInventory(in)
	if e != nil {
		return v, e
	}
	if objects != nil && (v.Views != objects.Views || v.Routines != objects.Routines || v.Triggers != objects.Triggers || v.Events != objects.Events) {
		return v, errors.New("演练视图、例程、触发器或事件数量与原归档不符")
	}
	return v, nil
}

// Also used for a current dependency schema, without inventing single-database
// backup provenance for a multi-schema archive.
func inspectMySQLSchemaImage(name string, query func(string) (string, error), command func(string, []string, io.Reader, io.Writer) error) (mysqlRehearsalValidation, error) {
	var v mysqlRehearsalValidation
	if !validMySQLEnvironmentSchemaName(name) {
		return v, errors.New("依赖数据库名称无效")
	}
	metadataSQL := "SELECT JSON_OBJECT('version',@@version,'database',SCHEMA_NAME,'character_set',DEFAULT_CHARACTER_SET_NAME,'collation',DEFAULT_COLLATION_NAME,'base_tables',(SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=SCHEMA_NAME AND TABLE_TYPE='BASE TABLE'),'non_transactional_tables',(SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=SCHEMA_NAME AND TABLE_TYPE='BASE TABLE' AND (ENGINE IS NULL OR ENGINE<>'InnoDB')),'views',(SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA=SCHEMA_NAME),'routines',(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=SCHEMA_NAME),'triggers',(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=SCHEMA_NAME),'events',(SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA=SCHEMA_NAME)) FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME=BINARY " + mysqlUTF8Literal(name) + ";\n"
	raw, err := query(metadataSQL)
	if err != nil || json.Unmarshal([]byte(raw), &v) != nil || v.Database != name {
		return v, errors.New("独立演练未能读取完整库对象摘要")
	}
	// Keep original schema names and all object classes. No SQL text rewriting,
	// omitted routines/events/triggers, or fake temp database names are used.
	w := &rowFingerprintWriter{}
	if err = command("mysqldump", []string{"--compact", "--no-create-info", "--skip-triggers", "--skip-extended-insert", "--skip-add-locks", "--hex-blob", "--skip-comments", "--set-gtid-purged=OFF", "--column-statistics=0", "--no-tablespaces", "--skip-lock-tables", "--", name}, nil, w); err != nil {
		return v, err
	}
	if len(w.pending) > 0 {
		return v, errors.New("独立演练行摘要输出不完整")
	}
	v.Rows, v.RowSum = w.rows, hex.EncodeToString(w.sum.FillBytes(make([]byte, 32)))
	h := sha256.New()
	if err = command("mysqldump", []string{"--no-data", "--routines", "--events", "--triggers", "--skip-comments", "--set-gtid-purged=OFF", "--column-statistics=0", "--no-tablespaces", "--skip-lock-tables", "--", name}, nil, h); err != nil {
		return v, err
	}
	v.DefinitionSHA256 = hex.EncodeToString(h.Sum(nil))
	raw, err = query("SELECT JSON_ARRAYAGG(TABLE_NAME) FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA=BINARY " + mysqlUTF8Literal(name) + " AND TABLE_TYPE='BASE TABLE';\n")
	var tables []string
	if err != nil || raw != "NULL" && json.Unmarshal([]byte(raw), &tables) != nil || int64(len(tables)) != v.BaseTables {
		return v, errors.New("无法完整取得演练表检查清单")
	}
	for _, table := range tables {
		if table == "" || len(table) > 256 || strings.ContainsRune(table, 0) {
			return v, errors.New("演练表名异常")
		}
		checked, e := query("CHECK TABLE `" + strings.ReplaceAll(name, "`", "``") + "`.`" + strings.ReplaceAll(table, "`", "``") + "`;\n")
		// CHECK TABLE may emit informational lines as well as its final status.
		if e != nil || !strings.HasSuffix(checked, "\tstatus\tOK") {
			return v, errors.New("独立演练表完整性检查未通过")
		}
	}
	return v, nil
}
