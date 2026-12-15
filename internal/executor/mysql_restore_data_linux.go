//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

type mysqlWholeRestoreRepair struct {
	SQLSHA string `json:"SQL_SHA256"`
	Phase  string `json:"phase"`
}

// Identity is immutable; the two independent, single-application repair
// receipts are persisted before any GRANT. No password, global privilege,
// role/proxy grant or mysql grant-table DML is replayed on the real target.
type mysqlWholeRestoreData struct {
	Format               int                            `json:"format"`
	ContextBinding       string                         `json:"context_binding"`
	AdministratorBinding string                         `json:"administrator_binding"`
	MaintenanceBinding   string                         `json:"maintenance_binding"`
	Before               mysqlRehearsalValidation       `json:"before_image"`
	CandidateSHA         string                         `json:"candidate_SHA256,omitempty"`
	Forward              *mysqlWholeRestoreRepair       `json:"forward_repair,omitempty"`
	Rollback             *mysqlWholeRestoreRepair       `json:"rollback_repair,omitempty"`
	Preservation         *mysqlWholeRestorePreservation `json:"preserved_before_replace,omitempty"`
}

type mysqlWholeRestoreDataFS struct {
	Authority           mysqlMaintenanceAuthorityFS
	Plans, Environments string
}

func mysqlWholeImageFingerprint(v mysqlRehearsalValidation) mysqlFingerprint {
	raw, _ := json.Marshal(v)
	return mysqlFingerprint{Sum: core.Hash(string(raw)), Rows: v.Rows}
}

func validMySQLWholeRestoreData(j mysqlOverwriteJournal) bool {
	if j.Restore == nil || j.Restore.Data == nil || j.Restore.Validation == nil || !core.WholeInstanceDatabaseRestore(j.Operation.Restore) || j.Restore.Plan.Format != 3 || j.Restore.Plan.Request.Privileges == nil || j.Restore.Plan.CurrentTargetAuthorization == nil || j.Restore.Plan.CurrentTargetAuthorization.Mode != mysqlAuthorizationDependencyInventory {
		return false
	}
	d := j.Restore.Data
	if d.Format == 1 && d.CandidateSHA != "" || d.Format == 2 && !validMySQLPrivilegeSHA(d.CandidateSHA) {
		return false
	}
	if d.Format != 1 && d.Format != 2 || !validMySQLPrivilegeSHA(d.ContextBinding) || d.ContextBinding != j.Restore.Plan.Request.Privileges.ContextBinding || !validMySQLPrivilegeSHA(d.AdministratorBinding) || !validMySQLPrivilegeSHA(d.MaintenanceBinding) || d.Before.Version != runtimecatalog.MySQLReportedVersion(j.Operation.Backup.Version) || d.Before.Database != j.Operation.Database.Name || !mysqlSchemaOption.MatchString(d.Before.CharacterSet) || !mysqlSchemaOption.MatchString(d.Before.Collation) || d.Before.CharacterSet != j.Charset || d.Before.Collation != j.Collation || !validMySQLPrivilegeSHA(d.Before.RowSum) || !validMySQLPrivilegeSHA(d.Before.DefinitionSHA256) || d.Before.Rows < 0 || d.Before.BaseTables < 0 || d.Before.NonTransactionalTables < 0 || d.Before.NonTransactionalTables > d.Before.BaseTables || j.Before != mysqlWholeImageFingerprint(d.Before) || len(j.Grants) != 0 {
		return false
	}
	if j.Imported.Sum != "" && (j.Restore.Validation == nil || j.Imported != mysqlWholeImageFingerprint(*j.Restore.Validation)) {
		return false
	}
	for _, r := range []*mysqlWholeRestoreRepair{d.Forward, d.Rollback} {
		if r != nil && (!validMySQLPrivilegeSHA(r.SQLSHA) || r.Phase != "applying" && r.Phase != "applied") {
			return false
		}
	}
	if d.Preservation != nil && !validMySQLWholeRestorePreservation(j) {
		return false
	}
	return true
}

func sameMySQLWholeRestoreDataIdentity(a, b *mysqlWholeRestoreData) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, y := *a, *b
	x.Forward, x.Rollback, y.Forward, y.Rollback = nil, nil, nil, nil
	x.Preservation, y.Preservation = nil, nil
	if x != y {
		return false
	}
	for _, pair := range [][2]*mysqlWholeRestoreRepair{{a.Forward, b.Forward}, {a.Rollback, b.Rollback}} {
		old, next := pair[0], pair[1]
		if old != nil && (next == nil || old.SQLSHA != next.SQLSHA || old.Phase == "applied" && next.Phase != "applied") {
			return false
		}
	}
	if a.Preservation != nil && !reflect.DeepEqual(a.Preservation, b.Preservation) {
		return false
	}
	return true
}

func readMySQLWholeRestoreContextAt(ctx context.Context, fs mysqlWholeRestoreDataFS, j mysqlOverwriteJournal, client mysqlBackupClient) (mysqlRehearsalPrivilegeContext, error) {
	var empty mysqlRehearsalPrivilegeContext
	if !validOverwriteJournal(j) || !validMySQLWholeRestoreData(j) || client.query == nil || client.command == nil || client.maintenance == nil {
		return empty, errors.New("整实例数据操作缺少原完整守卫和维护客户端")
	}
	env, e := readMySQLRestorePrivilegeEnvelopeAt(fs.Plans, j.Operation.JobID)
	if e != nil || env.Plan.Binding != j.Restore.Plan.Binding || env.Context.Binding != j.Restore.Data.ContextBinding || env.Context.Environment == nil || env.Context.Maintenance == nil || !client.maintenance.matches(env.Context.Maintenance) || env.Context.Maintenance.AdministratorBinding != j.Restore.Data.AdministratorBinding || env.Context.Maintenance.MaintenanceBinding != j.Restore.Data.MaintenanceBinding {
		return empty, errors.New("原完整数据计划、环境和维护归属缺失或变化")
	}
	if e = verifyRestoreEnvironmentPublicationAt(fs.Environments, env.Plan, env.Context); e != nil {
		return empty, e
	}
	if e = verifyMySQLWholeRestoreCandidateAt(fs.Plans, j); e != nil {
		return empty, e
	}
	found := false
	for _, schema := range env.Context.Environment.Schemas {
		if schema.Image.Database == j.Operation.Database.Name {
			if found || schema.Image != j.Restore.Data.Before {
				return empty, errors.New("原操作前图像与密封环境不一致")
			}
			found = true
		}
	}
	if !found || !reflect.DeepEqual(env.Plan.CurrentTargetAuthorization, env.Context.SourceAuthorization) {
		return empty, errors.New("原目标图像或授权来源缺失")
	}
	if client.maintenance.phase != "quiescent" {
		return empty, errors.New("原数据操作没有全实例静止阶段")
	}
	if e = client.maintenance.fence(ctx); e != nil {
		return empty, e
	}
	return env.Context, nil
}

// Verify the replacement separately, retaining every non-target image and the
// complete schema/FK inventory. Never compare a new target to its old image.
func verifyMySQLWholeRestoreEnvironment(c mysqlRehearsalPrivilegeContext, target string, want mysqlRehearsalValidation, client mysqlBackupClient) error {
	names, e := mysqlEnvironmentSchemaNames(client)
	if e != nil || c.Environment == nil || len(names) != len(c.Environment.Schemas) {
		return errors.New("原完整依赖数据库清单变化")
	}
	mode, e := client.query("SELECT @@GLOBAL.sql_mode;\n")
	if e != nil || mode != c.Environment.SQLMode {
		return errors.New("原全局SQL模式变化")
	}
	found := false
	for i, schema := range c.Environment.Schemas {
		if names[i] != schema.Image.Database {
			return errors.New("原依赖库名称变化")
		}
		expected := schema.Image
		if names[i] == target {
			expected = want
			found = true
		}
		actual, e := inspectMySQLSchemaImage(names[i], client.query, client.command)
		if e != nil {
			return e
		}
		if actual != expected {
			return errors.New("实际目标或非目标依赖图像与原计划不同")
		}
	}
	if !found {
		return errors.New("原环境没有唯一目标库")
	}
	return verifyMySQLEnvironmentForeignKeys(names, client.query)
}

// Accept only missing/subset routine grants for the exact replaced schema.
// All accounts/globals/other privileges must already be identical. Render only
// the original needed bits, using typed identifiers and no SHOW GRANTS text.
func mysqlWholeRestoreRoutineRepairSQL(want, actual mysqlRehearsalPrivilegeGraph, target string) (string, error) {
	bad := errors.New("授权差异超出目标例程丢失范围，未重放原全图权限")
	if want.Format != actual.Format || want.Mode != actual.Mode || !reflect.DeepEqual(want.Roots, actual.Roots) || !reflect.DeepEqual(want.Globals, actual.Globals) || len(want.Nodes) != len(actual.Nodes) {
		return "", bad
	}
	allowed := map[string]string{"Execute": "EXECUTE", "Alter Routine": "ALTER ROUTINE", "Grant": ""}
	statements := []string{}
	for i, node := range want.Nodes {
		if node.Account != actual.Nodes[i].Account {
			return "", bad
		}
		oldRows, currentRows := map[string]string{}, map[string]string{}
		filter := func(n mysqlAuthorizationNode, out map[string]string) ([]string, error) {
			canonical, _, e := parseMySQLAuthorizationNode(strings.Join(n.Rows, "\n"), n.Account, false)
			if e != nil || !reflect.DeepEqual(canonical, n) {
				return nil, bad
			}
			other := []string{}
			for _, row := range n.Rows {
				var f []any
				_ = json.Unmarshal([]byte(row), &f)
				if f[0] == "routine" && f[1] == target {
					key, _ := json.Marshal(f[:4])
					out[string(key)] = row
				} else {
					other = append(other, row)
				}
			}
			return other, nil
		}
		oldOther, e := filter(node, oldRows)
		if e != nil {
			return "", e
		}
		currentOther, e := filter(actual.Nodes[i], currentRows)
		if e != nil || !reflect.DeepEqual(oldOther, currentOther) {
			return "", bad
		}
		for key, row := range currentRows {
			old, exists := oldRows[key]
			if !exists {
				return "", bad
			}
			var got, w []any
			_ = json.Unmarshal([]byte(row), &got)
			_ = json.Unmarshal([]byte(old), &w)
			ps, g, e := mysqlRehearsalPrivilegeSet(got[4].(string), allowed)
			if e != nil {
				return "", e
			}
			wps, wg, e := mysqlRehearsalPrivilegeSet(w[4].(string), allowed)
			if e != nil || g && !wg {
				return "", bad
			}
			for _, p := range ps {
				found := false
				for _, wp := range wps {
					found = found || p == wp
				}
				if !found {
					return "", bad
				}
			}
		}
		for key, row := range oldRows {
			if currentRows[key] == row {
				continue
			}
			var f []any
			_ = json.Unmarshal([]byte(row), &f)
			schema, e := mysqlRehearsalQuotedObject(f[1].(string))
			if e != nil {
				return "", e
			}
			object, e := mysqlRehearsalQuotedObject(f[2].(string))
			if e != nil {
				return "", e
			}
			kind := f[3].(string)
			if kind != "FUNCTION" && kind != "PROCEDURE" {
				return "", bad
			}
			ps, g, e := mysqlRehearsalPrivilegeSet(f[4].(string), allowed)
			if e != nil {
				return "", e
			}
			statements = append(statements, mysqlRehearsalGrantSQL(ps, kind+" "+schema+"."+object, mysqlAccountNoBackslash(node.Account), g))
		}
	}
	sort.Strings(statements)
	sql := "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';\n" + strings.Join(statements, "")
	if len(sql) > 128<<10 {
		return "", errors.New("目标例程权限修复超过128KiB")
	}
	return sql, nil
}

func repairMySQLWholeRestoreRoutinesAt(ctx context.Context, base string, j *mysqlOverwriteJournal, c mysqlRehearsalPrivilegeContext, client mysqlBackupClient, rollback bool) error {
	observe := func() (mysqlRehearsalPrivilegeContext, error) {
		if e := client.maintenance.fence(ctx); e != nil {
			return mysqlRehearsalPrivilegeContext{}, e
		}
		return observeMySQLRehearsalPrivilegesProjected(j.Restore.Plan.Request, client.query, true, client.maintenance)
	}
	actual, e := observe()
	if e != nil {
		return e
	}
	prior := j.Restore.Data.Forward
	if rollback {
		prior = j.Restore.Data.Rollback
	}
	if prior != nil {
		if actual.GraphSHA256 != c.GraphSHA256 {
			return errors.New("原例程修复已提交或结果未知，未重放GRANT")
		}
		if prior.Phase == "applied" {
			return nil
		}
		prior.Phase = "applied"
		return saveOverwriteJournal(base, *j)
	}
	sql, e := mysqlWholeRestoreRoutineRepairSQL(c.Graph, actual.Graph, j.Operation.Database.Name)
	if e != nil {
		return e
	}
	r := &mysqlWholeRestoreRepair{SQLSHA: core.Hash(sql), Phase: "applying"}
	if rollback {
		j.Restore.Data.Rollback = r
	} else {
		j.Restore.Data.Forward = r
	}
	if e = saveOverwriteJournal(base, *j); e != nil {
		return e
	}
	_, commandErr := client.query(sql)
	actual, e = observe()
	if e != nil || actual.GraphSHA256 != c.GraphSHA256 {
		return errors.Join(commandErr, errors.New("原例程权限修复结果未完整核对，保留applying"))
	}
	r.Phase = "applied"
	return saveOverwriteJournal(base, *j)
}

func importMySQLWholeRestoreFile(client mysqlBackupClient, file *os.File, name, charset, collation, mode string) error {
	if !core.ValidDatabaseName(name) || !mysqlSchemaOption.MatchString(charset) || !mysqlSchemaOption.MatchString(collation) || len(mode) > 4096 || strings.ContainsAny(mode, "'\\\x00\r\n") {
		return errors.New("原数据恢复条件无效")
	}
	prefix := "SET SESSION sql_mode='" + mode + "';SET SESSION foreign_key_checks=0;DROP DATABASE IF EXISTS `" + name + "`;CREATE DATABASE `" + name + "` CHARACTER SET " + charset + " COLLATE " + collation + ";USE `" + name + "`;\n"
	return client.command("mysql", []string{"--binary-mode", "--local-infile=0"}, io.MultiReader(strings.NewReader(prefix), file), io.Discard)
}

func requireMySQLWholeRestoreQuiet(ctx context.Context, j mysqlOverwriteJournal, client mysqlBackupClient) error {
	if client.maintenance == nil {
		return errors.New("缺少原维护客户端")
	}
	g, e := readMySQLRestoreMaintenanceAt(client.maintenance.base, j.Operation.JobID)
	if e != nil || g.Phase != "quiescent" || g.Binding != j.Restore.Data.MaintenanceBinding {
		return errors.New("原全实例静止守卫缺失")
	}
	return verifyMySQLRestoreMaintenanceQuiet(ctx, g, func(c context.Context, sql string) (string, error) {
		if e := c.Err(); e != nil {
			return "", e
		}
		return client.query(sql)
	})
}

func verifyMySQLWholeRestoreImage(ctx context.Context, fs mysqlWholeRestoreDataFS, j mysqlOverwriteJournal, c mysqlRehearsalPrivilegeContext, client mysqlBackupClient, want mysqlRehearsalValidation) error {
	if e := client.maintenance.fence(ctx); e != nil {
		return e
	}
	return withMySQLEnvironmentReadLock(ctx, client, func() error {
		if e := verifyMySQLWholeRestoreEnvironment(c, j.Operation.Database.Name, want, client); e != nil {
			return e
		}
		actual, e := observeMySQLRehearsalPrivilegesProjected(j.Restore.Plan.Request, client.query, true, client.maintenance)
		if e != nil || actual.GraphSHA256 != c.GraphSHA256 {
			return errors.New("原完整权限图变化，未交付数据")
		}
		return client.maintenance.fence(ctx)
	})
}

// Called only after the caller has persisted the exact original plan, verified
// the private candidate and prepared the whole-instance/quiescent guard.
// Existing importing phases reconcile to the old image, never replay history.
func runMySQLWholeRestoreDataAt(ctx context.Context, fs mysqlWholeRestoreDataFS, op core.DatabaseOperation, client mysqlBackupClient) error {
	j, e := readOverwriteJournal(fs.Authority.Overwrites, op.JobID)
	if e != nil {
		return e
	}
	if !sameOverwriteOperation(j.Operation, op) || !validMySQLWholeRestoreData(j) {
		return errors.New("没有本次整实例完整数据守卫")
	}
	if j.Phase != "backup_ready" || j.Restore.Data.Preservation != nil {
		return recoverMySQLWholeRestoreDataAt(ctx, fs, &j, client)
	}
	c, e := readMySQLWholeRestoreContextAt(ctx, fs, j, client)
	if e != nil {
		return e
	}
	if e = verifyRestoreEnvironmentCurrentAt(ctx, fs.Plans, fs.Environments, j.Restore.Plan, client); e != nil {
		return e
	}
	f, b, e := openVerifiedBackup(ctx, fs.Authority.Backups, op.Backup)
	if e != nil {
		return e
	}
	defer f.Close()
	if !core.SameDatabaseBackup(b, op.Backup) {
		return errors.New("原历史归档变化")
	}
	if e = requireMySQLWholeRestoreQuiet(ctx, j, client); e != nil {
		return e
	}
	if e = transitionOverwrite(fs.Authority.Overwrites, &j, "importing"); e != nil {
		return e
	}
	_, charset, collation, mode, _, _ := mySQLRehearsalSchemaConditions(j.Restore.Plan.Request)
	if e = importMySQLWholeRestoreFile(client, f, op.Database.Name, charset, collation, mode); e == nil {
		e = repairMySQLWholeRestoreRoutinesAt(ctx, fs.Authority.Overwrites, &j, c, client, false)
	}
	if e == nil {
		e = verifyMySQLWholeRestoreImage(ctx, fs, j, c, client, *j.Restore.Validation)
	}
	if e != nil {
		originalErr := e
		latest, re := readOverwriteJournal(fs.Authority.Overwrites, op.JobID)
		if re != nil {
			return errors.Join(originalErr, re)
		}
		return errors.Join(originalErr, recoverMySQLWholeRestoreDataAt(ctx, fs, &latest, client))
	}
	j.Imported = mysqlWholeImageFingerprint(*j.Restore.Validation)
	if e = transitionOverwrite(fs.Authority.Overwrites, &j, "imported"); e != nil {
		return e
	}
	return recoverMySQLWholeRestoreDataAt(ctx, fs, &j, client)
}

func recoverMySQLWholeRestoreDataAt(ctx context.Context, fs mysqlWholeRestoreDataFS, j *mysqlOverwriteJournal, client mysqlBackupClient) error {
	if !validOverwriteJournal(*j) || !validMySQLWholeRestoreData(*j) {
		return errors.New("原整实例数据守卫无效")
	}
	var actual core.Database
	path := filepath.Join(fs.Authority.Config, j.Operation.Server.ID, "databases", j.Operation.Database.ID+".json")
	if e := mysqlMaintenancePrivateJSON(filepath.Dir(path), filepath.Base(path), 64<<10, &actual); e != nil {
		return e
	}
	// Successful create/migration jobs historically retained their initial
	// label and zero revision in Root's manifest. Use the same bounded logical
	// identity as admission and closure, without rewriting the original file.
	actual = normalizeLifecycleDatabase(actual)
	old, newDB := *j.Operation.PreviousDatabase, j.Operation.Database
	if !sameLifecycleDatabase(actual, old) && !sameLifecycleDatabase(actual, newDB) {
		return errors.New("原数据清单修订或身份变化")
	}
	if overwriteRecoveryAction(j.Phase) == "none" {
		want := old
		if j.Phase == "completed" {
			want = newDB
		}
		if !sameLifecycleDatabase(actual, want) {
			return errors.New("原最终数据清单变化")
		}
		return nil
	}
	scoped, e := withMySQLRollbackViewsAt(ctx, fs, *j, client)
	if e != nil {
		return e
	}
	client = scoped
	c, e := readMySQLWholeRestoreContextAt(ctx, fs, *j, client)
	if e != nil {
		return e
	}
	base := fs.Authority.Overwrites
	if j.Phase == "imported" {
		if e = verifyMySQLWholeRestoreImage(ctx, fs, *j, c, client, *j.Restore.Validation); e != nil {
			if sameLifecycleDatabase(actual, newDB) {
				return e
			}
			if e = transitionOverwrite(base, j, "rolling_back"); e != nil {
				return e
			}
			return recoverMySQLWholeRestoreDataAt(ctx, fs, j, client)
		}
		if e = requireMySQLWholeRestoreQuiet(ctx, *j, client); e != nil {
			return e
		}
		if sameLifecycleDatabase(actual, old) {
			writeErr := writeJSON(path, newDB)
			var visible core.Database
			if e = mysqlMaintenancePrivateJSON(filepath.Dir(path), filepath.Base(path), 64<<10, &visible); e != nil {
				return e
			}
			visible = normalizeLifecycleDatabase(visible)
			if sameLifecycleDatabase(visible, old) {
				if e = transitionOverwrite(base, j, "rolling_back"); e != nil {
					return e
				}
				return errors.Join(writeErr, recoverMySQLWholeRestoreDataAt(ctx, fs, j, client))
			}
			if !sameLifecycleDatabase(visible, newDB) {
				return errors.New("原新清单发布结果未知，未回滚")
			}
		}
		if e = syncImportDirectory(filepath.Dir(path)); e != nil {
			return e
		}
		return transitionOverwrite(base, j, "completed")
	}
	if !sameLifecycleDatabase(actual, old) {
		return errors.New("新数据修订已经发布，禁止回旧SQL")
	}
	if j.Phase == "prepared" || j.Phase == "secured" || j.Phase == "backup_ready" || j.Phase == "aborting" {
		if e = verifyMySQLWholeRestoreImage(ctx, fs, *j, c, client, j.Restore.Data.Before); e != nil {
			return e
		}
		if e = requireMySQLWholeRestoreQuiet(ctx, *j, client); e != nil {
			return e
		}
		if e = preserveMySQLWholeBeforeReplaceAt(base, j); e != nil {
			return e
		}
		if j.Phase != "aborting" {
			if e = transitionOverwrite(base, j, "aborting"); e != nil {
				return e
			}
		}
		if e = transitionOverwrite(base, j, "restored"); e != nil {
			return e
		}
		return transitionOverwrite(base, j, "rolled_back")
	}
	if j.Phase == "restored" {
		if e = verifyMySQLWholeRestoreImage(ctx, fs, *j, c, client, j.Restore.Data.Before); e != nil {
			return e
		}
		return transitionOverwrite(base, j, "rolled_back")
	}
	if j.Phase != "importing" && j.Phase != "rolling_back" {
		return errors.New("原整实例数据阶段不能恢复")
	}
	if j.Phase != "rolling_back" {
		if e = transitionOverwrite(base, j, "rolling_back"); e != nil {
			return e
		}
	}
	f, b, e := openVerifiedBackup(ctx, fs.Authority.Backups, j.Backup)
	if e != nil {
		return e
	}
	defer f.Close()
	if b.Provenance == nil {
		return errors.New("原操作前副本缺少真实SQL模式")
	}
	if e = requireMySQLWholeRestoreQuiet(ctx, *j, client); e != nil {
		return e
	}
	if e = importMySQLWholeRestoreFile(client, f, j.Operation.Database.Name, j.Charset, j.Collation, b.Provenance.SQLMode); e != nil {
		return e
	}
	if e = repairMySQLWholeRestoreRoutinesAt(ctx, base, j, c, client, true); e != nil {
		return e
	}
	if e = verifyMySQLWholeRestoreImage(ctx, fs, *j, c, client, j.Restore.Data.Before); e != nil {
		return e
	}
	if e = transitionOverwrite(base, j, "restored"); e != nil {
		return e
	}
	return transitionOverwrite(base, j, "rolled_back")
}
