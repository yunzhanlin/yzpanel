//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// This is an in-memory recovery capability, never a request/CLI option. It only
// recognizes intermediate views in the already owned replacement database.
// All reads and the original data-recovery checks precede any DROP/import.
type mysqlRollbackViewScope struct {
	fs           mysqlWholeRestoreDataFS
	operationSHA string
	dataSHA      string
	backupSHA    string
	candidateSHA string
	job          string
	phase        string
}

func mysqlRollbackDataIdentity(v mysqlWholeRestoreData) string {
	v.Forward, v.Rollback, v.Preservation = nil, nil, nil
	raw, _ := json.Marshal(v)
	return core.Hash(string(raw))
}

func mysqlRollbackBackupIdentity(b core.DatabaseBackup) string {
	raw, _ := json.Marshal(b)
	return core.Hash(string(raw))
}

func bindMySQLRollbackViewsAt(ctx context.Context, fs mysqlWholeRestoreDataFS, j mysqlOverwriteJournal) (*mysqlRollbackViewScope, error) {
	if j.Phase != "importing" && j.Phase != "rolling_back" {
		return nil, nil // Preparation, publication and teardown stay strict.
	}
	if !validOverwriteJournal(j) || !validMySQLWholeRestoreData(j) {
		return nil, errors.New("回滚占位视图没有完整原事务")
	}
	if j.Restore.Data.Format == 1 {
		return nil, nil // Historical data-only fixtures never receive permission.
	}
	c, e := readMySQLWholeRestoreCandidateAt(fs.Plans, j)
	if e != nil {
		return nil, e
	}
	if c.Format == 1 {
		return nil, nil // No present-day backfill for an old candidate.
	}
	s := &mysqlRollbackViewScope{fs: fs, operationSHA: core.DatabaseRestoreOperationSHA256(j.Operation), dataSHA: mysqlRollbackDataIdentity(*j.Restore.Data), backupSHA: mysqlRollbackBackupIdentity(j.Backup), candidateSHA: j.Restore.Data.CandidateSHA, job: j.Operation.JobID, phase: j.Phase}
	if _, _, _, e = s.attest(ctx); e != nil {
		return nil, e
	}
	return s, nil
}

func (s *mysqlRollbackViewScope) attest(ctx context.Context) (mysqlOverwriteJournal, mysqlWholeRestoreCandidate, mysqlMaintenanceAdminRecord, error) {
	emptyJ, emptyC, emptyA := mysqlOverwriteJournal{}, mysqlWholeRestoreCandidate{}, mysqlMaintenanceAdminRecord{}
	bad := func() (mysqlOverwriteJournal, mysqlWholeRestoreCandidate, mysqlMaintenanceAdminRecord, error) {
		return emptyJ, emptyC, emptyA, errors.New("原回滚视图范围、图像、归档或维护归属变化")
	}
	if s == nil || ctx.Err() != nil {
		return bad()
	}
	j, e := readOverwriteJournal(s.fs.Authority.Overwrites, s.job)
	if e != nil || !validMySQLWholeRestoreData(j) || core.DatabaseRestoreOperationSHA256(j.Operation) != s.operationSHA || j.Phase != "importing" && j.Phase != "rolling_back" || s.phase == "rolling_back" && j.Phase != "rolling_back" || j.Restore.Data.Format != 2 || j.Restore.Data.Preservation != nil || mysqlRollbackDataIdentity(*j.Restore.Data) != s.dataSHA || mysqlRollbackBackupIdentity(j.Backup) != s.backupSHA || j.Restore.Data.CandidateSHA != s.candidateSHA {
		return bad()
	}
	c, e := readMySQLWholeRestoreCandidateAt(s.fs.Plans, j)
	if e != nil || c.Format != 2 || c.Views == nil {
		return bad()
	}
	a, e := readMySQLMaintenanceAdminAt(s.fs.Authority.Guards, s.job)
	if e != nil || a.Format != 2 || a.Phase != "ready" || a.Retirement != nil || !sameOverwriteOperation(a.Operation, j.Operation) || a.Binding != j.Restore.Data.AdministratorBinding {
		return bad()
	}
	g, e := readMySQLRestoreMaintenanceAt(s.fs.Authority.Guards, s.job)
	if e != nil || g.Phase != "quiescent" || g.Decision != nil || g.Binding != j.Restore.Data.MaintenanceBinding || !mysqlMaintenanceAdminMatchesGuard(a, g) {
		return bad()
	}
	var actual core.Database
	if e = mysqlMaintenancePrivateJSON(filepath.Join(s.fs.Authority.Config, j.Operation.Server.ID, "databases"), j.Operation.Database.ID+".json", 64<<10, &actual); e != nil || !sameLifecycleDatabase(normalizeLifecycleDatabase(actual), *j.Operation.PreviousDatabase) {
		return bad() // A later published revision cannot authorize old SQL.
	}
	if j.Backup.ID != j.Operation.JobID || j.Backup.DatabaseID != j.Operation.Database.ID || j.Backup.ServerID != j.Operation.Server.ID || j.Backup.Version != j.Operation.Backup.Version {
		return bad()
	}
	for _, want := range []core.DatabaseBackup{j.Operation.Backup, j.Backup} {
		f, observed, err := openVerifiedBackup(ctx, s.fs.Authority.Backups, want)
		if err != nil {
			return bad()
		}
		f.Close()
		if !core.SameDatabaseBackup(want, observed) {
			return bad()
		}
	}
	s.phase = j.Phase // Only importing -> rolling_back, never backwards.
	return j, c, a, nil
}

func mysqlRollbackViewColumnsMatch(views []mysqlRestoreViewColumns, name string, columns []string) bool {
	i := sort.Search(len(views), func(i int) bool { return views[i].Name >= name })
	return i < len(views) && views[i].Name == name && reflect.DeepEqual(views[i].Columns, columns)
}

// Inspect ALL owned views, not just a filtered target list. An external view,
// real query, changed column list or any other dependency keeps the guard shut.
func checkMySQLRollbackViewRows(raw, database string, views mysqlWholeRestoreViews) error {
	bad := func() error {
		return errors.New("原回滚管理员存在外部、未知或非密封常量占位视图")
	}
	if len(raw) > mysqlRestoreViewMetadataBytes {
		return bad()
	}
	if raw == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	if len(lines) > mysqlRestoreViewMetadataRows {
		return bad()
	}
	last := ""
	for _, line := range lines {
		var fields []string
		if json.Unmarshal([]byte(line), &fields) != nil || len(fields) != 5 || fields[0] != database || !validMySQLRestoreObjectIdentifier(fields[1]) || last != "" && last >= fields[1] || fields[3] != "DEFINER" || fields[4] != "NONE" {
			return bad()
		}
		columns, e := mysqlRestorePlaceholderColumns(fields[2])
		if e != nil || !mysqlRollbackViewColumnsMatch(views.Original, fields[1], columns) && !mysqlRollbackViewColumnsMatch(views.Selected, fields[1], columns) {
			return bad()
		}
		last = fields[1]
	}
	return nil
}

func (s *mysqlRollbackViewScope) dependencies(ctx context.Context, original mysqlMaintenanceAdminRecord, query mysqlRestoreQuery) error {
	j, candidate, a, e := s.attest(ctx)
	if e != nil || a.Binding != original.Binding || !sameOverwriteOperation(a.Operation, original.Operation) || query == nil {
		return errors.New("原回滚管理员与已绑定视图范围不一致")
	}
	definer := mysqlUTF8Literal(a.Administrator.User + "@localhost")
	where := mysqlDefinerWhere(a.Administrator)
	sql := "SELECT (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM information_schema.EVENTS WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM mysql.role_edges WHERE BINARY FROM_USER=BINARY " + mysqlUTF8Literal(a.Administrator.User) + " AND BINARY FROM_HOST=BINARY 'localhost')+(SELECT COUNT(*) FROM mysql.proxies_priv WHERE (" + where + ") OR (BINARY Proxied_user=BINARY " + mysqlUTF8Literal(a.Administrator.User) + " AND BINARY Proxied_host=BINARY 'localhost'));\n"
	count, e := query(ctx, sql)
	if e != nil || count != "0" {
		return errors.New("原回滚管理员仍被例程、触发器、事件、角色或代理引用")
	}
	raw, e := query(ctx, "SELECT JSON_ARRAY(TABLE_SCHEMA,TABLE_NAME,VIEW_DEFINITION,SECURITY_TYPE,CHECK_OPTION) FROM information_schema.VIEWS WHERE BINARY DEFINER=BINARY "+definer+" ORDER BY BINARY TABLE_SCHEMA,BINARY TABLE_NAME;\n")
	if e != nil {
		return errors.New("原回滚管理员视图引用无法完整读取")
	}
	if e = checkMySQLRollbackViewRows(raw, j.Operation.Database.Name, *candidate.Views); e != nil {
		return e
	}
	_, _, _, e = s.attest(ctx)
	return e // Metadata reads cannot hide a changed archive/guard publication.
}

func withMySQLRollbackViewsAt(ctx context.Context, fs mysqlWholeRestoreDataFS, j mysqlOverwriteJournal, client mysqlBackupClient) (mysqlBackupClient, error) {
	if client.maintenance != nil && client.maintenance.rollback != nil {
		scope := client.maintenance.rollback
		if scope.fs != fs || scope.operationSHA != core.DatabaseRestoreOperationSHA256(j.Operation) {
			return mysqlBackupClient{}, errors.New("回滚客户端不能换用其他事务或根目录")
		}
		if _, _, _, e := scope.attest(ctx); e != nil {
			return mysqlBackupClient{}, e
		}
		return client, nil // Retain monotonic phase observations across reentry.
	}
	scope, e := bindMySQLRollbackViewsAt(ctx, fs, j)
	if e != nil || scope == nil {
		return client, e
	}
	if client.maintenance == nil || client.maintenance.base != fs.Authority.Guards || core.DatabaseRestoreOperationSHA256(client.maintenance.operation) != scope.operationSHA || client.maintenance.phase != "quiescent" {
		return mysqlBackupClient{}, errors.New("回滚视图没有同一静止维护客户端")
	}
	projection := *client.maintenance // Never relax the caller's normal client.
	projection.rollback = scope
	client.maintenance = &projection
	return client, nil
}
