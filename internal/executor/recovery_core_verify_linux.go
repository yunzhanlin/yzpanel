//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"os/user"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// These tables contain credentials, administrator privileges and resource
// configuration. Operational history may legitimately advance once Core starts;
// a completed restore must not reapply its old database over those new writes.
var recoveryCoreStableTables = []string{
	"schema_migrations", "users", "account_security", "account_profiles", "account_recovery", "session_policy", "app_user_roles", "app_user_menus",
	"runtime_versions", "runtime_installations", "runtime_instances", "database_instances",
	"sites", "mysql_servers", "mysql_databases", "mysql_accounts", "mysql_database_lifecycle",
	"certificates", "panel_access", "schedules", "schedule_remotes", "schedule_scripts", "schedule_php_scripts", "schedule_mariadb_targets", "backup_remotes",
	"smtp_settings", "notification_settings", "notification_channels", "monitor_settings", "analytics_config",
	"mysql_restore_cleanup", "mysql_restore_no_work", "mysql_restore_recovery_requests", "schedule_run_contexts", "acme_external_bindings",
}

var recoverySQLIdentifier = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func recoveryCoreTableRows(ctx context.Context, db *sql.DB, table string) ([]string, [][]any, error) {
	if !recoverySQLIdentifier.MatchString(table) {
		return nil, nil, errors.New("invalid recovery table")
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return nil, nil, err
	}
	var columns []string
	for rows.Next() {
		var n, notnull, pk int
		var name, kind string
		var def any
		if err = rows.Scan(&n, &name, &kind, &notnull, &def, &pk); err != nil {
			break
		}
		if !recoverySQLIdentifier.MatchString(name) {
			err = errors.New("invalid recovered column")
			break
		}
		// Consuming a second factor advances its replay counter after login.
		if table == "account_security" && (name == "last_step" || name == "pending_secret" || name == "pending_expires") {
			continue
		}
		if table == "account_recovery" && name == "used_at" {
			continue
		}
		// Normal runtime discovery refreshes this observation time after Core
		// starts. Runtime identity, version, binary, architecture and lifecycle
		// status remain exact configuration checks.
		if table == "runtime_installations" && name == "detected_at" {
			continue
		}
		if table == "schedules" && (name == "last_run_at" || name == "next_run_at") {
			continue
		}
		if table == "backup_remotes" && (name == "last_test_at" || name == "last_error") {
			continue
		}
		columns = append(columns, name)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return nil, nil, err
	}
	if len(columns) == 0 {
		return nil, nil, nil
	}
	quoted := make([]string, len(columns))
	for i, n := range columns {
		quoted[i] = `"` + n + `"`
	}
	q := strings.Join(quoted, ",")
	rows, err = db.QueryContext(ctx, `SELECT `+q+` FROM "`+table+`" ORDER BY `+q+` LIMIT 10001`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	data := [][]any{}
	for rows.Next() {
		v := make([]any, len(columns))
		ptr := make([]any, len(v))
		for i := range v {
			ptr[i] = &v[i]
		}
		if err = rows.Scan(ptr...); err != nil {
			return nil, nil, err
		}
		for i, item := range v {
			if b, ok := item.([]byte); ok {
				v[i] = bytes.Clone(b)
			}
		}
		data = append(data, v)
		if len(data) > 10000 {
			return nil, nil, errors.New("recovered configuration exceeds verification bound")
		}
	}
	return columns, data, rows.Err()
}

func verifyRecoveryCoreDatabase(ctx context.Context, source, live []byte) error {
	want, e := openRecoverySnapshot(ctx, source)
	if e != nil {
		return e
	}
	defer want.Close()
	got, e := openRecoverySnapshot(ctx, live)
	if e != nil {
		return e
	}
	defer got.Close()
	if e = projectRecoveryMonitorMigration(ctx, want, got); e != nil {
		return e
	}
	if e = verifyRecoverySSHRequests(ctx, want, got); e != nil {
		return e
	}
	for _, table := range recoveryCoreStableTables {
		wc, wr, e := recoveryCoreTableRows(ctx, want, table)
		if e != nil {
			return e
		}
		gc, gr, e := recoveryCoreTableRows(ctx, got, table)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(wc, gc) || !reflect.DeepEqual(wr, gr) {
			return fmt.Errorf("recovered Core configuration differs: %s", table)
		}
	}
	return nil
}

// Project only the known 55 -> 68 migrations on private in-memory copies.
// Restored task authorities and schedule contexts remain exact stable rows; no
// newly inferred recovery permission or operational rewrite is projected.
// Version62 rebuilds schedules while retaining all original fields and references.
// All original migrations and stable configuration still require exact equality.
func projectRecoveryMonitorMigration(ctx context.Context, want, got *sql.DB) error {
	// Mainline application request ledgers use independent102/103/104
	// receipts. They do not replace the linear core schema sequence. All rows
	// (including those receipts) are still compared exactly below; unknown,
	// missing or rewritten independent receipts cannot be projected away.
	var sourceSchema, liveSchema int
	if err := want.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations WHERE version<100`).Scan(&sourceSchema); err != nil {
		return err
	}
	if err := got.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations WHERE version<100`).Scan(&liveSchema); err != nil {
		return err
	}
	if sourceSchema < 55 || sourceSchema > 68 || liveSchema < sourceSchema || liveSchema > 68 {
		return nil
	}
	if _, err := want.ExecContext(ctx, `PRAGMA query_only=OFF`); err != nil {
		return err
	}
	defer want.ExecContext(ctx, `PRAGMA query_only=ON`)
	var priorText string
	if err := want.QueryRowContext(ctx, `SELECT applied_at FROM schema_migrations WHERE version=?`, sourceSchema).Scan(&priorText); err != nil {
		return err
	}
	prior, err := time.Parse(time.RFC3339, priorText)
	if err != nil {
		return errors.New("invalid original monitoring migration time")
	}
	for version := sourceSchema + 1; version <= liveSchema; version++ {
		var appliedAt string
		if err = got.QueryRowContext(ctx, `SELECT applied_at FROM schema_migrations WHERE version=?`, version).Scan(&appliedAt); err != nil {
			return err
		}
		at, e := time.Parse(time.RFC3339, appliedAt)
		if e != nil || at.After(time.Now().Add(30*time.Second)) || at.Before(prior) {
			return errors.New("invalid recovered monitoring migration time")
		}
		switch version {
		case 56:
			err = core.MigrateMonitorAccounting(want, appliedAt)
		case 57:
			err = core.MigrateMonitorUtilization(want, appliedAt)
		case 58:
			err = core.MigrateNotificationPolicy(want, appliedAt)
		case 59:
			err = core.MigrateNotificationChannels(want, appliedAt)
		case 60:
			err = core.MigrateSSHChangeRequests(want, appliedAt)
		case 61:
			err = core.MigrateScheduleStatistics(want, appliedAt)
		case 62:
			err = core.MigrateMonthlySchedules(want, appliedAt)
		case 63:
			err = core.MigrateDatabaseBackupProvenance(want, appliedAt)
		case 64:
			err = core.MigrateDatabaseRestoreCleanup(want, appliedAt)
		case 65:
			err = core.MigrateDatabaseRestoreNoWork(want, appliedAt)
		case 66:
			err = core.MigrateDatabaseRestoreRecovery(want, appliedAt)
		case 67:
			err = core.MigrateScheduleRunContexts(want, appliedAt)
		case 68:
			err = core.MigrateACMEExternalBindings(want, appliedAt)
		default:
			return errors.New("unsupported monitoring migration")
		}
		if err != nil {
			return err
		}
		prior = at
	}
	tables := []string{"monitor_samples", "monitor_settings", "notification_settings"}
	if liveSchema >= 59 {
		tables = append(tables, "notifications", "notification_channels", "notification_mail_state", "notification_deliveries")
	}
	if liveSchema >= 60 {
		tables = append(tables, "security_ssh_requests")
	}
	if liveSchema >= 61 {
		tables = append(tables, "schedule_runs")
	}
	if liveSchema >= 62 {
		tables = append(tables, "schedules")
	}
	if liveSchema >= 63 {
		tables = append(tables, "mysql_backups")
	}
	if liveSchema >= 64 {
		tables = append(tables, "mysql_jobs", "mysql_restore_cleanup")
	}
	if liveSchema >= 65 {
		tables = append(tables, "mysql_restore_no_work")
	}
	if liveSchema >= 66 {
		tables = append(tables, "mysql_restore_recovery_requests")
	}
	if liveSchema >= 67 {
		tables = append(tables, "schedule_run_contexts")
	}
	if liveSchema >= 68 {
		tables = append(tables, "acme_external_bindings")
	}
	for _, table := range tables {
		var expectedDDL, actualDDL string
		if err = want.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&expectedDDL); err != nil {
			return err
		}
		if err = got.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&actualDDL); err != nil {
			return err
		}
		if expectedDDL != actualDDL {
			return errors.New("recovered monitoring schema differs from known migration")
		}
		if table == "schedules" || table == "schedule_runs" || table == "mysql_jobs" || table == "mysql_restore_cleanup" || table == "mysql_restore_no_work" || table == "mysql_restore_recovery_requests" || table == "schedule_run_contexts" || table == "acme_external_bindings" {
			expected, err := recoveryScheduleSchemaObjects(ctx, want, table)
			if err != nil {
				return err
			}
			actual, err := recoveryScheduleSchemaObjects(ctx, got, table)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(expected, actual) {
				return errors.New("recovered schedule indexes or triggers differ")
			}
		}
	}
	return nil
}

func recoveryScheduleSchemaObjects(ctx context.Context, db *sql.DB, table string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT type,name,sql FROM sqlite_master WHERE tbl_name=? AND type IN ('index','trigger') ORDER BY type,name", table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var kind, name string
		var ddl sql.NullString
		if err = rows.Scan(&kind, &name, &ddl); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%q/%q/%t/%q", kind, name, ddl.Valid, ddl.String))
	}
	return out, rows.Err()
}

func verifyRecoveryCoreCompletedAt(ctx context.Context, v verifiedSystemBundle, target, work string, uid, gid uint32) error {
	var j coreRecoveryJournal
	release, e := lockCompletedRecoveryPhase(work, "core-recovery.lock", "core-recovery.json", &j)
	if e != nil {
		return e
	}
	defer release()
	if j.Format != "panel-core-directory-transaction-v1" || j.Target != target || j.Report.SnapshotSHA256 != v.digest || j.Report.Phase != "applied" || !j.Report.CoreMetadataApplied || j.Report.WholeMachineRestored || j.New.UID != uid || j.New.GID != gid {
		return errors.New("original Core transaction is not applied")
	}
	d, e := coreRecoveryOpenDirectory(target)
	if e != nil {
		return e
	}
	defer d.Close()
	var st unix.Stat_t
	if unix.Fstat(int(d.Fd()), &st) != nil || uint64(st.Dev) != j.New.Device || st.Ino != j.New.Inode || st.Uid != uid || st.Gid != gid || st.Mode&07777 != 0750 {
		return errors.New("recovered Core directory identity changed")
	}
	for _, name := range []string{"credential-key", "panel.db"} {
		if unix.Fstatat(int(d.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != uid || st.Gid != gid || st.Mode&07777 != 0600 || uint64(st.Dev) != j.New.Files[name].Device || st.Ino != j.New.Files[name].Inode {
			return errors.New("recovered Core pair identity changed")
		}
	}
	fd, e := unix.Openat(int(d.Fd()), "credential-key", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "recovered key")
	key, e := io.ReadAll(io.LimitReader(f, 33))
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	sum := sha256.Sum256(key)
	if !bytes.Equal(key, v.files["var/lib/panel/credential-key"]) || hex.EncodeToString(sum[:]) != j.New.Files["credential-key"].SHA256 {
		return errors.New("recovered Core key changed")
	}
	live, e := readRecoveryTargetSQLite(ctx, target, uid)
	if e != nil {
		return e
	}
	return verifyRecoveryCoreDatabase(ctx, v.files["var/lib/panel/panel.db"], live)
}

func verifyRecoveryCorePhasePassword(ctx context.Context, bundle, password, work string) error {
	v, e := loadSystemRestoreBundlePassword(bundle, password)
	if e != nil {
		return e
	}
	a, e := user.Lookup("panel")
	if e != nil {
		return e
	}
	uid, e := strconv.ParseUint(a.Uid, 10, 32)
	if e != nil {
		return e
	}
	gid, e := strconv.ParseUint(a.Gid, 10, 32)
	if e != nil {
		return e
	}
	return verifyRecoveryCoreCompletedAt(ctx, v, "/var/lib/panel", work, uint32(uid), uint32(gid))
}
