//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"path/filepath"
	"strings"
)

func mysqlDefinerWhere(a core.DatabaseBackupDefiner) string {
	return "BINARY User=BINARY " + mysqlUTF8Literal(a.User) + " AND BINARY Host=BINARY " + mysqlUTF8Literal(a.Host)
}
func mysqlAccountNoBackslash(a core.DatabaseBackupDefiner) string {
	return "'" + strings.ReplaceAll(a.User, "'", "''") + "'@'" + strings.ReplaceAll(a.Host, "'", "''") + "'"
}
func mysqlRehearsalGrantPattern(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "_", "\\_"), "%", "\\%")
}

// Only this already verified, networkless private mysqld receives locked copies.
// Original authentication and grants are never read, and no target account is
// changed by a restore. Database-scoped privileges are for rehearsal only.
func provisionMySQLRehearsalDefiners(ctx context.Context, dir string, p mysqlRehearsalPlan, rec *mysqlRehearsalRecord) error {
	_, accounts, e := mySQLRehearsalDefinerInventory(rec.Request)
	if e != nil || accounts == nil {
		return e
	}
	partial, e := mysqlRehearsalQuery(ctx, dir, p, true, "SELECT @@partial_revokes;\n")
	if e != nil || partial != "0" {
		return errors.New("私有演练授权模式未知，未建立定义者副本")
	}
	for _, a := range accounts {
		count, e := mysqlRehearsalQuery(ctx, dir, p, true, "SELECT COUNT(*) FROM mysql.user WHERE "+mysqlDefinerWhere(a)+";\n")
		if e != nil {
			return e
		}
		if count == "1" {
			if a.Host != "localhost" || a.User != "root" && a.User != "mysql.sys" && a.User != "mysql.session" && a.User != "mysql.infoschema" {
				return errors.New("私有演练存在未归属同名账号，未接管")
			}
			continue
		}
		if count != "0" {
			return errors.New("私有演练定义者身份不唯一")
		}
		sql := "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';CREATE USER " + mysqlAccountNoBackslash(a) + " IDENTIFIED BY '" + core.ID() + core.ID() + "' ACCOUNT LOCK;GRANT ALL PRIVILEGES ON `" + mysqlRehearsalGrantPattern(rec.Request.Database.Name) + "`.* TO " + mysqlAccountNoBackslash(a) + ";\n"
		if _, e = mysqlRehearsalQuery(ctx, dir, p, true, sql); e != nil {
			return e
		}
		rec.DefinerCopies = append(rec.DefinerCopies, a)
	}
	if e = writeJSON(filepath.Join(dir, "record.json"), rec); e != nil {
		return e
	}
	return validateMySQLRehearsalDefinerCopies(ctx, dir, p, *rec)
}

func validateMySQLRehearsalDefinerCopies(ctx context.Context, dir string, p mysqlRehearsalPlan, rec mysqlRehearsalRecord) error {
	_, accounts, e := mySQLRehearsalDefinerInventory(rec.Request)
	if e != nil {
		return e
	}
	if accounts == nil {
		if len(rec.DefinerCopies) > 0 {
			return errors.New("旧归档不能猜测定义者副本")
		}
		return nil
	}
	allowed := map[core.DatabaseBackupDefiner]bool{}
	for _, a := range accounts {
		allowed[a] = true
	}
	seen := map[core.DatabaseBackupDefiner]bool{}
	global := []string{"Select_priv", "Insert_priv", "Update_priv", "Delete_priv", "Create_priv", "Drop_priv", "Reload_priv", "Shutdown_priv", "Process_priv", "File_priv", "Grant_priv", "References_priv", "Index_priv", "Alter_priv", "Show_db_priv", "Super_priv", "Create_tmp_table_priv", "Lock_tables_priv", "Execute_priv", "Repl_slave_priv", "Repl_client_priv", "Create_view_priv", "Show_view_priv", "Create_routine_priv", "Alter_routine_priv", "Create_user_priv", "Event_priv", "Trigger_priv", "Create_tablespace_priv", "Create_role_priv", "Drop_role_priv"}
	for _, a := range rec.DefinerCopies {
		if !allowed[a] || seen[a] {
			return errors.New("演练定义者副本脱离原归档")
		}
		seen[a] = true
		where := mysqlDefinerWhere(a)
		query := "SELECT account_locked,CONCAT(" + strings.Join(global, ",") + ") FROM mysql.user WHERE " + where + ";SELECT COUNT(*) FROM mysql.global_grants WHERE " + where + ";SELECT COUNT(*),COALESCE(SUM(BINARY Db=BINARY " + mysqlUTF8Literal(mysqlRehearsalGrantPattern(rec.Request.Database.Name)) + " AND Grant_priv='N'),0) FROM mysql.db WHERE " + where + ";SELECT (SELECT COUNT(*) FROM mysql.tables_priv WHERE " + where + "),(SELECT COUNT(*) FROM mysql.procs_priv WHERE " + where + ");\n"
		got, e := mysqlRehearsalQuery(ctx, dir, p, true, query)
		want := "Y\t" + strings.Repeat("N", len(global)) + "\n0\n1\t1\n0\t0"
		if e != nil || got != want {
			return errors.New("演练定义者锁定、全局权限或本库授权范围变化，未声明核验通过")
		}
		roles, e := mysqlRehearsalQuery(ctx, dir, p, true, "SELECT (SELECT COUNT(*) FROM mysql.role_edges WHERE BINARY TO_USER=BINARY "+mysqlUTF8Literal(a.User)+" AND BINARY TO_HOST=BINARY "+mysqlUTF8Literal(a.Host)+"),(SELECT COUNT(*) FROM mysql.default_roles WHERE "+where+"),(SELECT COUNT(*) FROM mysql.proxies_priv WHERE "+where+");\n")
		if e != nil || roles != "0\t0\t0" {
			return errors.New("演练定义者出现角色或代理授权，未声明核验通过")
		}
	}
	for _, a := range accounts {
		if !seen[a] && (a.Host != "localhost" || a.User != "root" && a.User != "mysql.sys" && a.User != "mysql.session" && a.User != "mysql.infoschema") {
			return errors.New("演练缺少原归档要求的定义者副本")
		}
	}
	return nil
}
