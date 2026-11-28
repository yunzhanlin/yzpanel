//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"path/filepath"
	"sort"
	"strings"
)

func mysqlRehearsalClientUser(p mysqlRehearsalPlan) string {
	if p.Administrator != "" {
		return p.Administrator
	}
	return "root"
}

func mysqlRehearsalAdministratorPrivileges(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) ([]string, error) {
	if err := verifyMySQLRehearsalPrivilegeReference(in, c); err != nil {
		return nil, err
	}
	set := map[string]bool{"ROLE_ADMIN": true, "SYSTEM_USER": true, "SYSTEM_VARIABLES_ADMIN": true, "SESSION_VARIABLES_ADMIN": true}
	if strings.HasPrefix(in.Backup.Version, "8.0.") {
		set["SET_USER_ID"] = true
	} else if strings.HasPrefix(in.Backup.Version, "8.4.") {
		set["SET_ANY_DEFINER"], set["ALLOW_NONEXISTENT_DEFINER"] = true, true
	} else {
		return nil, errors.New("私有管理员尚无该精确MySQL系列的初始化契约")
	}
	for _, node := range c.Graph.Nodes {
		for _, row := range node.Rows {
			var f []any
			json.Unmarshal([]byte(row), &f)
			if f[0] == "dynamic" {
				set[f[1].(string)] = true
			}
		}
	}
	if len(set) > 512 {
		return nil, errors.New("私有管理员动态权限超过完整查询界限")
	}
	ps := []string{}
	for p := range set {
		if !mysqlRehearsalDynamicPrivilege.MatchString(p) {
			return nil, errors.New("原动态权限身份无效")
		}
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return ps, nil
}

func mysqlRehearsalAdministratorSQL(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, password string) (string, error) {
	if !validMySQLPrivilegeSHA(password) {
		return "", errors.New("私有管理员凭据无效")
	}
	ps, err := mysqlRehearsalAdministratorPrivileges(in, c)
	if err != nil {
		return "", err
	}
	a := mysqlAccountNoBackslash(core.DatabaseBackupDefiner{User: in.Privileges.Administrator, Host: "localhost"})
	static := []string{}
	for _, priv := range mysqlRehearsalGlobalPrivileges {
		if priv != "" {
			static = append(static, priv)
		}
	}
	// A fresh networkless server's bootstrap root is not a source account. It
	// becomes locked with a fresh private secret; source authentication is absent.
	return "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';CREATE USER " + a + " IDENTIFIED BY '" + password + "';GRANT " + strings.Join(static, ",") + " ON *.* TO " + a + " WITH GRANT OPTION;GRANT " + strings.Join(ps, ",") + " ON *.* TO " + a + " WITH GRANT OPTION;ALTER USER 'root'@'localhost' IDENTIFIED BY '" + core.ID() + core.ID() + "' ACCOUNT LOCK;\n", nil
}

func verifyMySQLRehearsalAdministrator(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, query mysqlAuthorizationQuery) error {
	ps, err := mysqlRehearsalAdministratorPrivileges(in, c)
	if err != nil {
		return err
	}
	a := core.DatabaseBackupDefiner{User: in.Privileges.Administrator, Host: "localhost"}
	where := mysqlDefinerWhere(a)
	sql := "SELECT CONCAT(" + strings.Join(mysqlAuthorizationGlobals, ",") + "),account_locked FROM mysql.user WHERE " + where + ";SELECT JSON_ARRAY(PRIV,WITH_GRANT_OPTION) FROM mysql.global_grants WHERE " + where + " ORDER BY BINARY PRIV;SELECT COUNT(*),COALESCE(SUM(account_locked='Y'),0) FROM mysql.user WHERE BINARY User=BINARY 'root' AND BINARY Host=BINARY 'localhost';\n"
	raw, err := query(sql)
	if err != nil {
		return err
	}
	lines := strings.Split(raw, "\n")
	if len(lines) != len(ps)+2 {
		return fmt.Errorf("原私有管理员动态权限清单行数变化（预期%d，实际%d），未接管或忽略多余权限", len(ps), len(lines)-2)
	}
	rootState := lines[len(lines)-1]
	rootRequired := !mysqlAuthorizationFullInventory(c.Graph.Mode)
	for _, n := range c.Graph.Nodes {
		if n.Account == (core.DatabaseBackupDefiner{User: "root", Host: "localhost"}) {
			rootRequired = true
		}
	}
	rootSafe := rootState == "1\t1" || !rootRequired && rootState == "0\t0"
	if lines[0] != strings.Repeat("Y", len(mysqlAuthorizationGlobals))+"\tN" || !rootSafe {
		return errors.New("原私有管理员权限或bootstrap root锁定尚未完整核对")
	}
	for i, p := range ps {
		var f []string
		if json.Unmarshal([]byte(lines[i+1]), &f) != nil || len(f) != 2 || f[0] != p || f[1] != "Y" {
			return errors.New("原私有管理员动态授权不完整或变化")
		}
	}
	return nil
}

// Caller attests the live private unit and holds its original attempt lock.
// The durable creating decision precedes SQL. A lost response is observation
// only: authenticate/verify the original administrator, never replay CREATE.
func ensureMySQLRehearsalAdministrator(dir string, in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, password string, rec *mysqlRehearsalRecord, bootstrap, authenticated mysqlAuthorizationQuery) error {
	if rec.Format != 2 || rec.Binding != mysqlRehearsalBinding(in) || !sameJournalValue(rec.Request, in) || verifyMySQLRehearsalPrivilegeReference(in, c) != nil {
		return errors.New("私有管理员初始化脱离原尝试")
	}
	if err := verifyMySQLRehearsalAdministrator(in, c, authenticated); err == nil {
		if rec.AdministratorPhase == "prepared" {
			return errors.New("管理员在原创建意图前已存在，拒绝接管")
		}
		rec.AdministratorPhase = "ready"
		rec.UpdatedAt = core.Now()
		return writeJSON(filepath.Join(dir, "record.json"), rec)
	}
	if rec.AdministratorPhase != "prepared" {
		return errors.New("原私有管理员创建结果未完整核实，仅保留原实例观察/清理，不重放SQL")
	}
	sql, err := mysqlRehearsalAdministratorSQL(in, c, password)
	if err != nil {
		return err
	}
	rec.AdministratorPhase, rec.AdministratorIntentSHA256, rec.UpdatedAt = "creating", core.Hash(sql), core.Now()
	if err = writeJSON(filepath.Join(dir, "record.json"), rec); err != nil {
		return err
	}
	_, _ = bootstrap(sql)
	if err = verifyMySQLRehearsalAdministrator(in, c, authenticated); err != nil {
		return errors.Join(errors.New("原私有管理员初始化尚未完整核对，保留creating且不重放"), err)
	}
	rec.AdministratorPhase, rec.UpdatedAt = "ready", core.Now()
	return writeJSON(filepath.Join(dir, "record.json"), rec)
}

func prepareMySQLRehearsalWithPrivilegesAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
	return prepareMySQLRehearsalModeAt(ctx, base, backups, in, &c, nil, nil)
}
