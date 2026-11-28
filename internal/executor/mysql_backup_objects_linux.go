//go:build linux

package executor

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"strings"
)

func mysqlUTF8Literal(s string) string {
	return "CONVERT(X'" + hex.EncodeToString([]byte(s)) + "' USING utf8mb4)"
}

func validateMySQLRestoreDefinerRequirements(ctx context.Context, s core.DatabaseServer, b core.DatabaseBackup) error {
	if b.Provenance == nil {
		return nil
	}
	v, e := core.ParseDatabaseBackupStoredObjects(b.Provenance.StoredObjectsJSON)
	if e != nil || v == nil {
		return e
	}
	for _, a := range v.Definers {
		count, e := mysqlQuery(ctx, s, "SELECT COUNT(*) FROM mysql.user WHERE "+mysqlDefinerWhere(a)+";\n")
		if e != nil || count != "1" {
			return errors.New("目标实例缺少备份要求的定义者账号；尚未覆盖数据库，请先核对账号和授权")
		}
	}
	return nil
}

func captureMySQLBackupStoredObjects(ctx context.Context, s core.DatabaseServer, name string) (string, error) {
	return captureMySQLBackupStoredObjectsWithClient(name, managedMySQLBackupClient(ctx, s))
}
func captureMySQLBackupStoredObjectsWithClient(name string, client mysqlBackupClient) (string, error) {
	if !core.ValidDatabaseName(name) {
		return "", errors.New("存储对象数据库绑定无效")
	}
	query := "SELECT JSON_OBJECT('format',1,'views',(SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA='" + name + "'),'routines',(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='" + name + "'),'triggers',(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='" + name + "'),'events',(SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='" + name + "'));\n"
	raw, e := client.query(query)
	var v core.DatabaseBackupStoredObjects
	if e != nil || json.Unmarshal([]byte(raw), &v) != nil {
		return "", errors.New("无法完整核对实际存储对象数量")
	}
	raw, e = client.query("SELECT DISTINCT DEFINER FROM (SELECT BINARY DEFINER AS DEFINER FROM information_schema.VIEWS WHERE TABLE_SCHEMA='" + name + "' UNION SELECT BINARY DEFINER AS DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='" + name + "' UNION SELECT BINARY DEFINER AS DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='" + name + "' UNION SELECT BINARY DEFINER AS DEFINER FROM information_schema.EVENTS WHERE EVENT_SCHEMA='" + name + "') AS stored_definers ORDER BY DEFINER;\n")
	if e != nil {
		return "", e
	}
	v.Definers = []core.DatabaseBackupDefiner{}
	if raw != "" {
		for _, definer := range strings.Split(raw, "\n") {
			if len(v.Definers) >= 128 {
				return "", errors.New("备份定义者超过128个，未交付不完整来源清单")
			}
			// Resolve the actual mysql.user row. Splitting on @ would misparse legal
			// account names; missing or ambiguous accounts must not be guessed.
			rows, e := client.query("SELECT JSON_OBJECT('user',User,'host',Host) FROM mysql.user WHERE BINARY CONCAT(User,'@',Host)=BINARY " + mysqlUTF8Literal(definer) + ";\n")
			var a core.DatabaseBackupDefiner
			if e != nil || json.Unmarshal([]byte(rows), &a) != nil || !core.ValidDatabaseBackupDefiner(a) {
				return "", errors.New("备份定义者不存在或身份不唯一，未猜测账号或复制授权")
			}
			v.Definers = append(v.Definers, a)
		}
	}
	return core.EncodeDatabaseBackupStoredObjects(v)
}
