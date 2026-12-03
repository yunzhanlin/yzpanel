package core

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// The application branch used these names for encrypted outbound webhooks.
// Core's independent mail policy used the same names for a different schema.
// Preserve the former under its own namespace before running mail migrations.
// Never infer ownership from a numeric migration version shared by the forks.
const legacyOutboundChannelsDDL = `CREATE TABLE notification_channels(id TEXT PRIMARY KEY,name TEXT NOT NULL,endpoint_host TEXT NOT NULL,credential BLOB NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),kinds TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),watermark INTEGER NOT NULL DEFAULT 0,started_at INTEGER NOT NULL,updated_at TEXT NOT NULL)`
const legacyOutboundDeliveriesDDL = `CREATE TABLE notification_deliveries(id TEXT PRIMARY KEY,channel_id TEXT NOT NULL REFERENCES notification_channels(id),channel_revision INTEGER NOT NULL,event_id TEXT NOT NULL,payload TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','running','succeeded','failed','cancelled')),attempts INTEGER NOT NULL DEFAULT 0,next_attempt_at INTEGER NOT NULL DEFAULT 0,lease_until INTEGER NOT NULL DEFAULT 0,http_status INTEGER NOT NULL DEFAULT 0,error TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL,completed_at INTEGER NOT NULL DEFAULT 0,UNIQUE(channel_id,event_id))`
const legacyOutboundBlocksDDL = `CREATE TABLE notification_source_blocks(id TEXT PRIMARY KEY,channel_id TEXT NOT NULL REFERENCES notification_channels(id),channel_revision INTEGER NOT NULL,event_id TEXT NOT NULL,sequence INTEGER NOT NULL,kind TEXT NOT NULL,severity TEXT NOT NULL,event_created_at INTEGER NOT NULL,source_id TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('blocked','resolved')),created_at INTEGER NOT NULL,resolved_at INTEGER NOT NULL DEFAULT 0,UNIQUE(channel_id,event_id))`

func outboundNamespacedDDL(raw string) string {
	raw = strings.ReplaceAll(raw, "notification_channels", `"app_outbound_notification_channels"`)
	return strings.ReplaceAll(raw, "notification_deliveries", `"app_outbound_notification_deliveries"`)
}

// Fresh namespaced tables are emitted unquoted by CREATE TABLE; SQLite
// quotes names when migrating the exact older tables with ALTER TABLE.
// Accept only those two complete known DDL forms.
func knownOutboundNamespacedDDL(actual, legacy string) bool {
	quoted := outboundNamespacedDDL(legacy)
	fresh := strings.ReplaceAll(strings.ReplaceAll(quoted, `"app_outbound_notification_channels"`, "app_outbound_notification_channels"), `"app_outbound_notification_deliveries"`, "app_outbound_notification_deliveries")
	return actual == quoted || actual == fresh
}

func prepareOutboundNotificationNamespace(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT type,name,tbl_name,COALESCE(sql,'') FROM sqlite_master ORDER BY name`)
	if err != nil {
		return err
	}
	type object struct{ kind, name, table, ddl string }
	objects := map[string]object{}
	for rows.Next() {
		var v object
		if err = rows.Scan(&v.kind, &v.name, &v.table, &v.ddl); err != nil {
			rows.Close()
			return err
		}
		objects[v.name] = v
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	channels, old := objects["notification_channels"]
	deliveries, oldDeliveries := objects["notification_deliveries"]
	newChannels, renamed := objects["app_outbound_notification_channels"]
	newDeliveries, renamedDeliveries := objects["app_outbound_notification_deliveries"]
	if renamed != renamedDeliveries {
		return errors.New("应用通知命名空间不完整，未修改数据库")
	}
	if renamed && (!knownOutboundNamespacedDDL(newChannels.ddl, legacyOutboundChannelsDDL) || !knownOutboundNamespacedDDL(newDeliveries.ddl, legacyOutboundDeliveriesDDL)) {
		return errors.New("应用通知命名空间结构未知，未修改数据库")
	}
	if !old {
		if oldDeliveries {
			return errors.New("旧通知表不完整，未修改数据库")
		}
		return tx.Commit()
	}
	if channels.ddl == notificationChannelsDDL {
		// Existing Core mail policy; it is neither an outbound account nor an
		// instruction to enable or send anything.
		return tx.Commit()
	}
	if channels.ddl != legacyOutboundChannelsDDL || !oldDeliveries || deliveries.ddl != legacyOutboundDeliveriesDDL || renamed {
		return errors.New("旧通知表来源或目标冲突，未修改数据库")
	}
	allowed := map[string]string{
		"notification_channels":      legacyOutboundChannelsDDL,
		"notification_deliveries":    legacyOutboundDeliveriesDDL,
		"notification_delivery_due":  `CREATE INDEX notification_delivery_due ON notification_deliveries(state,next_attempt_at)`,
		"notification_source_blocks": legacyOutboundBlocksDDL,
	}
	for _, v := range objects {
		// SQLite rewrites dependent definitions on RENAME. An administrator's
		// unknown view/trigger/index is not authority for an automatic rewrite.
		references := strings.Contains(strings.ToLower(v.ddl), "notification_channels") || strings.Contains(strings.ToLower(v.ddl), "notification_deliveries")
		owned := v.table == "notification_channels" || v.table == "notification_deliveries"
		if !references && !owned {
			continue
		}
		if v.kind == "index" && v.ddl == "" && owned && strings.HasPrefix(v.name, "sqlite_autoindex_") {
			continue
		}
		if expected, ok := allowed[v.name]; !ok || v.ddl != expected {
			return fmt.Errorf("旧应用通知存在未知依赖 %s，未修改数据库", v.name)
		}
	}
	for _, statement := range []string{
		`ALTER TABLE notification_channels RENAME TO app_outbound_notification_channels`,
		`ALTER TABLE notification_deliveries RENAME TO app_outbound_notification_deliveries`,
	} {
		if _, err = tx.Exec(statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}
