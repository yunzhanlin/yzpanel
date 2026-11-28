package core

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func outboundNamespaceFixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "panel.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{legacyOutboundChannelsDDL, legacyOutboundDeliveriesDDL, legacyOutboundBlocksDDL,
		`CREATE INDEX notification_delivery_due ON notification_deliveries(state,next_attempt_at)`,
		`INSERT INTO notification_channels VALUES('original-channel','original','example.invalid',X'001122',0,'[]',7,13,1,'old')`,
		`INSERT INTO notification_deliveries VALUES('original-delivery','original-channel',7,'original-event','{}','failed',2,3,0,503,'retained',4,5)`,
		`INSERT INTO notification_source_blocks VALUES('original-block','original-channel',7,'other-event',14,'monitor','warning',1,'source','blocked',2,0)`,
	} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return db, p
}

func namespaceSchema(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT type,name,tbl_name,COALESCE(sql,'') FROM sqlite_master ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	all := [][4]string{}
	for rows.Next() {
		var row [4]string
		if err = rows.Scan(&row[0], &row[1], &row[2], &row[3]); err != nil {
			t.Fatal(err)
		}
		all = append(all, row)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(all)
	return string(b)
}

func assertOutboundNamespaceRows(t *testing.T, db *sql.DB, prefix string) {
	t.Helper()
	var credential []byte
	var revision, attempts, status int
	var state string
	if err := db.QueryRow(`SELECT credential,revision FROM `+prefix+`notification_channels WHERE id='original-channel'`).Scan(&credential, &revision); err != nil || string(credential) != string([]byte{0, 17, 34}) || revision != 7 {
		t.Fatal("outbound credential or policy changed", err)
	}
	if err := db.QueryRow(`SELECT state,attempts,http_status FROM `+prefix+`notification_deliveries WHERE id='original-delivery'`).Scan(&state, &attempts, &status); err != nil || state != "failed" || attempts != 2 || status != 503 {
		t.Fatal("original delivery changed", err)
	}
	var channel string
	if err := db.QueryRow(`SELECT channel_id FROM notification_source_blocks WHERE id='original-block'`).Scan(&channel); err != nil || channel != "original-channel" {
		t.Fatal("original blocked-source record changed", err)
	}
}

func TestOutboundNamespacePreservesRecordsAndReplaysReadOnly(t *testing.T) {
	db, _ := outboundNamespaceFixture(t)
	if err := prepareOutboundNotificationNamespace(db); err != nil {
		t.Fatal(err)
	}
	assertOutboundNamespaceRows(t, db, "app_outbound_")
	var channelDDL, deliveryDDL string
	db.QueryRow(`SELECT sql FROM sqlite_master WHERE name='app_outbound_notification_channels'`).Scan(&channelDDL)
	db.QueryRow(`SELECT sql FROM sqlite_master WHERE name='app_outbound_notification_deliveries'`).Scan(&deliveryDDL)
	if channelDDL != outboundNamespacedDDL(legacyOutboundChannelsDDL) || deliveryDDL != outboundNamespacedDDL(legacyOutboundDeliveriesDDL) {
		t.Fatal("renamed schema differs")
	}
	var foreignTable string
	rows, err := db.Query(`PRAGMA foreign_key_list(notification_source_blocks)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, seq int
		var from, to, onUpdate, onDelete, match string
		if err = rows.Scan(&id, &seq, &foreignTable, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			t.Fatal(err)
		}
	}
	rows.Close()
	if foreignTable != "app_outbound_notification_channels" {
		t.Fatal("foreign key was not preserved", foreignTable)
	}
	before := namespaceSchema(t, db)
	if err = prepareOutboundNotificationNamespace(db); err != nil {
		t.Fatal(err)
	}
	if namespaceSchema(t, db) != before {
		t.Fatal("readback changed schema")
	}
	assertOutboundNamespaceRows(t, db, "app_outbound_")
}

func TestOutboundNamespaceUnknownDependenciesRemainUnchanged(t *testing.T) {
	for _, statement := range []string{
		`CREATE VIEW external_view AS SELECT * FROM notification_channels`,
		`CREATE TRIGGER external_trigger AFTER UPDATE ON notification_channels BEGIN SELECT 1; END`,
		`CREATE INDEX external_index ON notification_channels(name)`,
		`CREATE TABLE app_outbound_notification_channels(value TEXT)`,
		`DROP TABLE notification_deliveries`,
	} {
		t.Run(statement, func(t *testing.T) {
			db, _ := outboundNamespaceFixture(t)
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
			before := namespaceSchema(t, db)
			if err := prepareOutboundNotificationNamespace(db); err == nil {
				t.Fatal("unknown/conflicting state accepted")
			}
			if namespaceSchema(t, db) != before {
				t.Fatal("failed admission partially changed schema")
			}
			var credential []byte
			if err := db.QueryRow(`SELECT credential FROM notification_channels WHERE id='original-channel'`).Scan(&credential); err != nil || string(credential) != string([]byte{0, 17, 34}) {
				t.Fatal("original encrypted credential changed", err)
			}
		})
	}
}

func TestOutboundNamespaceCoreMailAndFreshDatabaseAreUnchanged(t *testing.T) {
	for _, mail := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "core-mail"}[mail], func(t *testing.T) {
			db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "panel.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if mail {
				if _, err = db.Exec(notificationChannelsDDL); err != nil {
					t.Fatal(err)
				}
			}
			before := namespaceSchema(t, db)
			if err = prepareOutboundNotificationNamespace(db); err != nil {
				t.Fatal(err)
			}
			if namespaceSchema(t, db) != before {
				t.Fatal("unrelated schema changed")
			}
		})
	}
}

func TestOpenStoreKeepsLegacyOutboundAlongsideCoreMail(t *testing.T) {
	db, path := outboundNamespaceFixture(t)
	db.Close()
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	assertOutboundNamespaceRows(t, s.DB, "app_outbound_")
	v, err := s.NotificationSettings()
	if err != nil || v.EmailEnabled || v.AlertEmail != "" {
		t.Fatal("migration enabled outbound mail", err)
	}
	var n int
	if err = s.DB.QueryRow(`SELECT count(*) FROM notification_deliveries`).Scan(&n); err != nil || n != 0 {
		t.Fatal("old outbound records were treated as Core mail", err)
	}
	before := namespaceSchema(t, s.DB)
	s.DB.Close()
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if strings.TrimSpace(namespaceSchema(t, s.DB)) != strings.TrimSpace(before) {
		t.Fatal("second open changed schema")
	}
	assertOutboundNamespaceRows(t, s.DB, "app_outbound_")
}
