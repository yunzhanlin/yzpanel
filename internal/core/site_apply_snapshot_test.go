package core

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"testing"

	"modernc.org/sqlite"
)

type siteApplySnapshotDriver struct {
	sqlite.Driver
	writer    *sql.DB
	conflicts int
}

func (d *siteApplySnapshotDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return &siteApplySnapshotConn{Conn: conn, driver: d}, nil
}

type siteApplySnapshotConn struct {
	driver.Conn
	driver *siteApplySnapshotDriver
}

func (c *siteApplySnapshotConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, options)
}

func (c *siteApplySnapshotConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *siteApplySnapshotConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if query == "UPDATE jobs SET payload=? WHERE id=? AND state='running'" && c.driver.conflicts > 0 {
		// Commit a separate writer's change after the job read established a WAL snapshot.
		if _, err := c.driver.writer.ExecContext(ctx, "INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('admin','snapshot.fixture','','ok',?)", Now()); err != nil {
			return nil, err
		}
		c.driver.conflicts--
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func TestSiteApplyFreezeRecoversFromConcurrentSQLiteWriter(t *testing.T) {
	s, job, request := pendingSiteApply(t)
	writer := s.DB
	t.Cleanup(func() { writer.Close() })
	var seq int
	var schema, path string
	if err := writer.QueryRow("PRAGMA database_list").Scan(&seq, &schema, &path); err != nil || schema != "main" || path == "" {
		t.Fatal("fixture database unavailable", err)
	}
	d := &siteApplySnapshotDriver{writer: writer, conflicts: 2}
	name := "site_apply_snapshot_" + ID()
	sql.Register(name, d)
	db, err := sql.Open(name, path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	s.DB = db

	got, err := s.freezeSiteApply(job, request)
	if err != nil || !ValidID(got.AttemptID) || d.conflicts != 0 {
		t.Fatalf("freeze did not survive both competing commits: attempt=%q, remaining=%d, err=%v", got.AttemptID, d.conflicts, err)
	}
	reopened, err := s.frozenSiteApply(job.ID)
	if err != nil || SiteApplyRequestSHA(reopened) != SiteApplyRequestSHA(got) {
		t.Fatal("expected the committed request after conflict recovery", err)
	}
	request.Site.Domain = "different.localhost"
	saved, err := s.freezeSiteApply(job, request)
	if err != nil || SiteApplyRequestSHA(saved) != SiteApplyRequestSHA(got) {
		t.Fatal("existing committed attempt changed", err)
	}
}
