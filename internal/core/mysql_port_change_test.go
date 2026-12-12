package core

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func TestMySQLPortChangePreservesReservationUntilVerified(t *testing.T) {
	store := testStore(t)
	release, ok := runtimecatalog.Find("mysql-8.4.13.1")
	if !ok || store.RecordInstallation(release, "amd64") != nil {
		t.Fatal("missing MySQL runtime fixture")
	}
	server := DatabaseServer{ID: ID(), Name: "endpoint fixture", ReleaseID: release.ID, Port: 13356, Status: "stopped", CreatedAt: Now()}
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers VALUES (?,?,?,?,?,?)`, server.ID, server.Name, server.ReleaseID, server.Port, server.Status, server.CreatedAt); err != nil {
		t.Fatal(err)
	}
	op := DatabaseOperation{Server: server, Action: MySQLPortChangeAction, NewPort: 13357}
	job, err := store.QueueDatabase(op, "port-job", "admin")
	if err != nil {
		t.Fatal(err)
	}
	op.JobID = job
	if replay, err := store.QueueDatabase(op, "port-job", "admin"); err != nil || replay != job {
		t.Fatal("same request did not keep its original job", replay, err)
	}
	other := op
	other.NewPort++
	if _, err := store.QueueDatabase(other, "port-job", "admin"); err == nil {
		t.Fatal("a changed request reused the idempotency key")
	}
	candidate := DatabaseOperation{Action: "create_instance", Server: DatabaseServer{Name: "would claim port", Port: op.NewPort, ReleaseID: release.ID}}
	if _, err := store.QueueDatabase(candidate, "conflicting-server", "admin"); err == nil {
		t.Fatal("a second instance claimed the pending port")
	}
	setRunning := func() {
		t.Helper()
		if _, err := store.DB.Exec(`UPDATE mysql_jobs SET state='running' WHERE id=?`, job); err != nil {
			t.Fatal(err)
		}
	}
	setRunning()
	if err := store.FinishDatabase(op, DatabaseResult{State: "failed", Error: "response lost"}); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := store.DB.QueryRow(`SELECT state FROM mysql_jobs WHERE id=?`, job).Scan(&state); err != nil || state != "needs_attention" {
		t.Fatalf("uncertain adjustment was released: state=%q err=%v", state, err)
	}
	if _, err := store.QueueDatabase(candidate, "conflicting-after-loss", "admin"); err == nil {
		t.Fatal("an unconfirmed new port was released")
	}
	if _, err := store.QueueDatabase(DatabaseOperation{Action: "start_instance", Server: server}, "unsafe-start", "admin"); err == nil {
		t.Fatal("instance started before reconciliation")
	}
	if err := store.RetryDatabase(job, "admin"); err != nil {
		t.Fatal("cannot resume the exact original request", err)
	}
	setRunning()
	if err := store.FinishDatabase(op, DatabaseResult{State: "succeeded", ServerPort: op.NewPort, ServerStatus: "stopped"}); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishDatabase(op, DatabaseResult{State: "failed", ServerPort: server.Port}); err != nil {
		t.Fatal("duplicate result overwrote the prepared instance", err)
	}
	after, err := store.DatabaseServer(server.ID)
	if err != nil || after.Port != op.NewPort || after.Status != server.Status || after.ReleaseID != server.ReleaseID {
		t.Fatalf("committed MySQL endpoint does not match the receipt: %#v %v", after, err)
	}
	candidate.Server.Port = server.Port
	if _, err := store.QueueDatabase(candidate, "original-port-released", "admin"); err != nil {
		t.Fatal("original port remained reserved after a verified change", err)
	}
}

func TestMySQLPortChangeHTTPBindsAdministrationAndStoppedRevision(t *testing.T) {
	store := testStore(t)
	owner := accessUser(t, store, "mysql-port-owner", "admin", nil)
	delegate := accessUser(t, store, "mysql-port-delegate", "admin", []string{"databases"})
	release, ok := runtimecatalog.Find("mysql-8.4.13.1")
	if !ok || store.RecordInstallation(release, "amd64") != nil {
		t.Fatal("missing MySQL runtime fixture")
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers VALUES(?,?,?,?,?,?)`, id, "port HTTP fixture", release.ID, 13368, "running", Now()); err != nil {
		t.Fatal(err)
	}
	_, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(owner.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	path := "/api/databases/instances/" + id + "/port"
	const body = `{"expected_port":13368,"port":13369}`
	if w := request("POST", path, body, delegateCookie, delegateCSRF); w.Code != http.StatusForbidden {
		t.Fatal("delegated admin was allowed to change a host port", w.Code)
	}
	if w := request("POST", path, body, adminCookie, adminCSRF); w.Code != http.StatusConflict {
		t.Fatal("running instance allowed a port change", w.Code, w.Body.String())
	}
	if _, err := store.DB.Exec(`UPDATE mysql_servers SET status='stopped' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if w := request("POST", path, strings.Replace(body, "13368", "13360", 1), adminCookie, adminCSRF); w.Code != http.StatusConflict {
		t.Fatal("a stale expected port passed", w.Code, w.Body.String())
	}
	w := request("POST", path, body, adminCookie, adminCSRF)
	var response struct {
		JobID string `json:"job_id"`
	}
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &response) != nil || !ValidID(response.JobID) {
		t.Fatal("management route failed to return a durable job", w.Code, w.Body.String())
	}
}
