package core

import (
	"database/sql"
	"errors"
	"net/http"
)

const MySQLPortChangeAction = "change_instance_port"

func ValidMySQLInstancePort(port int) bool { return port >= 13306 && port <= 13999 }

func (op DatabaseOperation) ValidPortChange() bool {
	if op.Action != MySQLPortChangeAction {
		return op.NewPort == 0
	}
	return ValidDatabaseServer(op.Server) && op.Server.Status == "stopped" &&
		ValidMySQLInstancePort(op.NewPort) && op.NewPort != op.Server.Port
}

// Keep the original port reserved by its instance until a verified result
// commits the new port. Other creates and changes may not claim either port.
func checkMySQLPortAvailability(tx *sql.Tx, port int, currentJob string) error {
	var reserved bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM mysql_servers WHERE port=?)
		OR EXISTS(SELECT 1 FROM mysql_jobs WHERE id<>? AND kind=? AND state IN('queued','running','needs_attention')
		AND json_extract(payload,'$.new_port')=?)`, port, currentJob, MySQLPortChangeAction, port).Scan(&reserved)
	if err != nil {
		return err
	}
	if reserved {
		return errors.New("端口已被 MySQL 实例或待交付任务预留")
	}
	return nil
}

func checkMySQLPortChange(tx *sql.Tx, op DatabaseOperation, currentJob string) error {
	var port int
	var release, state string
	if !op.ValidPortChange() {
		return errors.New("请在实例停止后选择不同的受管端口")
	}
	if err := tx.QueryRow(`SELECT port,release_id,status FROM mysql_servers WHERE id=?`, op.Server.ID).
		Scan(&port, &release, &state); err != nil {
		return err
	}
	if port != op.Server.Port || release != op.Server.ReleaseID || state != "stopped" {
		return errors.New("原实例端口、版本或停机状态已变化，请刷新")
	}
	return checkMySQLPortAvailability(tx, op.NewPort, currentJob)
}

func (a *Server) changeMySQLPort(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "修改 MySQL 端口限完整主机管理员")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "实例不存在")
		return
	}
	var in struct {
		ExpectedPort int `json:"expected_port"`
		Port         int `json:"port"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !ValidMySQLInstancePort(in.Port) || !ValidMySQLInstancePort(in.ExpectedPort) || in.Port == in.ExpectedPort {
		fail(w, http.StatusBadRequest, "请选择与当前不同的端口，范围为 13306–13999")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil {
		fail(w, http.StatusNotFound, "实例不存在")
		return
	}
	// The store verifies the original port and stopped state inside the
	// transaction. A retry of the same key may still read an already saved job.
	server.Port, server.Status = in.ExpectedPort, "stopped"
	a.queueDatabase(w, r, u, DatabaseOperation{Action: MySQLPortChangeAction, Server: server, NewPort: in.Port})
}
