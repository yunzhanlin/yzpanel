package core

import (
	"errors"
	"net/http"
)

// The executor guard emits this code before it invokes the submission handler.
const ComposeDispatchRefusedCode = "compose_dispatch_refused"

func (s *Store) recordRegistryComposeDispatchRefusal(prior registryInstallReplay) error {
	if prior.Provider != "compose" || !ValidID(prior.JobID) || !ValidID(prior.Scope) {
		return errors.New("原 Compose 请求身份无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	add, err := tx.Exec(`INSERT INTO app_registry_compose_dispatch_refusals(job_id,created_at)
		SELECT job_id,? FROM app_registry_install_requests
		WHERE job_id=? AND provider='compose' AND scope=? AND target=?`,
		Now(), prior.JobID, prior.Scope, prior.Target)
	if err != nil {
		return err
	}
	if count, err := add.RowsAffected(); err != nil || count != 1 {
		return errors.New("原 Compose 请求身份不可核对")
	}
	cleared, err := tx.Exec(`DELETE FROM app_registry_pending WHERE job_id=? AND provider='compose' AND scope=? AND target=?`,
		prior.JobID, prior.Scope, prior.Target)
	if err != nil {
		return err
	}
	if count, err := cleared.RowsAffected(); err != nil || count != 1 {
		return errors.New("原 Compose 待调度记录不可核对")
	}
	return tx.Commit()
}

func (s *Store) registryComposeDispatchRefused(job string) (bool, error) {
	var refused bool
	err := s.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_registry_compose_dispatch_refusals WHERE job_id=?)`, job).Scan(&refused)
	return refused, err
}

func sendRegistryComposeDispatchRefused(w http.ResponseWriter, prior registryInstallReplay) {
	w.Header().Set("Cache-Control", "no-store")
	send(w, http.StatusConflict, map[string]string{
		"error":  "执行器暂时无法调度安装。本次原请求已保留，执行器恢复后可重新发起安装。",
		"job_id": prior.JobID, "project_id": prior.Scope, "state": "not_dispatched",
	})
}
