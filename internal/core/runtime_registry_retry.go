package core

import (
	"database/sql"
	"errors"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
)

// Failed receipt reconciliation can remove the pending row. Only an explicit
// retry may restore it from the retained, byte-bound original install request.
// Status reads and replay never call this function or grant another attempt.
func restoreRuntimeRegistryInstallPending(tx *sql.Tx, job string) error {
	var key, actor, app string
	err := tx.QueryRow(`SELECT idempotency_key,actor_id,app_id FROM app_registry_install_requests WHERE job_id=?`, job).Scan(&key, &actor, &app)
	if errors.Is(err, sql.ErrNoRows) {
		return validateRuntimeRegistryUpdatePending(tx, job)
	}
	if err != nil {
		return err
	}
	var updates int
	if err = tx.QueryRow(`SELECT count(*) FROM app_registry_update_requests WHERE job_id=?`, job).Scan(&updates); err != nil || updates != 0 {
		return errors.New("原任务关联多个仓库请求，未重试")
	}
	b, found, err := registryInstallBindingAt(tx, app, actor, key)
	if err != nil || !found || b.JobID != job || b.Provider != "runtime" {
		return errors.New("原运行时签名安装请求不可核实，未重试")
	}
	return trackRegistryJobAt(tx, appcatalog.CatalogItem{
		ID: app, Version: b.Version, SHA256: b.SHA256,
		Target: b.Target, Provider: b.Provider,
	}, b.Scope, job)
}

// Update requests historically lack a payload digest. Retain their original
// pending binding on failure rather than reconstructing a lost signed target.
// An older missing binding needs a new, explicit package-review request.
func validateRuntimeRegistryUpdatePending(tx *sql.Tx, job string) error {
	var key, actor, app, version, digest, scope string
	err := tx.QueryRow(`SELECT idempotency_key,actor_id,app_id,version,sha256,scope FROM app_registry_update_requests WHERE job_id=?`, job).
		Scan(&key, &actor, &app, &version, &digest, &scope)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Direct native jobs have no signed application receipt.
	}
	if err != nil {
		return err
	}
	b, found, err := registryUpdateReplayAt(tx, app, actor, key, registryUpdateInput{version, digest})
	if err != nil || !found || b.JobID != job || b.Provider != "runtime" {
		return errors.New("原运行时签名更新请求不可核实，未重试")
	}
	target := scope
	if release, ok := runtimecatalog.Find(scope); ok && release.Family == "docker" && app == "docker-manager" {
		target = "docker-auto"
	}
	if err = matchRegistryJob(tx, appcatalog.CatalogItem{ID: app, Version: version, SHA256: digest, Target: target, Provider: "runtime"}, scope, job); err != nil {
		return errors.New("原签名更新的待确认记录缺失或不一致；保留原任务，请新建应用包核对请求")
	}
	return nil
}
