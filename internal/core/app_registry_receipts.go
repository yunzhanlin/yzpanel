package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"local/panel/internal/appcatalog"
	"net/http"
)

type registryReceipt struct {
	AppID, Scope, Version, SHA256, Target, JobID, Provider string
}

type registryJobQueries interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}

func (s *Store) trackRegistryJob(item appcatalog.CatalogItem, scope, jobID string) error {
	return trackRegistryJobAt(s.DB, item, scope, jobID)
}

func trackRegistryJobAt(db registryJobQueries, item appcatalog.CatalogItem, scope, jobID string) error {
	if _, err := db.Exec(`INSERT INTO app_registry_pending(job_id,app_id,scope,version,sha256,target,provider,created_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(job_id) DO NOTHING`, jobID, item.ID, scope, item.Version, item.SHA256, item.Target, item.Provider, Now()); err != nil {
		return err
	}
	return matchRegistryJob(db, item, scope, jobID)
}

func matchRegistryJob(db registryJobQueries, item appcatalog.CatalogItem, scope, jobID string) error {
	var old registryReceipt
	err := db.QueryRow(`SELECT app_id,scope,version,sha256,target,provider FROM app_registry_pending WHERE job_id=?`, jobID).Scan(&old.AppID, &old.Scope, &old.Version, &old.SHA256, &old.Target, &old.Provider)
	if err != nil || old.AppID != item.ID || old.Scope != scope || old.Version != item.Version ||
		old.SHA256 != item.SHA256 || old.Target != item.Target || old.Provider != item.Provider {
		return errors.New("原任务的签名应用包绑定缺失或不一致")
	}
	return nil
}

func (s *Store) registryReceipts() (map[string]registryReceipt, error) {
	rows, err := s.DB.Query(`SELECT app_id,scope,version,sha256,target FROM app_registry_receipts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]registryReceipt{}
	for rows.Next() {
		var v registryReceipt
		if err = rows.Scan(&v.AppID, &v.Scope, &v.Version, &v.SHA256, &v.Target); err != nil {
			return nil, err
		}
		out[v.AppID+":"+v.Scope] = v
	}
	return out, rows.Err()
}

// A queued request is not an installation. Persist the receipt only after its
// real job succeeded; failures leave the previous version untouched.
func (a *Server) reconcileRegistryReceipts(ctx context.Context) error {
	return a.reconcileRegistryReceiptsFor(ctx, "", "")
}

// Country data can follow a successful WAF install before a store refresh.
// With a scope, commit only succeeded jobs for that exact application.
func (a *Server) reconcileRegistryReceiptsFor(ctx context.Context, appID, scope string) error {
	if (appID == "" || appID == "nginx-waf") && (scope == "" || scope == "nginx-waf") {
		if err := a.recoverWAFOperationsReceipts(ctx); err != nil {
			return err
		}
	}
	// Keep failed native updates' original signed pending identity for an
	// explicit retry. Exclude them from the bounded batch so old failures
	// cannot prevent newer successful jobs from receiving their receipts.
	rows, err := a.Store.DB.QueryContext(ctx, `SELECT p.job_id,p.app_id,p.scope,p.version,p.sha256,p.target,p.provider
		FROM app_registry_pending p LEFT JOIN runtime_jobs j ON j.id=p.job_id
		WHERE (p.provider='compose' OR j.state IN ('succeeded','failed')
		OR (j.state='needs_attention' AND CASE WHEN json_valid(j.payload) THEN json_type(j.payload,'$.signed_security') IS NULL ELSE 1 END))
		AND (?='' OR (p.app_id=? AND p.scope=? AND j.state='succeeded'))
		AND NOT (p.provider='runtime' AND j.state IN ('failed','needs_attention')
		AND EXISTS(SELECT 1 FROM app_registry_update_requests u WHERE u.job_id=p.job_id))
		ORDER BY p.created_at LIMIT 64`, appID, appID, scope)
	if err != nil {
		return err
	}
	var pending []registryReceipt
	for rows.Next() {
		var v registryReceipt
		if err = rows.Scan(&v.JobID, &v.AppID, &v.Scope, &v.Version, &v.SHA256, &v.Target, &v.Provider); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, v := range pending {
		state := ""
		if v.Provider == "compose" {
			socketInstall := v.AppID == "memcached" && v.Version == appcatalog.MemcachedUnixVersion
			if socketInstall && !a.Store.hasOriginalMemcachedInstallReceipt(ctx, v) {
				continue
			}
			var result DockerJobResult
			// The legacy Docker observer takes the mutation lock, whose pending
			// census includes this very installation. The original Socket job
			// instead exposes its independently verified, read-only Root result.
			path := registryComposeInstallJobPath(v.AppID, v.Version, v.JobID)
			if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, path, nil, &result) != nil ||
				result.ProjectID != v.Scope {
				continue
			}
			if socketInstall && (result.JobID != v.JobID || result.Kind != "compose" ||
				result.State != "succeeded" && result.State != "failed") {
				continue
			}
			state = result.State
		}
		tx, err := a.Store.DB.Begin()
		if err != nil {
			return err
		}
		if v.Provider != "compose" {
			var target, kind, raw string
			err = tx.QueryRow(`SELECT state,target_id,kind,payload FROM runtime_jobs WHERE id=?`, v.JobID).Scan(&state, &target, &kind, &raw)
			if err != nil {
				tx.Rollback()
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				return err
			}
			var p softwareActionPayload
			if securityRegistryTarget(target) && json.Unmarshal([]byte(raw), &p) == nil && p.Package != nil {
				item := p.Package.item(target, p.Version)
				if !p.Package.valid(target) || item.ID != v.AppID || item.Target != v.Target ||
					item.Version != v.Version || item.SHA256 != v.SHA256 || item.Provider != v.Provider ||
					v.Scope != target || (kind != "software_install" && kind != "software_update") {
					tx.Rollback()
					return errors.New("安全软件终态与原签名包绑定不一致")
				}
				if state == "needs_attention" {
					tx.Rollback()
					continue
				}
			}
		}
		if state != "succeeded" && state != "failed" && state != "needs_attention" {
			tx.Rollback()
			continue
		}
		if state == "succeeded" {
			var previous registryReceipt
			readErr := tx.QueryRow(`SELECT version,sha256 FROM app_registry_receipts WHERE app_id=? AND scope=?`, v.AppID, v.Scope).Scan(&previous.Version, &previous.SHA256)
			write := errors.Is(readErr, sql.ErrNoRows)
			if readErr == nil {
				cmp, valid := appcatalog.CompareVersions(v.Version, previous.Version)
				write = valid && cmp >= 0
				if cmp == 0 && v.SHA256 != previous.SHA256 {
					err = errors.New("相同应用版本的安装记录出现包冲突")
				}
			} else if !write {
				err = readErr
			}
			if err == nil && write {
				_, err = tx.Exec(`INSERT INTO app_registry_receipts(app_id,scope,version,sha256,target,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(app_id,scope) DO UPDATE SET version=excluded.version,sha256=excluded.sha256,target=excluded.target,updated_at=excluded.updated_at`, v.AppID, v.Scope, v.Version, v.SHA256, v.Target, Now())
			}
		}
		if err == nil {
			_, err = tx.Exec(`DELETE FROM app_registry_pending WHERE job_id=?`, v.JobID)
		}
		if err != nil {
			tx.Rollback()
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Keep settlement tied to the same retained, versioned request that produced
// the independent result. A bare project ID or an uncertain result is not a receipt.
func (s *Store) hasOriginalMemcachedInstallReceipt(ctx context.Context, want registryReceipt) bool {
	var actor, key string
	if !ValidID(want.JobID) || want.Target != "memcached-cache" ||
		s.DB.QueryRowContext(ctx, `SELECT actor_id,idempotency_key FROM app_registry_install_requests WHERE job_id=?`, want.JobID).Scan(&actor, &key) != nil {
		return false
	}
	binding, found, err := s.registryInstallBinding(want.AppID, actor, key)
	return err == nil && found && binding.JobID == want.JobID && binding.Provider == want.Provider &&
		binding.Scope == want.Scope && binding.Target == want.Target &&
		binding.Version == want.Version && binding.SHA256 == want.SHA256
}
