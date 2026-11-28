package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
)

const siteRecoveryPayloadKey = "root_site_recovery_id"

func siteRecoveryKind(kind string) bool {
	return kind == "switch_php" || kind == "configure_site" || kind == "enable_site" || kind == "disable_site" || kind == "archive_site" || kind == "restore_archive"
}
func siteRecoveryToken(payload string) string {
	var values map[string]json.RawMessage
	var id string
	if json.Unmarshal([]byte(payload), &values) == nil && json.Unmarshal(values[siteRecoveryPayloadKey], &id) == nil && ValidID(id) {
		return id
	}
	return ""
}
func hasFrozenSiteApply(payload string) bool {
	var values map[string]json.RawMessage
	return json.Unmarshal([]byte(payload), &values) == nil && len(values[siteApplyPayloadKey]) > 0
}

// Persist intent before any Root mutation. The complete original request stays
// frozen; a recovery token identifies this compensation separately from retry.
func (s *Store) QueueSiteRecovery(expected Job, actor string) (Job, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return Job{}, err
	}
	defer tx.Rollback()
	var j Job
	var siteStatus string
	var revision int64
	err = tx.QueryRow(`SELECT j.id,j.site_id,j.kind,j.state,j.payload,s.status,s.settings_revision FROM jobs j JOIN sites s ON s.id=j.site_id WHERE j.id=?`, expected.ID).Scan(&j.ID, &j.SiteID, &j.Kind, &j.State, &j.Payload, &siteStatus, &revision)
	if err != nil {
		return j, err
	}
	if !siteRecoveryKind(j.Kind) {
		return j, errors.New("该任务不支持网站事务恢复")
	}
	if siteRecoveryToken(j.Payload) != "" && (j.State == "queued" || j.State == "running") {
		return j, nil
	}
	if j.State != expected.State || j.Payload != expected.Payload || j.State != "failed" && j.State != "needs_attention" || siteStatus != "needs_attention" {
		return j, errors.New("任务或网站状态已变化，请刷新后核对")
	}
	var values map[string]json.RawMessage
	var in ApplyRequest
	if json.Unmarshal([]byte(j.Payload), &values) != nil || json.Unmarshal(values[siteApplyPayloadKey], &in) != nil || in.JobID != j.ID || in.Site.ID != j.SiteID || !ValidID(in.AttemptID) {
		return j, errors.New("原网站请求缺失或身份无效，保留原保护")
	}
	if in.Site.SettingsRevision != revision {
		return j, errors.New("网站设置版本已变化，不能恢复旧任务")
	}
	if !siteApplyKindMatches(in, j.Kind) {
		return j, errors.New("原网站任务与恢复操作类型不匹配")
	}
	if j.Kind == "restore_archive" {
		if _, err = checkedArchiveRestoreReservationState(tx, j, j.State); err != nil {
			return j, err
		}
	}
	values[siteRecoveryPayloadKey], _ = json.Marshal(ID())
	raw, err := json.Marshal(values)
	if err != nil {
		return j, err
	}
	message := "已持久保存核对请求；沿用原网站事务，恢复完成后再明确重试"
	if j.Kind == "archive_site" {
		message = "已保存归档核对请求；核对原文件和运行状态后，返回实际归档结果"
	} else if j.Kind == "restore_archive" {
		message = "已保存恢复核对请求；提交前中断则回到归档，已提交则继续原恢复，保留同一事务身份"
	}
	steps, _ := json.Marshal([]Step{{Time: Now(), Message: message}})
	if _, err = tx.Exec(`UPDATE jobs SET state='queued',payload=?,error='',steps=?,updated_at=? WHERE id=?`, string(raw), string(steps), Now(), j.ID); err != nil {
		return j, errors.New("网站已有其他执行任务，不能覆盖原操作")
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'job.site_recovery',?,'queued',?)`, actor, j.ID, Now()); err != nil {
		return j, err
	}
	j.State, j.Payload, j.RecoveryRequested = "queued", string(raw), true
	return j, tx.Commit()
}

func receiptIdentity(v SiteApplyOperation, in ApplyRequest) error {
	if v.ID != in.AttemptID || v.JobID != in.JobID || v.SiteID != in.Site.ID {
		return errors.New("网站执行回执身份不匹配")
	}
	if in.Operation == "restore_archive" && v.RequestSHA != SiteApplyRequestSHA(in) {
		return errors.New("归档恢复回执摘要与原请求不一致")
	}
	return nil
}

func (e *ExecutorClient) RecoverSitePersistent(ctx context.Context, s *Store, j Job, out *ApplyResult) error {
	id := siteRecoveryToken(j.Payload)
	in, err := s.frozenSiteApply(j.ID)
	if err != nil || id == "" || in.Site.ID != j.SiteID {
		return errors.Join(err, errors.New("网站恢复请求缺失或无效"))
	}
	for {
		var v SiteApplyOperation
		err = e.Call(ctx, http.MethodGet, "/v1/site-apply-operations/"+in.AttemptID, nil, &v)
		if err == nil {
			if err = receiptIdentity(v, in); err != nil {
				return err
			}
			if v.RecoveryID != id {
				err = e.Call(ctx, http.MethodPost, "/v1/site-apply-operations/"+in.AttemptID+"/recover", map[string]string{"job_id": j.ID, "recovery_id": id}, &v)
				if err == nil {
					if err = receiptIdentity(v, in); err != nil {
						return err
					}
					if v.RecoveryID != id {
						return errors.New("网站恢复回执身份不匹配")
					}
				}
			}
			if err == nil {
				switch v.State {
				case "succeeded":
					if v.Error != "" || !siteOperationSuccess(in, v.Result.Status) {
						return errors.New("网站核对成功回执无效")
					}
					*out = v.Result
					copy := v
					out.Receipt = &copy
					return nil
				case "failed", "needs_attention":
					closedStatus := v.Result.Status == "running" || v.Result.Status == "stopped"
					if in.Operation == "restore_archive" {
						closedStatus = v.Result.Status == "archived"
					}
					if v.Error == "" || v.Result.Restored && !closedStatus {
						return errors.New("网站恢复失败回执无效")
					}
					*out = v.Result
					copy := v
					out.Receipt = &copy
					return errors.New(v.Error)
				case "queued", "running":
				default:
					return errors.New("网站恢复状态无效")
				}
			}
		}
		var rejection *ExecutorHTTPError
		if errors.As(err, &rejection) && rejection.Status >= 400 && rejection.Status < 500 {
			return err
		}
		if err = waitSiteApplyObservation(ctx); err != nil {
			return err
		}
	}
}

type SiteRecoveryStatus struct {
	Required   bool   `json:"required"`
	CanRecover bool   `json:"can_recover"`
	Pending    bool   `json:"pending"`
	RootState  string `json:"root_state,omitempty"`
	Message    string `json:"message,omitempty"`
}

func (a *Server) siteRecoveryStatus(ctx context.Context, j Job) (SiteRecoveryStatus, error) {
	var out SiteRecoveryStatus
	if !siteRecoveryKind(j.Kind) {
		return out, nil
	}
	if siteRecoveryToken(j.Payload) != "" && (j.State == "queued" || j.State == "running") {
		out.Required, out.Pending = true, true
		out.Message = "正在核对网站、PHP 和进程状态；关闭窗口后任务仍会继续。"
		return out, nil
	}
	if j.State != "failed" && j.State != "needs_attention" {
		return out, nil
	}
	var site Site
	var err error
	if j.Kind == "restore_archive" {
		var state string
		if err = a.Store.DB.QueryRow(`SELECT status FROM sites WHERE id=?`, j.SiteID).Scan(&state); err != nil {
			return out, err
		}
		if state == "archived" {
			return SiteRecoveryStatus{Required: true, Message: "网站已回到归档，原任务仅供查看；需要再次恢复时重新核对归档资料。"}, nil
		}
		tx, lookup := a.Store.DB.Begin()
		if lookup != nil {
			return out, lookup
		}
		in, lookup := checkedArchiveRestoreReservationState(tx, j, j.State)
		lookup = errors.Join(lookup, tx.Rollback())
		if lookup != nil {
			return out, lookup
		}
		site, site.Status = in.Site, state
	} else {
		site, err = a.Store.Site(j.SiteID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		var state string
		if lookup := a.Store.DB.QueryRow(`SELECT status FROM sites WHERE id=?`, j.SiteID).Scan(&state); lookup == nil && state == "archived" {
			return SiteRecoveryStatus{Required: true, Message: "网站已归档，历史任务仅供查看，不能恢复或重试。"}, nil
		}
		return out, errors.New("原网站不存在，历史任务不能自动恢复")
	}
	if err != nil {
		return out, err
	}
	out.Required = site.Status == "needs_attention"
	if !hasFrozenSiteApply(j.Payload) {
		if out.Required {
			out.Message = "原事务快照未保存，需人工核对，不能自动恢复。"
		}
		return out, nil
	}
	in, err := a.Store.frozenSiteApply(j.ID)
	if err != nil {
		return out, err
	}
	var v SiteApplyOperation
	err = a.Executor.Call(ctx, http.MethodGet, "/v1/site-apply-operations/"+in.AttemptID, nil, &v)
	var missing *ExecutorHTTPError
	if errors.As(err, &missing) && missing.Status == 404 && !out.Required {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err = receiptIdentity(v, in); err != nil {
		return out, err
	}
	out.RootState = v.State
	out.Required = out.Required || v.State == "queued" || v.State == "running" || v.State == "needs_attention"
	out.CanRecover = out.Required && site.Status == "needs_attention" && v.CanRecover
	if out.Required {
		out.Message = "先核对并恢复原网站事务；恢复不会重复执行变更，完成后可明确重试。"
		if j.Kind == "archive_site" {
			out.Message = "核对归档任务：未完成的归档会尝试恢复原网站；文件已归档的任务会继续保存恢复资料。请以核对结果为准。"
		} else if j.Kind == "restore_archive" {
			out.Message = "核对原恢复事务：提交前中断则回到归档；已提交则继续原恢复。核对完成前保留域名、PHP 与网站资料保护。"
		}
	}
	if out.Required && !out.CanRecover {
		out.Message = "原网站操作尚在执行或完整恢复快照不可用，保留保护，需继续核对。"
	}
	return out, nil
}

func (a *Server) siteRecoveryRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/jobs/{id}/recovery", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		j, err := a.Store.Job(r.PathValue("id"))
		if err != nil {
			fail(w, 404, "任务不存在")
			return
		}
		out, err := a.siteRecoveryStatus(r.Context(), j)
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		send(w, 200, out)
	}))
	m.HandleFunc("POST /api/jobs/{id}/recover", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		j, err := a.Store.Job(r.PathValue("id"))
		if err != nil {
			fail(w, 404, "任务不存在")
			return
		}
		out, err := a.siteRecoveryStatus(r.Context(), j)
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		if !out.Pending && !out.CanRecover {
			fail(w, 409, "原任务暂不能自动恢复，请核对状态与完整快照")
			return
		}
		if _, err = a.Store.QueueSiteRecovery(j, u.Username); err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": j.ID})
	}))
}
