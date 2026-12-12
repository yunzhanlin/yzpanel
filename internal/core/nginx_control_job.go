package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
)

const nginxControlJobKind = "control_nginx"

type NginxControlRequest struct {
	Action           string `json:"action"`
	ExpectedRevision string `json:"expected_revision"`
}

func (in NginxControlRequest) Valid() bool {
	switch in.Action {
	case "start", "stop", "restart":
		return nginxServiceRevision.MatchString(in.ExpectedRevision)
	default:
		return false
	}
}

type NginxControlResult struct {
	Action           string `json:"action"`
	PreviousRevision string `json:"previous_revision"`
	Revision         string `json:"revision"`
	State            string `json:"state"`
	MainPID          int    `json:"main_pid"`
}

func (out NginxControlResult) ValidFor(in NginxControlRequest) bool {
	if !in.Valid() || out.Action != in.Action || out.PreviousRevision != in.ExpectedRevision ||
		out.Revision == in.ExpectedRevision || !nginxServiceRevision.MatchString(out.Revision) {
		return false
	}
	if in.Action == "stop" {
		return out.State == "inactive" && out.MainPID == 0
	}
	return out.State == "active" && out.MainPID > 1
}

type nginxControlPayload struct {
	Request        NginxControlRequest `json:"request"`
	ActorID        string              `json:"actor_id"`
	AccessRevision int64               `json:"access_revision"`
}

func (a *Server) queueNginxControl(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "操作 Nginx 服务需要完整主机管理权限")
		return
	}
	var in NginxControlRequest
	if !decode(w, r, &in) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if r.URL.RawQuery != "" || !in.Valid() || key == "" || len(key) > 128 {
		fail(w, http.StatusBadRequest, "请刷新 Nginx 服务状态后重新提交")
		return
	}
	payload := nginxControlPayload{Request: in, ActorID: u.ID, AccessRevision: access.Revision}
	id, err := a.Store.queueNginxControl(payload, key, u.Username)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	send(w, http.StatusAccepted, map[string]string{"job_id": id})
}

func (s *Store) queueNginxControl(payload nginxControlPayload, key, actor string) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var id, kind, original string
	err = tx.QueryRow(`SELECT id,kind,payload FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&id, &kind, &original)
	if err == nil {
		if kind != nginxControlJobKind || original != string(raw) {
			return "", errors.New("幂等键已用于其他请求")
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	id = ID()
	now := Now()
	result, err := tx.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,payload,idempotency_key,created_at,updated_at)
		SELECT ?,'nginx-service',?,'queued',?,?,?,?
		WHERE NOT EXISTS (SELECT 1 FROM runtime_jobs WHERE kind IN ('switch_nginx','control_nginx') AND state IN ('queued','running'))`,
		id, nginxControlJobKind, string(raw), key, now, now)
	if err != nil {
		return "", err
	}
	created, err := result.RowsAffected()
	if err != nil || created != 1 {
		return "", errors.New("已有 Nginx 服务或入口维护任务")
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,'nginx-service','queued',?)`,
		actor, "nginx.service."+payload.Request.Action, now); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func runNginxControlJob(ctx context.Context, s *Store, e *ExecutorClient, j Job) {
	var payload nginxControlPayload
	if j.TargetID != "nginx-service" || json.Unmarshal([]byte(j.Payload), &payload) != nil ||
		!payload.Request.Valid() || !ValidID(payload.ActorID) {
		_ = s.FinishRuntime(j, "Nginx 服务任务参数不可核对", nil)
		return
	}
	access, err := s.UserAccess(payload.ActorID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 || access.Revision != payload.AccessRevision {
		_ = s.FinishRuntime(j, "任务提交者的 Nginx 管理权限已变化", nil)
		return
	}
	var result NginxControlResult
	err = e.Call(ctx, http.MethodPost, "/v1/runtimes/nginx/service", payload.Request, &result)
	if ctx.Err() != nil {
		return
	}
	if err == nil && result.ValidFor(payload.Request) {
		message := "原生服务管理器与新工作进程监听均已核对"
		if result.Action == "stop" {
			message = "原生服务已停止，原主进程和工作进程均已退出"
		}
		_ = s.FinishRuntime(j, "", []Step{{Time: Now(), Message: message}})
		return
	}
	var rejection *ExecutorHTTPError
	if errors.As(err, &rejection) && rejection.Status == http.StatusConflict &&
		rejection.Code == "nginx_control_not_started" && rejection.OperationID == payload.Request.ExpectedRevision {
		_ = s.FinishRuntime(j, rejection.Message, nil)
		return
	}
	_ = s.finishRuntime(j, "Nginx 服务操作结果待核对，请刷新实际状态", nil, true)
}
