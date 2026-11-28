package core

import (
	"context"
	"database/sql"
	"errors"
)

type WAFEngineRequestStatus struct {
	Found          bool   `json:"found"`
	JobID          string `json:"job_id,omitempty"`
	NginxReleaseID string `json:"nginx_release_id"`
	State          string `json:"state,omitempty"`
}

// Read-only recovery for a browser that lost the queue response. Absence is
// only an observation; retry must retain the original target and key.
func (s *Store) lookupWAFEngineRequest(ctx context.Context, key, target string) (WAFEngineRequestStatus, error) {
	out := WAFEngineRequestStatus{NginxReleaseID: target}
	if !ValidID(key) || target == "" || !ValidWAFEngineNginxTarget(target) {
		return out, errors.New("原生构建请求标识或绑定目标无效")
	}
	var storedTarget, kind, payload string
	err := s.DB.QueryRowContext(ctx, `SELECT id,target_id,kind,payload,state FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&out.JobID, &storedTarget, &kind, &payload, &out.State)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFEngineRequestStatus{NginxReleaseID: target}, nil
	}
	if err != nil {
		return out, err
	}
	request, err := parseWAFEngineBuildPayload(payload)
	if err != nil || storedTarget != "nginx-waf" || kind != "waf_engine_build" || request.NginxReleaseID != target {
		return WAFEngineRequestStatus{}, errors.New("请求记录与原构建目标不一致，未重新提交")
	}
	out.Found = true
	return out, nil
}
