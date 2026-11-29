package core

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
)

type intrusionRecoveryRequestStatus struct {
	Found         bool   `json:"found"`
	JobID         string `json:"job_id,omitempty"`
	TransactionID string `json:"transaction_id"`
	PlanSHA256    string `json:"plan_sha256"`
	State         string `json:"state,omitempty"`
}

func (s *Store) lookupIntrusionRecoveryRequest(ctx context.Context, key, id, digest string) (intrusionRecoveryRequestStatus, error) {
	out := intrusionRecoveryRequestStatus{TransactionID: id, PlanSHA256: digest}
	settings, err := NormalizeIntrusionRecovery(map[string]any{
		"transaction_id": id, "plan_sha256": digest, "confirm": id,
	})
	if err != nil || !ValidID(key) {
		return out, errors.New("原恢复请求标识或摘要无效")
	}
	var target, kind, payload string
	err = s.DB.QueryRowContext(ctx, `SELECT id,target_id,kind,payload,state FROM runtime_jobs WHERE idempotency_key=?`, key).
		Scan(&out.JobID, &target, &kind, &payload, &out.State)
	if errors.Is(err, sql.ErrNoRows) {
		return intrusionRecoveryRequestStatus{TransactionID: id, PlanSHA256: digest}, nil
	}
	if err != nil {
		return intrusionRecoveryRequestStatus{}, err
	}
	stored, err := parseIntrusionRecoveryPayload(payload)
	if !intrusionRecoveryJob(target, kind) || err != nil || stored.Settings["transaction_id"] != settings["transaction_id"] ||
		stored.Settings["plan_sha256"] != settings["plan_sha256"] || !ValidID(out.JobID) || out.JobID == id {
		return intrusionRecoveryRequestStatus{}, errors.New("请求记录与原恢复事务不一致")
	}
	out.Found = true
	return out, nil
}

// Confirmation is checked before queuing. Root receives only the original
// transaction and digest; the recovery job's identity is bound separately.
func NormalizeIntrusionRecovery(raw map[string]any) (map[string]any, error) {
	id, idOK := raw["transaction_id"].(string)
	digest, digestOK := raw["plan_sha256"].(string)
	confirm, confirmOK := raw["confirm"].(string)
	decoded, err := hex.DecodeString(digest)
	if len(raw) != 3 || !idOK || !digestOK || !confirmOK || !ValidID(id) || confirm != id || err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != digest {
		return nil, errors.New("防入侵恢复必须精确确认原事务和完整小写摘要")
	}
	return map[string]any{"transaction_id": id, "plan_sha256": digest}, nil
}

func decodeIntrusionRecoveryBody(raw []byte) (map[string]any, error) {
	if len(raw) > 4096 || !hardeningObjectJSONShape(raw, []string{"settings"}) {
		return nil, errors.New("防入侵恢复请求字段缺失、重复或超限")
	}
	var body struct {
		Settings json.RawMessage `json:"settings"`
	}
	// The shared closed-object parser checks exact spelling and nested duplicate
	// keys before any normalization or SQL operation.
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	if !hardeningObjectJSONShape(body.Settings, []string{"transaction_id", "plan_sha256", "confirm"}) {
		return nil, errors.New("防入侵恢复设置字段缺失、重复或未知")
	}
	var settings map[string]any
	if err := json.Unmarshal(body.Settings, &settings); err != nil {
		return nil, err
	}
	if _, err := NormalizeIntrusionRecovery(settings); err != nil {
		return nil, err
	}
	return settings, nil
}

func (a *Server) intrusionRecoveryRoutes(m *http.ServeMux) {
	for _, endpoint := range []string{"inspection", "workspace"} {
		m.HandleFunc("GET /api/software/intrusion-prevention/"+endpoint, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			w.Header().Set("Cache-Control", "no-store")
			var out any
			if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/software/intrusion-prevention/"+endpoint, nil, &out); err != nil {
				fail(w, 503, "防入侵原事务或实际状态未完整核对")
				return
			}
			send(w, 200, out)
		}))
	}
	m.HandleFunc("GET /api/software/intrusion-prevention/recover/requests/{key}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 2 || len(query["transaction_id"]) != 1 || len(query["plan_sha256"]) != 1 {
			fail(w, 400, "必须提供唯一的原事务和完整摘要")
			return
		}
		status, err := a.Store.lookupIntrusionRecoveryRequest(r.Context(), r.PathValue("key"), query.Get("transaction_id"), query.Get("plan_sha256"))
		if err != nil {
			fail(w, 409, "无法核对原恢复请求")
			return
		}
		send(w, 200, status)
	}))
	m.HandleFunc("POST /api/software/intrusion-prevention/recover", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			fail(w, 400, "防入侵恢复请求过大或不完整")
			return
		}
		var settings map[string]any
		actorBound := wafInventoryJSONShape(raw, []string{"actor_id", "settings"})
		if actorBound {
			settings, err = decodeIntrusionActorBody(raw, u.ID, "recover")
		} else {
			settings, err = decodeIntrusionRecoveryBody(raw)
		}
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		var job string
		if actorBound {
			job, err = a.Store.queueIntrusionRequest("recover", settings, r.Header.Get("Idempotency-Key"), u)
		} else {
			job, err = a.Store.QueueSoftwareAction("intrusion-prevention", "recover", settings, r.Header.Get("Idempotency-Key"), u.Username)
		}
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": job})
	}))
}
