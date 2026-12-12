package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

func parseIntrusionRecoveryPayload(raw string) (softwareActionPayload, error) {
	var payload softwareActionPayload
	invalid := errors.New("恢复任务原请求不可核对")
	if len(raw) > 4096 || json.Unmarshal([]byte(raw), &payload) != nil ||
		payload.Version != "" || len(payload.Settings) != 2 {
		return payload, invalid
	}
	fields := []string{"settings", "version"}
	if payload.IntrusionDispatch != "" {
		if payload.IntrusionDispatch != "prepared" && payload.IntrusionDispatch != "sent" {
			return payload, invalid
		}
		fields = append(fields, "intrusion_dispatch")
	}
	var fieldsRaw map[string]json.RawMessage
	if !hardeningObjectJSONShape([]byte(raw), fields) || json.Unmarshal([]byte(raw), &fieldsRaw) != nil ||
		string(fieldsRaw["version"]) != `""` ||
		!hardeningObjectJSONShape(fieldsRaw["settings"], []string{"transaction_id", "plan_sha256"}) {
		return payload, invalid
	}
	id, idOK := payload.Settings["transaction_id"].(string)
	digest, digestOK := payload.Settings["plan_sha256"].(string)
	if !idOK || !digestOK || !ValidID(id) || !validLowerSHA256(digest) {
		return payload, invalid
	}
	return payload, nil
}

func runIntrusionRecoveryJob(ctx context.Context, s *Store, e *ExecutorClient, j Job) {
	finish := func(detail string, steps []Step, uncertain bool) {
		if ctx.Err() == nil {
			_ = s.finishRuntime(j, detail, steps, uncertain)
		}
	}
	payload, err := parseIntrusionRecoveryPayload(j.Payload)
	if err != nil || !ValidID(j.ID) || payload.Settings["transaction_id"] == j.ID {
		finish("恢复任务原请求不可核对", nil, true)
		return
	}
	if state, bound, err := s.intrusionBoundDispatchState(j); bound {
		if err != nil {
			finish(err.Error(), nil, true)
			return
		}
		payload.IntrusionDispatch = state
	}
	original := payload.Settings["transaction_id"].(string)
	digest := payload.Settings["plan_sha256"].(string)
	observe := func(readCtx context.Context) IntrusionJobReceipt {
		var receipt IntrusionJobReceipt
		path := "/v1/software/intrusion-prevention/jobs/" + original
		if err := e.Call(readCtx, http.MethodGet, path, nil, &receipt); err != nil ||
			receipt.JobID != original || receipt.PlanSHA256 != digest {
			return IntrusionJobReceipt{}
		}
		switch receipt.Action {
		case "backend-migration":
			pending := receipt.State == "pending" && receipt.RecoveryJobID == ""
			closed := (receipt.State == "previous_backend_recovered" || receipt.State == "target_backend_recovered") && ValidID(receipt.RecoveryJobID) && receipt.RecoveryJobID != original
			if receipt.Version != "" || receipt.Settings != nil || !pending && !closed {
				return IntrusionJobReceipt{}
			}
		case "install", "configure", "update", "uninstall":
			if !IntrusionTransactionalVersion(receipt.Version) || receipt.State != "pending" && receipt.State != "committed" && receipt.State != "rolled_back" ||
				receipt.RecoveryJobID != "" && (receipt.State != "rolled_back" || !ValidID(receipt.RecoveryJobID) || receipt.RecoveryJobID == original) {
				return IntrusionJobReceipt{}
			}
		default:
			return IntrusionJobReceipt{}
		}
		return receipt
	}
	resolve := func(receipt IntrusionJobReceipt, steps []Step) bool {
		switch receipt.State {
		case "rolled_back", "previous_backend_recovered", "target_backend_recovered":
			if receipt.RecoveryJobID != j.ID {
				finish("原事务已关闭，闭合回执未登记为本次恢复任务", steps, false)
				return true
			}
			finish("", append(steps, Step{Time: Now(), Message: "已核对本次恢复任务的原闭合回执，计划 SHA-256 " + digest}), false)
			return true
		case "committed":
			finish("原事务已经提交，未执行本次恢复", steps, false)
			return true
		}
		return false
	}
	readCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	receipt := observe(readCtx)
	cancel()
	if resolve(receipt, nil) {
		return
	}
	if receipt.State != "pending" || payload.IntrusionDispatch != "prepared" {
		finish("原恢复结果待核对。请查看原事务与回执", nil, true)
		return
	}
	if ctx.Err() != nil {
		return
	}
	if err = s.markIntrusionDispatch(&j); err != nil {
		finish("无法持久确认原恢复请求的派发状态", nil, true)
		return
	}
	var result ApplyResult
	request := map[string]any{"job_id": j.ID, "settings": payload.Settings, "version": ""}
	postErr := e.Call(ctx, http.MethodPost, "/v1/software/intrusion-prevention/recover", request, &result)
	if ctx.Err() != nil {
		return
	}
	readCtx, cancel = context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		receipt = observe(readCtx)
		if resolve(receipt, result.Steps) {
			return
		}
		var rejection *ExecutorHTTPError
		if receipt.State == "pending" && errors.As(postErr, &rejection) && rejection.Status == http.StatusConflict {
			finish("原事务仍待恢复。执行器返回："+rejection.Message, result.Steps, true)
			return
		}
		select {
		case <-readCtx.Done():
			finish("恢复请求已派发，原闭合回执待核对", result.Steps, true)
			return
		case <-ticker.C:
		}
	}
}
