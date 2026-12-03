package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// IntrusionJobReceipt reports evidence for the original operation. For
// backend-migration the digest identifies the guard and the package fields
// are empty. A saved terminal does not supersede an active pending record.
type IntrusionJobReceipt struct {
	JobID         string         `json:"job_id"`
	Action        string         `json:"action"`
	Version       string         `json:"version"`
	State         string         `json:"state"`
	PlanSHA256    string         `json:"plan_sha256"`
	RecoveryJobID string         `json:"recovery_job_id,omitempty"`
	Settings      map[string]int `json:"settings,omitempty"`
}

func intrusionRecoveryJob(target, kind string) bool {
	return target == "intrusion-prevention" && kind == "software_recover"
}

func intrusionJournalJob(target, kind string) bool {
	if target != "intrusion-prevention" {
		return false
	}
	switch kind {
	case "software_install", "software_configure", "software_update", "software_uninstall", "software_recover", "software_migrate":
		return true
	}
	return false
}

func validIntrusionJobReceipt(r IntrusionJobReceipt, j Job, action, requestedVersion string, settings map[string]any) bool {
	if r.JobID != j.ID || r.Action != action || !IntrusionTransactionalVersion(r.Version) || !validLowerSHA256(r.PlanSHA256) {
		return false
	}
	if (action == "install" || action == "update") && r.Version != requestedVersion {
		return false
	}
	if r.State != "pending" && r.State != "committed" && r.State != "rolled_back" {
		return false
	}
	if r.RecoveryJobID != "" && (r.State != "rolled_back" || !ValidID(r.RecoveryJobID) || r.RecoveryJobID == r.JobID) {
		return false
	}
	if action != "install" && action != "configure" {
		return r.Settings == nil
	}
	if len(r.Settings) != len(settings) {
		return false
	}
	for name, value := range r.Settings {
		n, ok := settings[name].(float64)
		if !ok || n != float64(value) {
			return false
		}
	}
	return true
}

// A generic proxy or older executor 404 provides no proof of absence.
func intrusionReceiptAbsent(r IntrusionJobReceipt, id string, err error) bool {
	var response *ExecutorHTTPError
	return errors.As(err, &response) && response.Status == http.StatusNotFound &&
		r.JobID == id && r.State == "absent" && r.Action == "" && r.Version == "" && r.PlanSHA256 == "" && r.RecoveryJobID == "" && r.Settings == nil
}

// Store the send decision before doing I/O. A crash between this write and
// the request remains uncertain. Absence of a Root receipt cannot resolve it.
func (s *Store) markIntrusionDispatch(j *Job) error {
	if bound, err := s.markBoundIntrusionDispatch(*j); bound {
		return err
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal([]byte(j.Payload), &payload) != nil || string(payload["intrusion_dispatch"]) != `"prepared"` {
		return errors.New("防入侵任务无首次派发授权")
	}
	payload["intrusion_dispatch"] = json.RawMessage(`"sent"`)
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	result, err := s.DB.Exec(`UPDATE runtime_jobs SET payload=?,updated_at=? WHERE id=? AND kind=? AND target_id=? AND state='running' AND payload=?`,
		string(raw), Now(), j.ID, j.Kind, j.TargetID, j.Payload)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("防入侵任务已被领取或更新")
	}
	j.Payload = string(raw)
	return nil
}

func runIntrusionJournalJob(ctx context.Context, s *Store, e *ExecutorClient, j Job, action string, payload softwareActionPayload) {
	finish := func(detail string, steps []Step, uncertain bool) {
		if ctx.Err() == nil {
			_ = s.finishRuntime(j, detail, steps, uncertain)
		}
	}
	request, err := softwareExecutorPayload(j.TargetID, j.ID, payload.Settings, payload.Version)
	if err != nil {
		finish(err.Error(), nil, false)
		return
	}
	if state, bound, dispatchErr := s.intrusionBoundDispatchState(j); bound {
		if dispatchErr != nil {
			finish(dispatchErr.Error(), nil, true)
			return
		}
		payload.IntrusionDispatch = state
	}
	path := "/v1/software/intrusion-prevention/jobs/" + j.ID
	observe := func(callCtx context.Context) (IntrusionJobReceipt, error) {
		var receipt IntrusionJobReceipt
		err := e.Call(callCtx, http.MethodGet, path, nil, &receipt)
		return receipt, err
	}
	resolve := func(receipt IntrusionJobReceipt, steps []Step, postErr error) {
		if receipt.JobID == j.ID && receipt.Action == "backend-migration" && receipt.Version == "" &&
			receipt.Settings == nil && validLowerSHA256(receipt.PlanSHA256) {
			switch receipt.State {
			case "not_started":
				if action == "migrate" && receipt.RecoveryJobID == "" {
					finish("原迁移在建立准备计划前结束，请检查原工作单元日志后提交新的明确操作", steps, false)
					return
				}
			case "pending":
				finish("原防入侵后端事务尚未闭合，请核对恢复状态", steps, true)
				return
			case "target_backend_recovered":
				finish("目标后端恢复已闭合，原迁移与软件安装状态仍须独立核对", steps, true)
				return
			case "previous_backend_recovered":
				finish("原后端防护已恢复，请核对迁移与软件安装状态", steps, true)
				return
			}
		}
		if !validIntrusionJobReceipt(receipt, j, action, payload.Version, payload.Settings) {
			finish("防入侵回执与原任务请求不符，未重新派发", steps, true)
			return
		}
		switch receipt.State {
		case "committed":
			finish("", append(steps, Step{Time: Now(), Message: "已读取原防入侵任务的闭合回执，计划 SHA-256 " + receipt.PlanSHA256}), false)
		case "rolled_back":
			finish("原防入侵任务已回滚，原记录保留", steps, false)
		case "pending":
			detail := "原防入侵事务尚未闭合，请核对原任务及恢复状态"
			var rejected *ExecutorHTTPError
			if errors.As(postErr, &rejected) && rejected.Status == http.StatusConflict && rejected.Message != "" {
				detail += "。执行器返回：" + rejected.Message
			}
			finish(detail, steps, true)
		}
	}
	readCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	receipt, err := observe(readCtx)
	cancel()
	if err == nil {
		resolve(receipt, nil, nil)
		return
	}
	if !intrusionReceiptAbsent(receipt, j.ID, err) || payload.IntrusionDispatch != "prepared" {
		finish("无法确认原防入侵任务结果，未重新派发。请检查原事务和恢复状态", nil, true)
		return
	}
	if err = ctx.Err(); err != nil {
		return
	}
	if err = s.markIntrusionDispatch(&j); err != nil {
		finish("无法持久确认防入侵派发授权，未发送请求", nil, true)
		return
	}
	var result ApplyResult
	postErr := e.Call(ctx, http.MethodPost, "/v1/software/intrusion-prevention/"+action, request, &result)
	if ctx.Err() != nil {
		return
	}
	readCtx, cancel = context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// A lost reply can arrive before Root drops its exclusive lock.
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		receipt, err = observe(readCtx)
		if err == nil {
			resolve(receipt, result.Steps, postErr)
			return
		}
		var rejected *ExecutorHTTPError
		if intrusionReceiptAbsent(receipt, j.ID, err) &&
			errors.As(postErr, &rejected) && (rejected.Status == http.StatusBadRequest || rejected.Status == http.StatusConflict) {
			finish(rejected.Error(), result.Steps, false)
			return
		}
		select {
		case <-readCtx.Done():
			finish("防入侵派发后未取得原闭合回执，未重新发送操作", result.Steps, true)
			return
		case <-ticker.C:
		}
	}
}

func intrusionJobCompletion(tx *sql.Tx, j Job, state, detail string, steps []byte) (bool, error) {
	result, err := tx.Exec(`UPDATE runtime_jobs SET state=?,error=?,steps=?,updated_at=? WHERE id=? AND target_id=? AND kind=? AND state='running' AND payload=?`,
		state, detail, string(steps), Now(), j.ID, j.TargetID, j.Kind, j.Payload)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}
