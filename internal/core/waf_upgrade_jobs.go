package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"local/panel/internal/nginxcontrol"
)

func sharedWAFUpdate(id, action, version string) bool {
	return id == "nginx-waf" && action == "update" && WAFCountryVersion(version)
}

func sharedWAFUpdatePayload(raw string) bool {
	var p struct {
		Version string `json:"version"`
	}
	return json.Unmarshal([]byte(raw), &p) == nil && WAFCountryVersion(p.Version)
}

func sameSharedWAFQueueIntent(old string) bool {
	var p map[string]json.RawMessage
	if json.Unmarshal([]byte(old), &p) != nil {
		return false
	}
	_, signedPackage := p["signed_security"]
	if raw, ok := p["verify_waf_only"]; ok {
		if !signedPackage || string(raw) != "true" {
			return false
		}
		delete(p, "verify_waf_only")
	}
	if raw, ok := p["signed_security"]; ok {
		var signed signedSecurityPackage
		if json.Unmarshal(raw, &signed) != nil || !signed.valid("nginx-waf") {
			return false
		}
		delete(p, "signed_security")
	}
	if len(p) != 4 {
		return false
	}
	for _, name := range []string{"settings", "version", "native_attempt", "native_retry"} {
		if _, ok := p[name]; !ok {
			return false
		}
	}
	var version string
	var settings map[string]any
	a, err := readNativeInstallAttempt(old)
	return err == nil && ValidID(a.ID) && json.Unmarshal(p["version"], &version) == nil && WAFCountryVersion(version) && (version == wafSharedUpgradeVersion || signedPackage) && json.Unmarshal(p["settings"], &settings) == nil && settings == nil
}

// Completion changes the software job/audit only, never nginx-ingress or a
// duplicate policy store. A stale worker cannot finish a newer retry attempt.
func (s *Store) finishWAFUpgrade(j Job, attempt, detail string, steps []Step, uncertain bool) error {
	return s.finishWAFUpgradeFromState(j, attempt, detail, steps, uncertain, "running", "")
}

func (s *Store) finishWAFUpgradeFromState(j Job, attempt, detail string, steps []Step, uncertain bool, expectedState, expectedError string) error {
	if j.Kind != "software_update" || j.TargetID != "nginx-waf" || !ValidID(j.ID) || !ValidID(attempt) || j.ID == attempt {
		return errors.New("WAF 软件任务身份无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state, payload, history, originalError string
	if err := tx.QueryRow(`SELECT state,payload,steps,error FROM runtime_jobs WHERE id=? AND kind='software_update' AND target_id='nginx-waf'`, j.ID).Scan(&state, &payload, &history, &originalError); err != nil {
		return err
	}
	a, err := readNativeInstallAttempt(payload)
	if err != nil || a.ID != attempt || state != expectedState || originalError != expectedError || payload != j.Payload || !sameSharedWAFQueueIntent(payload) {
		return errors.New("WAF 任务已终态或进入另一尝试，未覆盖")
	}
	var old []Step
	if history != "" && json.Unmarshal([]byte(history), &old) != nil {
		return errors.New("WAF 原步骤不可解析，保留历史")
	}
	all := append(old, steps...)
	if len(all) > 8192 {
		return errors.New("WAF 任务历史超过限制，未覆盖")
	}
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	state = "succeeded"
	if detail != "" {
		state = "failed"
	}
	if uncertain {
		state = "needs_attention"
	}
	r, err := tx.Exec(`UPDATE runtime_jobs SET state=?,error=?,steps=?,updated_at=? WHERE id=? AND state=? AND error=? AND payload=?`, state, detail, string(raw), Now(), j.ID, expectedState, expectedError, payload)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return errors.New("WAF 任务在提交期间变化")
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor','software_update',?,?,?)`, j.TargetID, state, Now()); err != nil {
		return err
	}
	return tx.Commit()
}

// GET first; at most one POST per worker observation. A lost POST response
// never authorizes another POST. A Core restart reuses the durable attempt,
// and Root serializes any pre-guard race under its cross-process Web lock.
func runWAFUpgradeJob(ctx context.Context, s *Store, e *ExecutorClient, j Job) {
	a, err := readNativeInstallAttempt(j.Payload)
	var intent softwareActionPayload
	if err != nil || !ValidID(a.ID) || a.ID == j.ID || !sameSharedWAFQueueIntent(j.Payload) || json.Unmarshal([]byte(j.Payload), &intent) != nil {
		_ = s.finishRuntime(j, "WAF 更新缺少持久原尝试身份，未调用执行器", nil, true)
		return
	}
	observe, cancel := context.WithTimeout(ctx, nginxcontrol.Call+nginxcontrol.RollbackAttempt)
	defer cancel()
	checkReceipt := func(receipt WAFUpgradeReceipt) error {
		if err := validateWAFUpgradeReceipt(receipt, j.ID, a.ID, intent.Version); err != nil {
			return err
		}
		if intent.VerifyWAFOnly && receipt.Operation != "noop" {
			return errors.New("同版本签名 WAF 任务收到变更回执，未登记应用包")
		}
		return nil
	}
	path := "/v1/software/nginx-waf/upgrades/" + j.ID + "/" + a.ID
	posted, definiteRejection := false, false
	var steps []Step
	var postError error
	finish := func(detail string, uncertain bool) {
		if ctx.Err() == nil {
			_ = s.finishWAFUpgrade(j, a.ID, detail, steps, uncertain)
		}
	}
	for observe.Err() == nil {
		var receipt WAFUpgradeReceipt
		err = e.Call(observe, "GET", path, nil, &receipt)
		if err == nil {
			if err = checkReceipt(receipt); err != nil {
				finish(err.Error(), true)
				return
			}
			switch receipt.State {
			case "committed":
				steps = append(steps, Step{Time: Now(), Message: "原 WAF 软件任务及尝试已提交；按持久回执完成，未更改 Nginx 入口记录"})
				finish("", false)
				return
			case "rolled_back", "aborted":
				finish("原 WAF 更新尝试已"+map[string]string{"rolled_back": "完整回退", "aborted": "在发布前中止"}[receipt.State]+"；原记录保留，重试须明确发起", false)
				return
			}
		} else {
			var response *ExecutorHTTPError
			notFound := errors.As(err, &response) && response.Status == http.StatusNotFound
			if notFound && !posted {
				sites, listErr := s.Sites()
				if listErr != nil {
					finish(listErr.Error(), false)
					return
				}
				request := WAFUpgradeRequest{JobID: j.ID, AttemptID: a.ID, Version: intent.Version, Retry: a.Retry, VerifyOnly: intent.VerifyWAFOnly, Sites: sites}
				var result ApplyResult
				posted = true
				postError = e.Call(observe, "POST", "/v1/software/nginx-waf/update", request, &result)
				steps = append(steps, result.Steps...)
				if result.WAF != nil {
					if err := checkReceipt(*result.WAF); err != nil {
						finish(err.Error(), true)
						return
					}
				}
				var rejection *ExecutorHTTPError
				definiteRejection = errors.As(postError, &rejection) && rejection.Status >= 400 && rejection.Status < 500 && result.WAF == nil && result.Status == "" && !result.Restored
				// Always reconcile the saved record, even for HTTP success.
				continue
			}
			if notFound && posted && definiteRejection {
				finish(fmt.Sprintf("WAF 更新在恢复记录创建前被拒绝：%v", postError), false)
				return
			}
			if !notFound && !temporaryRuntimeObservation(err) {
				finish("原 WAF 尝试无法只读核实："+err.Error(), true)
				return
			}
		}
		select {
		case <-observe.Done():
		case <-time.After(time.Second):
		}
	}
	if ctx.Err() == nil {
		finish("WAF 原尝试观察超时；保留原任务与独立恢复，未重提更新", true)
	}
}
