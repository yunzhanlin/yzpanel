package core

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"local/panel/internal/appcatalog"
)

// The first operations build could commit a 2.6.2 migration in Nginx and
// then reject that exact source version during observation. Recheck only
// the original signed request and committed Root receipt. No operation is
// queued, replayed, or inferred from the version currently installed.
func (a *Server) recoverWAFOperationsReceipts(ctx context.Context) error {
	if a.Executor == nil {
		return nil
	}
	rows, err := a.Store.DB.QueryContext(ctx, `SELECT j.id,j.payload,p.sha256,u.actor_id
		FROM runtime_jobs j JOIN app_registry_pending p ON p.job_id=j.id
		JOIN app_registry_update_requests u ON u.job_id=j.id
		WHERE j.kind='software_update' AND j.target_id='nginx-waf'
		AND j.state='needs_attention' AND j.error=?
		AND p.app_id='nginx-waf' AND p.scope='nginx-waf' AND p.target='nginx-waf'
		AND p.provider='panel-module' AND p.version=?
		AND u.app_id=p.app_id AND u.scope=p.scope AND u.provider=p.provider
		AND u.version=p.version AND u.sha256=p.sha256
		ORDER BY j.created_at,j.id LIMIT 16`, wafUnknownOriginalFormat, WAFOperationsVersion)
	if err != nil {
		return err
	}
	type candidate struct {
		job   Job
		sha   string
		actor string
	}
	var candidates []candidate
	for rows.Next() {
		item := candidate{job: Job{Kind: "software_update", TargetID: "nginx-waf"}}
		if err := rows.Scan(&item.job.ID, &item.job.Payload, &item.sha, &item.actor); err != nil {
			rows.Close()
			return err
		}
		candidates = append(candidates, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	observe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for _, item := range candidates {
		if observe.Err() != nil {
			break
		}
		var intent softwareActionPayload
		attempt, err := readNativeInstallAttempt(item.job.Payload)
		if err != nil || !ValidID(item.job.ID) || attempt.ID == item.job.ID ||
			!sameSharedWAFQueueIntent(item.job.Payload) || json.Unmarshal([]byte(item.job.Payload), &intent) != nil ||
			intent.Version != WAFOperationsVersion || intent.VerifyWAFOnly || intent.Package == nil ||
			intent.Package.SHA256 != item.sha || intent.Package.ActorID != item.actor || !ValidID(item.actor) {
			continue
		}
		var original WAFUpgradeReceipt
		path := "/v1/software/nginx-waf/upgrades/" + item.job.ID + "/" + attempt.ID
		err = a.Executor.Call(observe, http.MethodGet, path, nil, &original)
		if err != nil || original.State != "committed" || original.SourceVersion != appcatalog.CountryDataUbuntuLTSVersion ||
			validateWAFUpgradeReceipt(original, item.job.ID, attempt.ID, intent.Version) != nil {
			continue
		}
		steps := []Step{{Time: Now(), Message: "原回执曾拒绝 2.6.2 规则格式。已只读核对原签名任务和已提交回执，按原尝试完成。"}}
		_ = a.Store.finishWAFUpgradeFromState(item.job, attempt.ID, "", steps, false, "needs_attention", wafUnknownOriginalFormat)
	}
	return nil
}
