package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"time"
)

var siteApplyACKDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ACK is evidence that Core committed a specific terminal receipt. It never
// submits a website mutation or regenerates a frozen request.
type SiteApplyAcknowledgement struct {
	JobID      string `json:"job_id"`
	SiteID     string `json:"site_id"`
	RequestSHA string `json:"request_sha256"`
	ReceiptSHA string `json:"receipt_sha256"`
	State      string `json:"state"`
	RecoveryID string `json:"recovery_id"`
}

func SiteApplyRequestSHA(in ApplyRequest) string {
	b, _ := json.Marshal(in)
	return Hash(string(b))
}

// Dynamic inspection flags and ACK timestamps do not change the terminal
// outcome. Result, recovery identity and error do: an old ACK cannot consume
// a later recovery of the same attempt.
func SiteApplyReceiptSHA(v SiteApplyOperation) string {
	b, _ := json.Marshal(struct {
		ID, JobID, SiteID, RequestSHA, RecoveryID, State, Error string
		Result                                                  ApplyResult
	}{v.ID, v.JobID, v.SiteID, v.RequestSHA, v.RecoveryID, v.State, v.Error, v.Result})
	return Hash(string(b))
}

func (s *Store) migrateSiteApplyAcknowledgements() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS site_apply_acknowledgements(
 attempt_id TEXT NOT NULL, recovery_id TEXT NOT NULL, job_id TEXT NOT NULL REFERENCES jobs(id),
 site_id TEXT NOT NULL REFERENCES sites(id), request_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL,
 target TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','complete')),
 attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL DEFAULT 0,
 last_error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 PRIMARY KEY(attempt_id,recovery_id));
 CREATE INDEX IF NOT EXISTS pending_site_apply_ack ON site_apply_acknowledgements(state,next_attempt_at);
 INSERT OR IGNORE INTO schema_migrations VALUES(39,strftime('%Y-%m-%dT%H:%M:%SZ','now'));`)
	return err
}

func (s *Store) FinishSiteApply(j Job, status, detail string, out ApplyResult) error {
	if out.Receipt == nil || status == "needs_attention" || out.Receipt.State == "needs_attention" {
		return s.Finish(j, status, detail, out.Steps)
	}
	v := *out.Receipt
	if v.State != "succeeded" && v.State != "failed" {
		return errors.New("不能确认尚未结束的网站执行记录")
	}
	if detail == "" && (v.State != "succeeded" || v.Error != "" || status != v.Result.Status) || detail != "" && (v.State != "failed" || v.Error == "" || !v.Result.Restored) {
		return errors.New("Core任务结果与网站执行回执不匹配")
	}
	return s.finish(j, status, detail, out.Steps, &v)
}

func enqueueSiteApplyAcknowledgement(tx *sql.Tx, j Job, v SiteApplyOperation) error {
	var payload, state, kind, siteID string
	if err := tx.QueryRow(`SELECT payload,state,kind,site_id FROM jobs WHERE id=?`, j.ID).Scan(&payload, &state, &kind, &siteID); err != nil {
		return err
	}
	if state != "running" || siteID != j.SiteID || kind != j.Kind {
		return errors.New("网站任务状态已改变，不能确认旧结果")
	}
	var values map[string]json.RawMessage
	var in ApplyRequest
	if json.Unmarshal([]byte(payload), &values) != nil || json.Unmarshal(values[siteApplyPayloadKey], &in) != nil || !ValidID(in.AttemptID) || in.JobID != j.ID || in.Site.ID != j.SiteID || !siteApplyKindMatches(in, j.Kind) {
		return errors.New("网站确认的原持久请求身份无效")
	}
	if !ValidID(v.ID) || v.ID != in.AttemptID || v.JobID != j.ID || v.SiteID != j.SiteID || v.RequestSHA != SiteApplyRequestSHA(in) || v.RecoveryID != siteRecoveryToken(payload) {
		return errors.New("网站确认回执身份或摘要不匹配")
	}
	target := SiteApplyAcknowledgement{JobID: j.ID, SiteID: j.SiteID, RequestSHA: v.RequestSHA, ReceiptSHA: SiteApplyReceiptSHA(v), State: v.State, RecoveryID: v.RecoveryID}
	raw, err := json.Marshal(target)
	if err != nil {
		return err
	}
	// A duplicate finish must not change the already committed ACK identity.
	var old string
	err = tx.QueryRow(`SELECT target FROM site_apply_acknowledgements WHERE attempt_id=? AND recovery_id=?`, v.ID, v.RecoveryID).Scan(&old)
	if err == nil {
		if old != string(raw) {
			return errors.New("同一次网站确认不能更换回执")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.Exec(`INSERT INTO site_apply_acknowledgements(attempt_id,recovery_id,job_id,site_id,request_sha256,receipt_sha256,target,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'pending',?,?)`, v.ID, v.RecoveryID, j.ID, j.SiteID, v.RequestSHA, target.ReceiptSHA, string(raw), Now(), Now())
	return err
}

type pendingSiteApplyAcknowledgement struct {
	AttemptID string
	Target    SiteApplyAcknowledgement
	Attempts  int
}

func (s *Store) pendingSiteApplyAcknowledgements(now int64) ([]pendingSiteApplyAcknowledgement, error) {
	rows, err := s.DB.Query(`SELECT attempt_id,recovery_id,job_id,site_id,request_sha256,receipt_sha256,target,attempts FROM site_apply_acknowledgements WHERE state='pending' AND next_attempt_at<=? ORDER BY created_at,attempt_id,recovery_id LIMIT 8`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []pendingSiteApplyAcknowledgement{}
	for rows.Next() {
		var v pendingSiteApplyAcknowledgement
		var recovery, job, site, request, receipt, raw string
		if err = rows.Scan(&v.AttemptID, &recovery, &job, &site, &request, &receipt, &raw, &v.Attempts); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &v.Target) != nil || !ValidID(v.AttemptID) || !ValidID(job) || !ValidID(site) || recovery != "" && !ValidID(recovery) || !siteApplyACKDigestPattern.MatchString(request) || !siteApplyACKDigestPattern.MatchString(receipt) || v.Target.JobID != job || v.Target.SiteID != site || v.Target.RequestSHA != request || v.Target.ReceiptSHA != receipt || v.Target.RecoveryID != recovery || v.Target.State != "succeeded" && v.Target.State != "failed" || v.Attempts < 0 {
			return nil, errors.New("持久网站确认记录损坏，保留待确认状态")
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func siteApplyAcknowledgementDelay(attempts int) int64 {
	if attempts >= 5 {
		return 60
	}
	return int64(2) << attempts
}

func (e *ExecutorClient) RetrySiteApplyAcknowledgements(ctx context.Context, s *Store) error {
	now := time.Now().Unix()
	items, err := s.pendingSiteApplyAcknowledgements(now)
	if err != nil {
		return err
	}
	for _, v := range items {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Persist a short claim before HTTP. A process exit or another observer
		// cannot lose the intent or immediately send an unbounded retry loop.
		claim, err := s.DB.Exec(`UPDATE site_apply_acknowledgements SET attempts=attempts+1,next_attempt_at=?,updated_at=? WHERE attempt_id=? AND recovery_id=? AND state='pending' AND attempts=? AND next_attempt_at<=?`, now+siteApplyAcknowledgementDelay(v.Attempts), Now(), v.AttemptID, v.Target.RecoveryID, v.Attempts, now)
		if err != nil {
			return err
		}
		n, err := claim.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		var out SiteApplyOperation
		err = e.Call(callCtx, http.MethodPost, "/v1/site-apply-operations/"+v.AttemptID+"/ack", v.Target, &out)
		cancel()
		if err == nil && (out.ID != v.AttemptID || !out.Acknowledged || out.JobID != v.Target.JobID || out.SiteID != v.Target.SiteID || out.RequestSHA != v.Target.RequestSHA || out.State != v.Target.State || out.RecoveryID != v.Target.RecoveryID || SiteApplyReceiptSHA(out) != v.Target.ReceiptSHA) {
			err = errors.New("网站确认响应未包含匹配的持久终态证明")
		}
		if err == nil {
			_, err = s.DB.Exec(`UPDATE site_apply_acknowledgements SET state='complete',last_error='',updated_at=? WHERE attempt_id=? AND recovery_id=? AND state='pending' AND receipt_sha256=?`, Now(), v.AttemptID, v.Target.RecoveryID, v.Target.ReceiptSHA)
			if err != nil {
				return err
			}
		} else {
			message := err.Error()
			if len(message) > 2048 {
				message = message[:2048]
			}
			if _, saveErr := s.DB.Exec(`UPDATE site_apply_acknowledgements SET last_error=?,updated_at=? WHERE attempt_id=? AND recovery_id=? AND state='pending' AND receipt_sha256=?`, message, Now(), v.AttemptID, v.Target.RecoveryID, v.Target.ReceiptSHA); saveErr != nil {
				return errors.Join(err, saveErr)
			}
		}
	}
	return nil
}

func RunSiteApplyAcknowledgementWorker(ctx context.Context, s *Store, e *ExecutorClient) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := e.RetrySiteApplyAcknowledgements(ctx, s); err != nil && ctx.Err() == nil {
			log.Printf("site apply acknowledgement: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func validateSiteApplyAcknowledgement(in SiteApplyAcknowledgement, v SiteApplyOperation) error {
	if in.JobID != v.JobID || in.SiteID != v.SiteID || in.RequestSHA != v.RequestSHA || in.State != v.State || in.RecoveryID != v.RecoveryID || in.ReceiptSHA != SiteApplyReceiptSHA(v) || v.State != "succeeded" && v.State != "failed" {
		return fmt.Errorf("网站确认的终态身份或摘要已改变")
	}
	return nil
}

func ValidateSiteApplyAcknowledgement(in SiteApplyAcknowledgement, v SiteApplyOperation) error {
	return validateSiteApplyAcknowledgement(in, v)
}
