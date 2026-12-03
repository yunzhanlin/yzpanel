package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// SiteApplyOperation is a Root receipt, not a second browser-submitted job.
type SiteApplyOperation struct {
	RequestSHA   string      `json:"request_sha256,omitempty"`
	Acknowledged bool        `json:"acknowledged"`
	ID           string      `json:"id"`
	RecoveryID   string      `json:"recovery_id,omitempty"`
	CanRecover   bool        `json:"can_recover,omitempty"`
	JobID        string      `json:"job_id"`
	SiteID       string      `json:"site_id"`
	State        string      `json:"state"`
	Error        string      `json:"error,omitempty"`
	Result       ApplyResult `json:"result"`
	CreatedAt    string      `json:"created_at"`
	UpdatedAt    string      `json:"updated_at"`
}

const siteApplyPayloadKey = "root_apply_request"

// Freeze the complete executor input before submission. A Core restart must
// not regenerate the site list, expected hash, or attempt ID mid-transaction.
func (s *Store) freezeSiteApply(j Job, in ApplyRequest) (ApplyRequest, error) {
	var frozen ApplyRequest
	var err error
	// A competing WAL commit invalidates the read snapshot. Reopen only the
	// database transaction, while no request has been submitted to Root.
	for range 3 {
		frozen, err = s.freezeSiteApplyOnce(j, in)
		var sqliteError *sqlite.Error
		if !errors.As(err, &sqliteError) || sqliteError.Code() != sqlite3.SQLITE_BUSY_SNAPSHOT {
			break
		}
	}
	return frozen, err
}

func (s *Store) freezeSiteApplyOnce(j Job, in ApplyRequest) (ApplyRequest, error) {
	tx, e := s.DB.Begin()
	if e != nil {
		return in, e
	}
	defer tx.Rollback()
	var payload, state string
	if e = tx.QueryRow(`SELECT payload,state FROM jobs WHERE id=? AND site_id=?`, j.ID, j.SiteID).Scan(&payload, &state); e != nil {
		return in, e
	}
	if state != "running" {
		return in, errors.New("网站任务未处于执行状态")
	}
	values := map[string]json.RawMessage{}
	if payload != "" {
		if e = json.Unmarshal([]byte(payload), &values); e != nil {
			return in, e
		}
	}
	if saved, ok := values[siteApplyPayloadKey]; ok {
		var old ApplyRequest
		if e = json.Unmarshal(saved, &old); e != nil {
			return in, e
		}
		if old.JobID != j.ID || old.Site.ID != j.SiteID || !ValidID(old.AttemptID) || old.Operation != in.Operation || !siteApplyKindMatches(old, j.Kind) {
			return in, errors.New("网站任务持久请求身份损坏")
		}
		return old, nil
	}
	if in.JobID != j.ID || in.Site.ID != j.SiteID {
		return in, errors.New("网站任务请求身份不匹配")
	}
	if !siteApplyKindMatches(in, j.Kind) {
		return in, errors.New("网站持久操作类型与任务不匹配")
	}
	in, e = freezeArchiveApacheRequest(tx, in)
	if e != nil {
		return in, e
	}
	in.AttemptID = ID()
	raw, e := json.Marshal(in)
	if e != nil {
		return in, e
	}
	values[siteApplyPayloadKey] = raw
	raw, e = json.Marshal(values)
	if e != nil {
		return in, e
	}
	if _, e = tx.Exec(`UPDATE jobs SET payload=? WHERE id=? AND state='running'`, string(raw), j.ID); e != nil {
		return in, e
	}
	return in, tx.Commit()
}

func (s *Store) frozenSiteApply(id string) (ApplyRequest, error) {
	var payload string
	var in ApplyRequest
	if e := s.DB.QueryRow(`SELECT payload FROM jobs WHERE id=?`, id).Scan(&payload); e != nil {
		return in, e
	}
	var values map[string]json.RawMessage
	if e := json.Unmarshal([]byte(payload), &values); e != nil {
		return in, e
	}
	if e := json.Unmarshal(values[siteApplyPayloadKey], &in); e != nil {
		return in, e
	}
	if in.JobID != id || !ValidID(in.Site.ID) || !ValidID(in.AttemptID) {
		return in, errors.New("网站任务持久请求身份损坏")
	}
	return in, nil
}

func (e *ExecutorClient) ApplySitePersistent(ctx context.Context, s *Store, j Job, in ApplyRequest, out *ApplyResult) error {
	in, err := s.freezeSiteApply(j, in)
	if err != nil {
		out.Restored = true
		return err
	}
	var operation SiteApplyOperation
	for {
		// Submission is idempotent for this frozen attempt even after a lost ACK.
		err = e.Call(ctx, http.MethodPost, "/v1/site-apply-operations", in, &operation)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A validation/conflict rejection includes a definitive receipt; transport
		// failures cannot tell us whether the acknowledged operation exists.
		if operation.State == "rejected" {
			if operation.ID != in.AttemptID || operation.JobID != j.ID || operation.SiteID != j.SiteID {
				return errors.New("网站拒绝回执身份不匹配")
			}
			*out = operation.Result
			return errors.New(operation.Error)
		}
		var rejection *ExecutorHTTPError
		if errors.As(err, &rejection) && rejection.Status >= 400 && rejection.Status < 500 {
			return err
		}
		if err = waitSiteApplyObservation(ctx); err != nil {
			return err
		}
	}
	for {
		if operation.ID != in.AttemptID || operation.JobID != j.ID || operation.SiteID != j.SiteID {
			return errors.New("网站执行回执身份不匹配")
		}
		if in.Operation == "restore_archive" && operation.RequestSHA != SiteApplyRequestSHA(in) {
			return errors.New("归档恢复回执与原持久请求摘要不一致")
		}
		switch operation.State {
		case "succeeded":
			*out = operation.Result
			if operation.Error != "" || !siteOperationSuccess(in, out.Status) {
				return errors.New("网站执行成功回执无效")
			}
			copy := operation
			out.Receipt = &copy
			return nil
		case "failed", "needs_attention":
			*out = operation.Result
			if operation.Error == "" {
				return errors.New("网站执行失败未提供核对信息")
			}
			copy := operation
			out.Receipt = &copy
			return errors.New(operation.Error)
		case "queued", "running":
		default:
			return fmt.Errorf("网站执行状态无法核对: %s", operation.State)
		}
		if err = waitSiteApplyObservation(ctx); err != nil {
			return err
		}
		var next SiteApplyOperation
		if err = e.Call(ctx, http.MethodGet, "/v1/site-apply-operations/"+in.AttemptID, nil, &next); err == nil {
			operation = next
		}
		// Keep observing the known attempt through temporary Root downtime.
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func siteOperationSuccess(in ApplyRequest, status string) bool {
	if in.Operation == "restore_archive" {
		return validArchiveRestoreRequest(in) && status == in.Site.Status
	}
	if in.ArchiveRestore != nil {
		return false
	}
	if in.Operation == "archive" {
		return status == "archived"
	}
	return in.Operation == "" && (status == "running" || status == "stopped")
}

func waitSiteApplyObservation(ctx context.Context) error {
	timer := time.NewTimer(750 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
