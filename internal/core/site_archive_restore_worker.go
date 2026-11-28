package core

import (
	"context"
	"encoding/json"
	"errors"
	"log"
)

// Archives remain hidden from ordinary Site(). Validate the frozen original
// identity and all claimed domains before dispatching this distinct operation.
func runArchiveRestoreJob(ctx context.Context, s *Store, e *ExecutorClient, j Job) {
	tx, err := s.DB.Begin()
	if err != nil {
		log.Printf("read archive restore %s: %v", j.ID, err)
		return
	}
	in, err := checkedArchiveRestoreReservation(tx, j)
	err = errors.Join(err, tx.Rollback())
	if err != nil {
		// Preserve every claim and source, but do not display a damaged request
		// as still running. This CAS changes only attention metadata.
		if saveErr := s.retainArchiveRestoreAttention(j, err); saveErr != nil {
			log.Printf("retain invalid archive restore %s: %v", j.ID, errors.Join(err, saveErr))
		}
		return
	}
	var out ApplyResult
	if siteRecoveryToken(j.Payload) != "" {
		err = e.RecoverSitePersistent(ctx, s, j, &out)
	} else {
		err = e.ApplySitePersistent(ctx, s, j, in, &out)
	}
	if ctx.Err() != nil {
		return
	}
	status, detail := "needs_attention", ""
	if err != nil {
		detail = err.Error()
		if out.Receipt != nil && out.Receipt.State == "failed" && out.Restored && out.Status == "archived" {
			status = "archived"
		}
	} else if out.Receipt != nil && out.Receipt.State == "succeeded" && out.Status == in.Site.Status && !out.Restored {
		status = out.Status
	} else {
		detail = "归档恢复结果缺少完整终态证明，保留原资料和资源预留"
	}
	if err = s.FinishSiteApply(j, status, detail, out); err != nil {
		log.Printf("persist archive restore %s: %v", j.ID, err)
	}
}

func (s *Store) retainArchiveRestoreAttention(j Job, cause error) error {
	if !ValidID(j.ID) || !ValidID(j.SiteID) || j.Kind != "restore_archive" {
		return errors.New("归档恢复任务身份无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	detail := "原恢复请求或资源预留无法核验，保留资料，请检查任务：" + cause.Error()
	if len(detail) > 4096 {
		detail = detail[:4096]
	}
	steps, _ := json.Marshal([]Step{{Time: Now(), Message: detail}})
	result, err := tx.Exec(`UPDATE jobs SET state='needs_attention',error=?,steps=?,updated_at=? WHERE id=? AND site_id=? AND kind='restore_archive' AND state='running' AND payload=?`, detail, string(steps), Now(), j.ID, j.SiteID, j.Payload)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("恢复任务已变化，保留新任务状态")
	}
	result, err = tx.Exec(`UPDATE sites SET status='needs_attention',updated_at=? WHERE id=? AND status IN ('restoring','needs_attention') AND EXISTS(SELECT 1 FROM site_archives WHERE site_id=sites.id)`, Now(), j.SiteID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("归档恢复状态已变化，保留原状态")
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor','site.restore_archive',?,'needs_attention',?)`, j.SiteID, Now()); err != nil {
		return err
	}
	return tx.Commit()
}
