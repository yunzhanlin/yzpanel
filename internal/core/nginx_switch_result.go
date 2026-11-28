package core

import (
	"encoding/json"
	"errors"
)

// The observed selection, job completion and audit are one database commit.
// WAF configuration remains authoritative in the Root manifest; copying it
// here would introduce a second, independently mutable policy store.
func (s *Store) commitNginxSwitchResult(j Job, result ApplyResult) error {
	r := result.Nginx
	if j.Kind != "switch_nginx" || !ValidID(j.ID) || result.Status != "running" || result.Restored || r == nil || r.JobID != j.ID || r.ReleaseID != j.TargetID || r.State != "committed" || r.WAFEngineJobID != "" && !ValidID(r.WAFEngineJobID) {
		return errors.New("Nginx 切换回执缺失或任务、版本及提交状态不符；请核对实际入口")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state string
	if err = tx.QueryRow(`SELECT state FROM runtime_jobs WHERE id=? AND target_id=? AND kind='switch_nginx'`, j.ID, j.TargetID).Scan(&state); err != nil {
		return err
	}
	if state != "running" {
		return errors.New("Nginx 任务已离开运行状态，未覆盖已有终态")
	}
	var installed int
	if err = tx.QueryRow(`SELECT count(*) FROM runtime_installations i WHERE id=? AND status='installed' AND NOT EXISTS(SELECT 1 FROM runtime_jobs j WHERE j.target_id=i.id AND j.kind IN ('retire_runtime','restore_runtime') AND j.state IN ('queued','running','needs_attention'))`, j.TargetID).Scan(&installed); err != nil {
		return err
	}
	if installed != 1 {
		return errors.New("Nginx 当前安装记录不完整，未更新入口")
	}
	updated, err := tx.Exec(`UPDATE runtime_instances SET installation_id=? WHERE id='nginx-ingress'`, j.TargetID)
	if err != nil {
		return err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return errors.New("Nginx 入口实例缺失，未提交任务")
	}
	steps, err := json.Marshal(result.Steps)
	if err != nil {
		return err
	}
	updated, err = tx.Exec(`UPDATE runtime_jobs SET state='succeeded',error='',steps=?,updated_at=? WHERE id=? AND state='running'`, string(steps), Now(), j.ID)
	if err != nil {
		return err
	}
	if n, err = updated.RowsAffected(); err != nil || n != 1 {
		return errors.New("Nginx 任务在提交期间变化，未更新入口")
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor','switch_nginx',?,'succeeded',?)`, j.TargetID, Now()); err != nil {
		return err
	}
	return tx.Commit()
}
