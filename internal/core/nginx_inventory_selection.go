package core

import "errors"

// Inventory may observe a Root commit before its worker reply arrives. Keep
// the selection/job/audit transaction authoritative while that job is pending.
func (s *Store) reconcileNginxInventory(id string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var pending int
	if err = tx.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE kind='switch_nginx' AND state IN ('queued','running','needs_attention')`).Scan(&pending); err != nil {
		return err
	}
	if pending > 0 {
		return tx.Commit()
	}
	var installed int
	if err = tx.QueryRow(`SELECT count(*) FROM runtime_installations i WHERE id=? AND status='installed' AND NOT EXISTS(SELECT 1 FROM runtime_jobs j WHERE j.target_id=i.id AND j.kind IN ('retire_runtime','restore_runtime') AND j.state IN ('queued','running','needs_attention'))`, id).Scan(&installed); err != nil {
		return err
	}
	if installed != 1 {
		return errors.New("Nginx 安装记录尚未核验")
	}
	result, err := tx.Exec(`UPDATE runtime_instances SET installation_id=? WHERE id='nginx-ingress'`, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return errors.New("Nginx 入口实例缺失")
	}
	return tx.Commit()
}
