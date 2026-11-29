package core

import (
	"database/sql"
	"errors"
)

// Actor-bound originals cannot carry a mutable dispatch flag: the permanent
// request row verifies their complete original payload hash on every read.
func (s *Store) intrusionBoundDispatchState(j Job) (string, bool, error) {
	var state, digest string
	err := s.DB.QueryRow(`SELECT state,payload_sha256 FROM intrusion_dispatch_states WHERE job_id=?`, j.ID).Scan(&state, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", true, err
	}
	if !intrusionJournalJob(j.TargetID, j.Kind) || digest != Hash(j.Payload) || (state != "prepared" && state != "sent") {
		return "", true, errors.New("防入侵原请求与独立派发记录不一致")
	}
	return state, true, nil
}
func (s *Store) markBoundIntrusionDispatch(j Job) (bool, error) {
	state, bound, err := s.intrusionBoundDispatchState(j)
	if !bound || err != nil {
		return bound, err
	}
	if state != "prepared" {
		return true, errors.New("防入侵原请求已经派发；未重发")
	}
	result, err := s.DB.Exec(`UPDATE intrusion_dispatch_states SET state='sent' WHERE job_id=? AND state='prepared' AND payload_sha256=? AND EXISTS(SELECT 1 FROM runtime_jobs WHERE id=? AND target_id=? AND kind=? AND state='running' AND payload=?)`, j.ID, Hash(j.Payload), j.ID, j.TargetID, j.Kind, j.Payload)
	if err != nil {
		return true, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return true, errors.New("防入侵原派发状态已改变；未重发")
	}
	return true, nil
}
