package core

import "testing"

func TestNginxInventoryCannotBypassPendingSwitchReceiptCommit(t *testing.T) {
	for _, state := range []string{"queued", "running", "needs_attention", "succeeded", "failed"} {
		t.Run(state, func(t *testing.T) {
			s, j, _ := nginxSwitchResultFixture(t)
			before := nginxSwitchSelection(t, s)
			if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state=? WHERE id=?`, state, j.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.reconcileNginxInventory(j.TargetID); err != nil {
				t.Fatal(err)
			}
			want := before
			if state == "succeeded" || state == "failed" {
				want = j.TargetID
			}
			if got := nginxSwitchSelection(t, s); got != want {
				t.Fatal("inventory bypassed pending/uncertain receipt", state, got, want)
			}
			var actual string
			if err := s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&actual); err != nil || actual != state {
				t.Fatal("inventory fabricated task completion", actual, err)
			}
		})
	}
}
