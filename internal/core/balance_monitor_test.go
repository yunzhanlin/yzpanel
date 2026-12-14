package core

import (
	"testing"
	"time"
)

func TestBalanceNodeRules(t *testing.T) {
	s, a, feed := loadBalanceOutboundFixture(t)
	lbAlertCollect(t, a)
	first, second := ID(), ID()
	if _, e := s.DB.Exec("INSERT INTO balance_node_policy VALUES(?, 'mute'),(?, 'failure')", first, second); e != nil {
		t.Fatal(e)
	}
	row := &feed.Entries[0]
	row.Sequence = 3
	row.Transitions = []LoadBalanceAlertTransition{lbAlertEvent(1, "unknown", "unhealthy"), lbAlertEvent(2, "unknown", "unhealthy"), lbAlertEvent(3, "unhealthy", "healthy")}
	for i, id := range []string{first, second, second} {
		row.Transitions[i].NodeID = id
	}
	row.CheckedAt = time.Now().UTC().Format(time.RFC3339Nano)
	lbAlertCollect(t, a)
	if n := lbAlertCount(t, s); n != 1 {
		t.Fatal(n)
	}
	if _, e := s.DB.Exec("DELETE FROM balance_node_policy"); e != nil {
		t.Fatal(e)
	}
	lbAlertCollect(t, a)
	if n := lbAlertCount(t, s); n != 1 {
		t.Fatal("muted event replay", n)
	}
}
