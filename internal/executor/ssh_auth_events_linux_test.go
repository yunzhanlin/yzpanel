//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"local/panel/internal/core"
	"strconv"
	"testing"
	"time"
)

func TestSSHAuthEventsUseOnlyBoundedNativeAuditFields(t *testing.T) {
	to := time.Unix(1_800_000_000, 0).UTC()
	from := to.Add(-24 * time.Hour)
	var journal bytes.Buffer
	writer := json.NewEncoder(&journal)
	add := func(unit, program, message string, at time.Time) {
		t.Helper()
		if err := writer.Encode(map[string]string{
			"_SYSTEMD_UNIT": unit, "_EXE": program, "MESSAGE": message,
			"__REALTIME_TIMESTAMP": strconv.FormatInt(at.UnixMicro(), 10),
		}); err != nil {
			t.Fatal(err)
		}
	}
	add("ssh.service", "/usr/sbin/sshd", "Accepted publickey for owned-user from ::ffff:192.0.2.22 port 38312 ssh2: SHA256:private", to)
	add("sshd.service", "/usr/lib/openssh/sshd-session", "Failed password for invalid user private-user from 2001:db8::ba port 4256 ssh2", to.Add(-time.Second))
	add("ssh.service", "/usr/bin/logger", "Accepted password for unrelated from 192.0.2.23 port 3522 ssh2", to)
	add("nginx.service", "/usr/sbin/sshd", "Accepted password for unrelated from 192.0.2.23 port 3522 ssh2", to)
	add("ssh.service", "/usr/sbin/sshd", "Accepted password for unrelated from 192.0.2.23 port 99999 ssh2", to)
	add("ssh.service", "/usr/sbin/sshd", "Failed password for unrelated from 192.0.2.23 port 3522 ssh2", from.Add(-time.Second))
	for range core.SSHAuthJournalLimit {
		add("ssh.service", "/usr/sbin/sshd", "Connection closed", to.Add(-time.Minute))
	}
	report, err := parseSSHAuthEvents(journal.Bytes(), from, to)
	if err != nil || len(report.Events) != 2 || !report.Truncated || report.From != from || report.To != to {
		t.Fatalf("unexpected report %+v, error %v", report, err)
	}
	if first := report.Events[0]; first.IP != "192.0.2.22" || first.Method != "publickey" || first.Result != "success" || first.Time != to {
		t.Fatalf("unexpected first event %+v", first)
	}
	if second := report.Events[1]; second.IP != "2001:db8::ba" || second.Method != "password" || second.Result != "failed" {
		t.Fatalf("unexpected second event %+v", second)
	}
	raw, err := json.Marshal(report)
	if err != nil || bytes.Contains(raw, []byte("-user")) || bytes.Contains(raw, []byte("SHA256")) {
		t.Fatalf("returned private fields in %s, error %v", raw, err)
	}
}

func TestSSHAuthEventsDistinguishReadFailureFromEmpty(t *testing.T) {
	now := time.Now().UTC()
	if report, err := parseSSHAuthEvents(nil, now, now); err != nil || report.Events == nil || len(report.Events) != 0 || report.Truncated {
		t.Fatalf("empty read not represented as a complete list, error %v", err)
	}
	if _, err := parseSSHAuthEvents([]byte("{unterminated"), now, now); err == nil {
		t.Fatal("partial journal read was accepted")
	}
}
