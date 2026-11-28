//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// Separate from writable private-native fixtures: this entry only observes the
// existing owned QA machine through real production readers and leaves the
// original Fail2ban daemon and its iptables action untouched.
func TestOwnedM485Debian12RequirementsReadOnly(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M485_REQUIREMENTS") != "debian12-original-host-readonly" {
		t.Skip("explicitly owned Debian12 original-host read-only acceptance only")
	}
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || host != "lima-panel-legacy664-m410-debian12" || strings.TrimSpace(string(boot)) != "1bf54ad4-e0de-4942-aa06-a231a8e0c3ac" || os.Geteuid() != 0 {
		t.Fatal("owned original-host identity not verified")
	}
	s := New(Config{})
	run := s.Config.Run
	calls := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		// Retain production's real bounded command runner, with a finite
		// allowlist for this read-only acceptance (no user-selected program).
		allowed := name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" ||
			name == "/usr/sbin/sshd" && strings.Join(args, " ") == "-T" ||
			name == "/usr/bin/ss" && strings.Join(args, " ") == "-H -ltnp" ||
			name == "/usr/bin/python3" && len(args) == 5 && args[0] == "-I" && args[1] == "-B" && args[2] == "-c" && args[3] == intrusionReadOnlyBatchScript
		if !allowed {
			t.Fatal("original-host probe attempted unexpected command", name)
		}
		calls++
		return run(ctx, name, args...)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/software/intrusion-prevention/requirements", nil))
	var out core.IntrusionRequirements
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.State != "blocked" || out.Code != "legacy-iptables" || calls < 4 {
		t.Fatal("original legacy action was not explicitly observed", w.Code, w.Body.String(), calls)
	}
	t.Log("actual original-host read-only HTTP result:", w.Body.String())
}
