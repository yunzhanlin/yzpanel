//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Only private files and the real sshd parser are used here. Kernel rules,
// service reloads and jail state are adapters; native nft checks are separate.
type sshProtectionModel struct {
	*sshChangeModel
	fw                                 core.FirewallConfig
	firewallActive, jailActive         bool
	firewallPorts, jailPorts           []int
	bans                               []sshBanWitness
	events                             []string
	failJailOnce, loseBan, foreignRule bool
	sshInactive                        bool
}

func sshProtectionFixture(t *testing.T, app bool) (*Service, *sshProtectionModel, string) {
	t.Helper()
	s, ssh, original, revision := sshChangeFixture(t)
	s.Config.SecurityDir = s.systemPath("/etc/panel/security-apps")
	m := &sshProtectionModel{sshChangeModel: ssh, fw: core.FirewallConfig{Revision: 1, Enabled: true, DefaultAction: "drop"}, firewallActive: true, jailActive: true, firewallPorts: slices.Clone(original.Ports), jailPorts: slices.Clone(original.Ports), bans: []sshBanWitness{{IP: "192.0.2.99", ExpiresAt: time.Now().Unix() + 600}, {IP: "2001:db8::99"}}}
	for _, dir := range []string{"etc/default", "etc/panel", "etc/panel/security-apps", "etc/fail2ban", "etc/fail2ban/jail.d", "proc", "proc/9876", "run"} {
		if err := os.MkdirAll(s.systemPath("/"+dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(s.systemPath(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/default/ssh", "SSHD_OPTS=\"\"\n")
	write("/proc/9876/cmdline", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\x00")
	text, err := renderFirewall(m.fw, "panel", original.Ports...)
	if err != nil {
		t.Fatal(err)
	}
	write(firewallConfigPath, text)
	p := &sshProtection{JailKind: "base"}
	jail := sshBaseJail
	if app {
		p.JailKind = "app"
		p.JailSettings = map[string]int{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 30}
		jail = "/etc/fail2ban/jail.d/" + intrusionJailFile
		manifest := softwareManifest{ID: "intrusion-prevention", Version: "1.1", Previous: map[string]string{"jail_file": intrusionJailFile}, Settings: map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 30}}
		raw, e := json.Marshal(manifest)
		if e != nil {
			t.Fatal(e)
		}
		write("/etc/panel/security-apps/intrusion-prevention.json", string(raw))
	}
	data, err := sshJailData(p, original.Ports)
	if err != nil {
		t.Fatal(err)
	}
	write(jail, string(data))
	s.Config.Run = m.run
	s.Config.Inspect = m.run
	return s, m, revision
}

func (m *sshProtectionModel) run(ctx context.Context, name string, args ...string) (string, error) {
	joined := strings.Join(args, " ")
	if name == "/usr/bin/systemctl" {
		if len(args) > 3 && args[0] == "show" && args[1] == "ssh.service" && args[2] == "-p" {
			state := "active"
			if m.sshInactive {
				state = "inactive"
			}
			return "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; }\nActiveState=" + state + "\nDropInPaths=\nMainPID=9876\n", nil
		}
		if joined == "show ssh.service --property=ActiveState --value" && m.sshInactive {
			return "inactive", nil
		}
		if joined == "is-active --quiet ssh.service" || joined == "is-enabled --quiet ssh.service" {
			return "", nil
		}
		if joined == "is-active fail2ban" {
			if m.jailActive {
				return "active", nil
			}
			return "inactive", errors.New("inactive")
		}
		if joined == "show fail2ban.service --property=Environment --value" {
			return "", nil
		}
		if joined == "reload ssh.service" {
			m.events = append(m.events, "ssh:"+intrusionPortList(m.listenerTarget(ctx)))
		}
	}
	if name == "/usr/sbin/nft" {
		if joined == "-j list table inet panel" {
			if !m.firewallActive {
				return "", errors.New("table absent")
			}
			objects, e := sshFirewallObjects(m.fw, m.firewallPorts)
			if e != nil {
				return "", e
			}
			if m.foreignRule {
				objects = append(objects, sshNFTObject{"rule": map[string]any{"family": "inet", "table": "panel", "chain": "input", "expr": []any{map[string]any{"accept": nil}}}})
			}
			raw, e := json.Marshal(map[string]any{"nftables": objects})
			return string(raw), e
		}
		if joined == "-j list tables" {
			return `{"nftables":[]}`, nil
		}
		if joined == "list table inet panel" {
			if m.firewallActive {
				return "table inet panel {}", nil
			}
			return "", errors.New("table absent")
		}
		if len(args) >= 2 && (args[0] == "-c" || args[0] == "-f") {
			if args[0] == "-c" {
				return "", nil
			}
			raw, e := os.ReadFile(args[len(args)-1])
			if e != nil {
				return "", e
			}
			for _, ports := range [][]int{{22, 2200}, {22, 2200, 2222}, {2222}} {
				want, e := renderFirewall(m.fw, "panel", ports...)
				if e != nil {
					return "", e
				}
				if strings.TrimPrefix(string(raw), "delete table inet panel\n") == want {
					m.firewallPorts = slices.Clone(ports)
					m.firewallActive = true
					m.events = append(m.events, "nft:"+intrusionPortList(ports))
					return "", nil
				}
			}
			return "", errors.New("unreviewed nft model content")
		}
	}
	if name == "/usr/bin/fail2ban-client" {
		switch joined {
		case "-t", "status sshd":
			return "ok", nil
		case "get sshd actions":
			return "The jail sshd has the following actions:\niptables-multiport", nil
		case "get sshd action iptables-multiport port":
			return intrusionPortList(m.jailPorts), nil
		case "get sshd banip --with-time":
			out := ""
			for _, v := range m.bans {
				start := time.Unix(v.ExpiresAt-600, 0).In(time.Local)
				end := time.Unix(v.ExpiresAt, 0).In(time.Local)
				duration := "600"
				tail := end.Format("2006-01-02 15:04:05")
				if v.ExpiresAt == 0 {
					duration = "-1"
					tail = "permanent"
				}
				out += v.IP + " \t" + start.Format("2006-01-02 15:04:05") + " + " + duration + " = " + tail + "\n"
			}
			return out, nil
		case "reload --restart sshd":
			if m.failJailOnce {
				m.failJailOnce = false
				return "", errors.New("injected jail reload failure")
			}
			jail := sshBaseJail
			if _, e := os.Stat(m.s.systemPath("/etc/panel/security-apps/intrusion-prevention.json")); e == nil {
				jail = "/etc/fail2ban/jail.d/" + intrusionJailFile
			}
			raw, e := os.ReadFile(m.s.systemPath(jail))
			if e != nil {
				return "", e
			}
			for _, line := range strings.Split(string(raw), "\n") {
				key, value, ok := strings.Cut(line, "=")
				if ok && strings.TrimSpace(key) == "port" {
					m.jailPorts = parseSSHD("port " + strings.ReplaceAll(strings.TrimSpace(value), ",", "\nport ") + "\n").Ports
				}
			}
			m.events = append(m.events, "jail:"+intrusionPortList(m.jailPorts))
			if m.loseBan {
				m.bans = nil
			}
			return "ok", nil
		}
	}
	return m.sshChangeModel.run(ctx, name, args...)
}

func (m *sshProtectionModel) listenerTarget(ctx context.Context) []int {
	out, e := m.output(ctx, false)
	if e != nil {
		return nil
	}
	return parseSSHD(out).Ports
}

func assertSSHProtectionOriginal(t *testing.T, s *Service, r sshChangeReceipt) {
	t.Helper()
	assertSSHOriginalFiles(t, s, r)
	for _, f := range r.Protection.Files {
		actual, e := sshConfigurationLoader(s.Config.SystemRoot).Read(f.Before.Name)
		if e != nil || !sameSSHChangeFile(actual, f.Before) {
			t.Fatal("original protection file identity lost", f.Before.Name, e)
		}
	}
}

func TestSSHCoordinatedTransitionPreservesBansAndOrdersProtection(t *testing.T) {
	for _, app := range []bool{false, true} {
		t.Run(map[bool]string{false: "base", true: "app"}[app], func(t *testing.T) {
			s, m, revision := sshProtectionFixture(t, app)
			id, actor := core.ID(), core.ID()
			ctx := context.Background()
			r, e := s.prepareCoordinatedSSHChange(ctx, id, actor, previewSettings(), revision, m.fw)
			if e != nil {
				t.Fatal(e)
			}
			if r.Phase != "prepared" || len(m.events) != 0 {
				t.Fatal("preparation changed live services")
			}
			if e := s.sshPendingAdmission(); e == nil {
				t.Fatal("other mutation admitted during pending SSH")
			}
			replay, e := s.prepareCoordinatedSSHChange(ctx, id, actor, previewSettings(), revision, m.fw)
			if e != nil || replay.ID != id {
				t.Fatal("bound retry blocked", e)
			}
			if _, e := s.prepareCoordinatedSSHChange(ctx, core.ID(), actor, previewSettings(), revision, m.fw); e == nil {
				t.Fatal("second change admitted")
			}
			pending, e := s.applyPreparedSSHChange(ctx, id)
			if e != nil || pending.Phase != "pending_login" {
				t.Fatal(pending.Phase, e)
			}
			if !reflect.DeepEqual(m.events, []string{"nft:22,2200,2222", "jail:22,2200,2222", "ssh:22,2200,2222"}) {
				t.Fatal("SSH exposed before protection", m.events)
			}
			testSSHProof(t, s, id)
			final, e := s.commitSSHChange(ctx, id, actor)
			if e != nil || final.Phase != "committed" {
				t.Fatal(final.Phase, e)
			}
			if !reflect.DeepEqual(m.events[3:], []string{"ssh:2222", "nft:2222", "jail:2222"}) || len(m.bans) != 2 {
				t.Fatal("final protection order or ban preservation failed", m.events, m.bans)
			}
			if e := s.sshPendingAdmission(); e != nil {
				t.Fatal("terminal transaction kept writers blocked", e)
			}
		})
	}
}

func TestSSHCoordinatedFailureAndManualRollbackRestoreOriginalInodes(t *testing.T) {
	for _, failure := range []string{"manual", "jail", "ssh"} {
		t.Run(failure, func(t *testing.T) {
			s, m, rev := sshProtectionFixture(t, false)
			id := core.ID()
			ctx := context.Background()
			r, e := s.prepareCoordinatedSSHChange(ctx, id, core.ID(), previewSettings(), rev, m.fw)
			if e != nil {
				t.Fatal(e)
			}
			m.failJailOnce = failure == "jail"
			m.failReload = failure == "ssh"
			result, e := s.applyPreparedSSHChange(ctx, id)
			if failure == "manual" {
				if e != nil {
					t.Fatal(e)
				}
				result, e = s.rollbackSSHChange(ctx, id)
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("injected failure ignored")
			}
			if result.Phase != "rolled_back" || m.timerActive || !reflect.DeepEqual(m.firewallPorts, []int{22, 2200}) || !reflect.DeepEqual(m.jailPorts, []int{22, 2200}) || len(m.bans) != 2 {
				t.Fatal("joint recovery incomplete", result.Phase, e, m.events)
			}
			assertSSHProtectionOriginal(t, s, r)
		})
	}
}

func TestSSHCoordinatedRefusesForeignRulesAndPreservesDisabledIntent(t *testing.T) {
	t.Run("foreign", func(t *testing.T) {
		s, m, rev := sshProtectionFixture(t, false)
		m.foreignRule = true
		if _, e := s.prepareCoordinatedSSHChange(context.Background(), core.ID(), core.ID(), previewSettings(), rev, m.fw); e == nil || len(m.events) != 0 {
			t.Fatal("foreign firewall overwritten", e, m.events)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		s, m, rev := sshProtectionFixture(t, false)
		m.fw.Enabled = false
		m.fw.DefaultAction = "accept"
		m.firewallActive = false
		m.jailActive = false
		text, e := renderFirewall(m.fw, "panel", 22, 2200)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(s.systemPath(firewallConfigPath), []byte(text), 0o600); e != nil {
			t.Fatal(e)
		}
		ctx := context.Background()
		id := core.ID()
		r, e := s.prepareCoordinatedSSHChange(ctx, id, core.ID(), previewSettings(), rev, m.fw)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.applyPreparedSSHChange(ctx, id); e != nil {
			t.Fatal(e)
		}
		if _, e = s.rollbackSSHChange(ctx, id); e != nil {
			t.Fatal(e)
		}
		if m.firewallActive || m.jailActive || len(m.events) != 2 {
			t.Fatal("disabled protection unexpectedly started", m.events)
		}
		assertSSHProtectionOriginal(t, s, r)
	})
}

func TestSSHCoordinatedLostBanAndExternalFileNeverReportSuccessfulRecovery(t *testing.T) {
	for _, kind := range []string{"ban", "file", "rules"} {
		t.Run(kind, func(t *testing.T) {
			s, m, rev := sshProtectionFixture(t, false)
			ctx := context.Background()
			id := core.ID()
			_, e := s.prepareCoordinatedSSHChange(ctx, id, core.ID(), previewSettings(), rev, m.fw)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "ban" {
				m.loseBan = true
				result, e := s.applyPreparedSSHChange(ctx, id)
				if e == nil || result.Phase == "rolled_back" || result.Phase == "committed" {
					t.Fatal("lost ban reported safe", result.Phase, e)
				}
				return
			}
			if _, e = s.applyPreparedSSHChange(ctx, id); e != nil {
				t.Fatal(e)
			}
			if kind == "file" {
				if e = os.WriteFile(s.systemPath(sshBaseJail), []byte("# administrator edit\n"), 0o600); e != nil {
					t.Fatal(e)
				}
			} else {
				m.foreignRule = true
			}
			result, e := s.rollbackSSHChange(ctx, id)
			if e == nil || result.Phase != "needs_attention" {
				t.Fatal("foreign state overwritten", result.Phase, e)
			}
			if kind == "file" {
				raw, _ := os.ReadFile(s.systemPath(sshBaseJail))
				if string(raw) != "# administrator edit\n" {
					t.Fatal("foreign file lost")
				}
			}
		})
	}
}

func TestSSHCoordinatedServiceProfileRejectsActualExtraOptions(t *testing.T) {
	s, m, _ := sshProtectionFixture(t, false)
	name := s.systemPath("/proc/9876/cmdline")
	if err := os.WriteFile(name, []byte("sshd: /usr/sbin/sshd -D -oPort=2222 [listener] "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.inspectSSHProtection(context.Background(), m.fw, []int{22, 2200}); err == nil {
		t.Fatal("actual extra options ignored")
	}
}

func TestSSHCoordinatedBootRecoveryRestoresFilesBeforeInactiveServices(t *testing.T) {
	s, m, rev := sshProtectionFixture(t, false)
	ctx := context.Background()
	id := core.ID()
	r, err := s.prepareCoordinatedSSHChange(ctx, id, core.ID(), previewSettings(), rev, m.fw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.applyPreparedSSHChange(ctx, id); err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	current, err := tx.read("current.json")
	if err != nil {
		tx.close()
		t.Fatal(err)
	}
	current.BootID = "00000000-0000-0000-0000-000000000000"
	tx.receipt = current
	err = tx.save("pending_login")
	tx.close()
	if err != nil {
		t.Fatal(err)
	}
	m.firewallActive = false
	m.jailActive = false
	m.sshInactive = true
	events := len(m.events)
	if err = s.recoverSSHChanges(ctx); err != nil {
		t.Fatal(err)
	}
	if final := readSSHChangeTest(t, s); final.Phase != "rolled_back" || m.timerActive || m.firewallActive || m.jailActive || len(m.events) != events {
		t.Fatal("boot recovery started inactive services", final.Phase, m.events)
	}
	assertSSHProtectionOriginal(t, s, r)
}

func TestSSHCoordinatedPendingBlocksSecurityChangesAndManualUnban(t *testing.T) {
	s, m, rev := sshProtectionFixture(t, false)
	ctx := context.Background()
	if _, err := s.prepareCoordinatedSSHChange(ctx, core.ID(), core.ID(), previewSettings(), rev, m.fw); err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSecurityRecovery(true)
	if err != nil {
		t.Fatal(err)
	}
	err = tx.admission()
	tx.close()
	if err == nil {
		t.Fatal("security mutation admitted during pending SSH")
	}
	original := s.Config.Run
	unbans := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" {
			return "active", nil
		}
		if name == "fail2ban-client" {
			switch strings.Join(args, " ") {
			case "status":
				return "Number of jail: 1\nJail list: sshd\n", nil
			case "status sshd":
				return "Currently banned: 1\nTotal banned: 1\nBanned IP list: 192.0.2.99\n", nil
			case "set sshd unbanip 192.0.2.99":
				unbans++
				return "1", nil
			}
		}
		return original(ctx, name, args...)
	}
	mux := http.NewServeMux()
	s.fail2banRoutes(mux)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest("POST", "/v1/security/fail2ban/unban", strings.NewReader(`{"jail":"sshd","ip":"192.0.2.99"}`)))
	if response.Code != 409 || unbans != 0 {
		t.Fatal("manual unban changed witnesses during SSH transaction", response.Code, unbans, response.Body.String())
	}
}

func TestSSHCoordinatedRefusesPendingOrUntrustedFirewallReceipt(t *testing.T) {
	for _, kind := range []string{"pending", "unknown-phase", "bad-id", "link", "hard-link", "writable"} {
		t.Run(kind, func(t *testing.T) {
			s, m, rev := sshProtectionFixture(t, false)
			lock, err := s.sshFirewallLock()
			if err != nil {
				t.Fatal(err)
			}
			lock.Close()
			id := core.ID()
			guard := firewallGuard{ChangeID: id, Old: "old", New: "new", State: "pending"}
			if kind == "unknown-phase" {
				guard.State = "broken"
			}
			if kind == "bad-id" {
				guard.ChangeID = core.ID()
			}
			raw, err := json.Marshal(guard)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(s.Config.StateDir, "firewall-changes", id+".json")
			if err = os.WriteFile(name, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "link":
				if err = os.Rename(name, name+".original"); err == nil {
					err = os.Symlink(name+".original", name)
				}
			case "hard-link":
				err = os.Link(name, name+".other")
			case "writable":
				err = os.Chmod(name, 0o666)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.prepareCoordinatedSSHChange(context.Background(), core.ID(), core.ID(), previewSettings(), rev, m.fw); err == nil || len(m.events) != 0 {
				t.Fatal("unresolved firewall guard admitted SSH", kind, err, m.events)
			}
		})
	}
}

func TestSSHCoordinatedNativeCurrentProtectionReadOnly(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_FIREWALL") != "1" {
		t.Skip("explicit current Debian protection acceptance only")
	}
	s := New(Config{})
	status, e := s.sshStatus(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	// The target VM's persisted default policy is checked separately against
	// SQLite by TestSSHFirewallNativeCurrentManagedTableReadOnly.
	p, e := s.inspectSSHProtection(context.Background(), core.FirewallConfig{Revision: 1, DefaultAction: "accept"}, status.Ports)
	if e != nil || p.JailKind != "base" || !p.JailActive || len(p.Files) != 2 {
		t.Fatal("actual Debian protection profile rejected", e)
	}
	t.Log("real SSH launch, managed nft file/kernel rules, base Jail, runtime action ports and ban listing inspected without writes")
}
