//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type intrusionModel struct {
	sshOutput, actionPort              string
	listeners, socketState, socketRows string
	failListenerRead                   bool
	sshRuntimeMissing                  bool
	active, enabled                    string
	failOperation                      string
	failRollback, failManifest         bool
	baseJail                           bool
	changePortsAfterRestart            bool
	mutations                          int
}

func intrusionTestService(t *testing.T) (*Service, *intrusionModel) {
	t.Helper()
	m := &intrusionModel{sshOutput: "port 22\n", active: "active", enabled: "enabled", baseJail: true}
	var s *Service
	s = testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if name == "/usr/sbin/sshd" && reflect.DeepEqual(args, []string{"-T"}) {
			if m.sshRuntimeMissing {
				if _, err := os.Stat(s.systemPath("/run/sshd")); errors.Is(err, os.ErrNotExist) {
					return "", errors.New("Missing privilege separation directory: /run/sshd")
				}
			}
			return m.sshOutput, nil
		}
		if name == "/usr/bin/ss" && reflect.DeepEqual(args, []string{"-H", "-ltnp"}) {
			if m.failListenerRead {
				return "", errors.New("injected listener read failure")
			}
			if m.listeners != "" {
				return m.listeners, nil
			}
			out := ""
			for _, line := range strings.Split(m.sshOutput, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[0] == "port" {
					out += "LISTEN 0 128 0.0.0.0:" + fields[1] + " 0.0.0.0:* users:((\"sshd\",pid=495,fd=3))\n"
				}
			}
			return out, nil
		}
		if name == "/usr/bin/systemctl" {
			if reflect.DeepEqual(args, []string{"is-active", "ssh.socket"}) {
				if m.socketState != "" {
					return m.socketState, nil
				}
				return "inactive", errors.New("unit inactive")
			}
			if reflect.DeepEqual(args, []string{"list-sockets", "--all", "--show-types", "--no-legend", "--no-pager", "ssh.socket"}) {
				return m.socketRows, nil
			}
			if len(args) == 2 && args[1] == "fail2ban" {
				switch args[0] {
				case "is-active":
					return m.active, nil
				case "is-enabled":
					return m.enabled, nil
				}
			}
			m.mutations++
			operation := args[0]
			if operation == "enable" {
				m.enabled = "enabled"
				if len(args) == 3 && args[1] == "--now" {
					m.active = "active"
				}
			} else if operation == "disable" {
				m.enabled = "disabled"
			} else if operation == "stop" {
				m.active = "inactive"
			} else if operation == "restart" {
				m.active = "active"
				if m.changePortsAfterRestart {
					m.sshOutput = "port 22\nport 2882\n"
					m.changePortsAfterRestart = false
				}
			} else {
				t.Fatalf("unexpected systemctl %v", args)
			}
			if operation == m.failOperation || m.failRollback && operation == "restart" {
				m.failOperation = ""
				m.active = "inactive"
				return "", errors.New("injected service failure")
			}
			return "", nil
		}
		if name == "/usr/bin/fail2ban-client" {
			switch strings.Join(args, " ") {
			case "--version":
				return "Fail2Ban v1.0.2", nil
			case "-t":
				if m.failOperation == "validate" {
					m.failOperation = ""
					return "", errors.New("injected configuration failure")
				}
				return "", nil
			case "ping":
				if m.active != "active" {
					return "", errors.New("server unavailable")
				}
				return "Server replied: pong", nil
			case "status sshd":
				_, currentErr := os.Stat(s.intrusionJailPath(intrusionJailFile))
				_, legacyErr := os.Stat(s.intrusionJailPath(intrusionLegacyJailFile))
				if m.active != "active" || currentErr != nil && legacyErr != nil && !m.baseJail {
					return "", errors.New("jail unavailable")
				}
				return "Status for the jail: sshd", nil
			case "get sshd actions":
				return "The jail sshd has the following actions:\niptables-multiport", nil
			case "get sshd action iptables-multiport port":
				if m.failManifest {
					m.failManifest = false
					blocked := s.systemPath("/blocked-manifest-directory")
					if err := os.WriteFile(blocked, []byte("ordinary file"), 0600); err != nil {
						t.Fatal(err)
					}
					s.Config.SecurityDir = blocked
				}
				if m.actionPort != "" {
					return m.actionPort, nil
				}
				// Model the native jail.d ordering that caused the real Debian
				// failure: panel-sshd.local overrides panel-intrusion.local.
				files, err := filepath.Glob(s.systemPath("/etc/fail2ban/jail.d/*.local"))
				if err != nil {
					t.Fatal(err)
				}
				port := "22"
				for _, file := range files {
					data, err := os.ReadFile(file)
					if err != nil {
						t.Fatal(err)
					}
					for _, line := range strings.Split(string(data), "\n") {
						key, value, ok := strings.Cut(line, "=")
						if ok && strings.TrimSpace(key) == "port" {
							port = strings.TrimSpace(value)
						}
					}
				}
				return port, nil
			}
		}
		t.Fatalf("unexpected command %s %v", name, args)
		return "", nil
	})
	s.Config.SystemRoot = t.TempDir()
	s.Config.SecurityDir = s.systemPath("/etc/panel/security-apps")
	if err := os.MkdirAll(s.Config.SecurityDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.systemPath("/etc/fail2ban/jail.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.intrusionJailPath("panel-sshd.local"), []byte("[sshd]\nport = 22\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return s, m
}

func intrusionFixtureSettings(retry int) map[string]any {
	return map[string]any{"max_retry": retry, "find_time_minutes": 10, "ban_time_minutes": 60}
}

func TestIntrusionSSHPortValidation(t *testing.T) {
	for _, tc := range []struct {
		name, output string
		want         []int
	}{
		{"custom-and-deduplicated", "port 2882\nport 22\nport 2882\nport 65535\n", []int{22, 2882, 65535}},
		{"empty", "passwordauthentication yes\n", nil},
		{"zero", "port 0\n", nil},
		{"negative", "port -1\n", nil},
		{"too-large", "port 65536\n", nil},
		{"malformed-with-valid", "port 22\nport ssh\n", nil},
		{"missing-value", "port\n", nil},
		{"extra-token", "port 22 junk\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m := intrusionTestService(t)
			m.sshOutput = tc.output
			ports, err := s.intrusionSSHPorts(context.Background())
			if tc.want != nil && (err != nil || !reflect.DeepEqual(ports, tc.want)) || tc.want == nil && err == nil {
				t.Fatalf("ports=%v err=%v", ports, err)
			}
			if tc.want == nil {
				if err = s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err == nil || m.mutations != 0 {
					t.Fatal("invalid ports triggered service mutation", err)
				}
				if _, err = os.Stat(s.intrusionJailPath(intrusionJailFile)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid ports created configuration", err)
				}
			}
		})
	}
}

func TestIntrusionLegacyConfigurationAndActualPortDrift(t *testing.T) {
	s, m := intrusionTestService(t)
	apply := func(install bool) {
		t.Helper()
		if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), install, func(string) {}); err != nil {
			t.Fatal(err)
		}
	}
	apply(true)
	original, _ := s.readSoftwareManifest("intrusion-prevention")
	if status := s.softwareStatus(context.Background(), "intrusion-prevention"); !status.Healthy || !strings.Contains(status.Detail, "22") {
		t.Fatal("valid live ports not healthy", status)
	}
	m.sshOutput = "port 22\nport 2882\n"
	if status := s.softwareStatus(context.Background(), "intrusion-prevention"); status.Healthy {
		t.Fatal("SSH port drift still shown healthy")
	}
	apply(false)
	m.actionPort = "22"
	if status := s.softwareStatus(context.Background(), "intrusion-prevention"); status.Healthy {
		t.Fatal("live action still bound to22 shown healthy")
	}
	m.actionPort = ""
	path := s.intrusionJailPath(intrusionJailFile)
	data, _ := os.ReadFile(path)
	legacy := s.intrusionJailPath(intrusionLegacyJailFile)
	if err := os.Rename(path, legacy); err != nil {
		t.Fatal(err)
	}
	original.Version, original.Previous = "1.0", nil
	if err := s.writeSoftwareManifest(original); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte(strings.ReplaceAll(string(data), "port = 22,2882\n", "")), 0644); err != nil {
		t.Fatal(err)
	}
	if status := s.softwareStatus(context.Background(), "intrusion-prevention"); status.Healthy {
		t.Fatal("legacy unspecified port shown healthy")
	}
	apply(false)
	current, _ := s.readSoftwareManifest("intrusion-prevention")
	if current.InstalledAt != original.InstalledAt || current.Version != "1.1" || current.Previous["jail_file"] != intrusionJailFile {
		t.Fatal("configuration replaced original install time")
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("registered legacy jail left after migration", err)
	}
	if status := s.softwareStatus(context.Background(), "intrusion-prevention"); !status.Healthy {
		t.Fatal("migrated priority jail still overridden by panel-sshd.local", status)
	}
	m.baseJail = false
	if err := s.uninstallIntrusion(context.Background(), func(string) {}); err != nil {
		t.Fatal("uninstall incorrectly requires sshd jail to remain", err)
	}
}

func TestIntrusionInstallErrorsRestoreOriginalFilesAndServiceIntent(t *testing.T) {
	for _, failure := range []string{"validate", "enable", "restart", "actual-action-port", "manifest-publication", "concurrent-SSH-port-change"} {
		t.Run(failure, func(t *testing.T) {
			s, m := intrusionTestService(t)
			manifestDir := s.Config.SecurityDir
			m.active, m.enabled = "inactive", "disabled"
			m.failOperation = failure
			if failure == "actual-action-port" {
				m.sshOutput, m.actionPort = "port 2882\n", "22"
			}
			m.failManifest = failure == "manifest-publication"
			m.changePortsAfterRestart = failure == "concurrent-SSH-port-change"
			if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(2), true, func(string) {}); err == nil {
				t.Fatal("injected operation accepted")
			}
			s.Config.SecurityDir = manifestDir
			if m.active != "inactive" || m.enabled != "disabled" {
				t.Fatal("failed install changed original service intent", m)
			}
			for _, path := range []string{s.intrusionJailPath(intrusionJailFile), s.intrusionJailPath(intrusionLegacyJailFile), s.softwareManifestPath("intrusion-prevention")} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed install left managed file", path, err)
				}
			}
		})
	}
}

func TestIntrusionConfigureUninstallAndRollbackFailure(t *testing.T) {
	s, m := intrusionTestService(t)
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	config := s.intrusionJailPath(intrusionJailFile)
	manifest := s.softwareManifestPath("intrusion-prevention")
	originalConfig, _ := os.ReadFile(config)
	originalManifest, _ := os.ReadFile(manifest)
	check := func() {
		t.Helper()
		a, _ := os.ReadFile(config)
		b, _ := os.ReadFile(manifest)
		if string(a) != string(originalConfig) || string(b) != string(originalManifest) || m.active != "active" || m.enabled != "enabled" {
			t.Fatal("original installed state lost")
		}
	}
	m.failOperation = "restart"
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(2), false, func(string) {}); err == nil {
		t.Fatal("configure failure accepted")
	}
	check()
	m.failOperation = "restart"
	if err := s.uninstallIntrusion(context.Background(), func(string) {}); err == nil {
		t.Fatal("uninstall failure accepted")
	}
	check()
	m.failRollback = true
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(2), false, func(string) {}); err == nil || !strings.Contains(err.Error(), "回滚尚未完成") {
		t.Fatal("rollback failure hidden", err)
	}
}

func TestIntrusionRejectsUnregisteredFileAndCorruptManifest(t *testing.T) {
	s, m := intrusionTestService(t)
	path := s.systemPath("/etc/fail2ban/jail.d/panel-intrusion.local")
	if err := os.MkdirAll(s.systemPath("/etc/fail2ban/jail.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err == nil || m.mutations != 0 {
		t.Fatal("external jail overwritten", err)
	}
	if err := os.WriteFile(s.softwareManifestPath("intrusion-prevention"), []byte("invalid JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err == nil || m.mutations != 0 {
		t.Fatal("corrupt registration replaced", err)
	}
}

func TestIntrusionResolvedActionPortCoverage(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		ports []int
		want  bool
	}{
		{"22,2882", []int{22, 2882}, true},
		{"ssh", []int{22}, true},
		{"ssh", []int{2882}, false},
		{"0:65535", []int{22, 2882, 65535}, true},
		{"22,2880:2890", []int{22, 2882}, true},
		{"22,2882", []int{2883}, false},
		{"0:65536", []int{2882}, false},
		{"22,junk", []int{22}, false},
		{"", []int{22}, false},
	} {
		if got := intrusionActionCoversPorts(tc.raw, tc.ports); got != tc.want {
			t.Fatalf("%q ports%v got%v", tc.raw, tc.ports, got)
		}
	}
}

func TestIntrusionLegacyMigrationRestoresBothFilesOnFailure(t *testing.T) {
	s, m := intrusionTestService(t)
	legacy := s.intrusionJailPath(intrusionLegacyJailFile)
	data := []byte("# managed by panel intrusion-prevention 1.0\n[sshd]\nmaxretry = 5\n")
	if err := os.WriteFile(legacy, data, 0640); err != nil {
		t.Fatal(err)
	}
	// WriteFile applies the process umask. Establish the exact original mode
	// this rollback case must preserve, including under private QA runners.
	if err := os.Chmod(legacy, 0640); err != nil {
		t.Fatal(err)
	}
	old := softwareManifest{ID: "intrusion-prevention", Version: "1.0", Settings: intrusionFixtureSettings(5), InstalledAt: "2026-10-01T00:00:00Z"}
	if err := s.writeSoftwareManifest(old); err != nil {
		t.Fatal(err)
	}
	manifest, _ := os.ReadFile(s.softwareManifestPath(old.ID))
	m.sshOutput, m.failOperation = "port 22\nport 2882\nport 2883\n", "restart"
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(3), false, func(string) {}); err == nil {
		t.Fatal("failed migration accepted")
	}
	got, _ := os.ReadFile(legacy)
	st, err := os.Stat(legacy)
	current, _ := os.ReadFile(s.softwareManifestPath(old.ID))
	if err != nil || string(got) != string(data) || st.Mode().Perm() != 0640 || string(current) != string(manifest) {
		t.Fatal("failed migration did not restore original legacy file and manifest")
	}
	if _, err := os.Stat(s.intrusionJailPath(intrusionJailFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed migration left priority jail", err)
	}
	if m.active != "active" || m.enabled != "enabled" {
		t.Fatal("failed migration changed service intent")
	}
}

func TestIntrusionRejectsForeignPriorityFileDuringMigration(t *testing.T) {
	s, m := intrusionTestService(t)
	if err := s.writeSoftwareManifest(softwareManifest{ID: "intrusion-prevention", Version: "1.0", Settings: intrusionFixtureSettings(5)}); err != nil {
		t.Fatal(err)
	}
	path := s.intrusionJailPath(intrusionJailFile)
	if err := os.WriteFile(path, []byte("# foreign configuration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(3), false, func(string) {}); err == nil || m.mutations != 0 {
		t.Fatal("migration overwrote a foreign priority file", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "# foreign configuration\n" {
		t.Fatal("foreign configuration changed")
	}
}

func TestIntrusionRejectsInvalidRegisteredPath(t *testing.T) {
	for _, name := range []string{"", "../../ssh/sshd_config", "/etc/fail2ban/jail.local", "foreign.local"} {
		t.Run(name, func(t *testing.T) {
			s, m := intrusionTestService(t)
			if err := s.writeSoftwareManifest(softwareManifest{ID: "intrusion-prevention", Version: "1.1", Previous: map[string]string{"jail_file": name}}); err != nil {
				t.Fatal(err)
			}
			if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), false, func(string) {}); err == nil || m.mutations != 0 {
				t.Fatal("configuration accepted invalid registered path", err)
			}
			if err := s.uninstallIntrusion(context.Background(), func(string) {}); err == nil || m.mutations != 0 {
				t.Fatal("uninstall accepted invalid registered path", err)
			}
		})
	}
}

func TestIntrusionLaterForeignOverrideFailsActualPortGate(t *testing.T) {
	s, m := intrusionTestService(t)
	m.sshOutput = "port 22\nport 2882\n"
	path := s.intrusionJailPath("zzz-owner-override.local")
	if err := os.WriteFile(path, []byte("[sshd]\nport = 22\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err == nil || !strings.Contains(err.Error(), "未覆盖全部 SSH 端口") {
		t.Fatal("later foreign port override accepted", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "[sshd]\nport = 22\n" {
		t.Fatal("later foreign override changed")
	}
	for _, owned := range []string{s.intrusionJailPath(intrusionJailFile), s.softwareManifestPath("intrusion-prevention")} {
		if _, err := os.Stat(owned); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("rejected override left published installation state", err)
		}
	}
}

func TestIntrusionRequiresActualSSHListenersBeforeMutation(t *testing.T) {
	for _, tc := range []struct{ name, listeners string }{
		{"not-reloaded", "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=495,fd=3))"},
		{"foreign-program", "LISTEN 0 128 0.0.0.0:2882 0.0.0.0:* users:((\"nginx\",pid=495,fd=3))"},
		{"name-prefix", "LISTEN 0 128 0.0.0.0:2882 0.0.0.0:* users:((\"sshd-fake\",pid=495,fd=3))"},
		{"missing-owner", "LISTEN 0 128 0.0.0.0:2882 0.0.0.0:*"},
		{"invalid-listen-port", "LISTEN 0 128 0.0.0.0:65536 0.0.0.0:* users:((\"sshd\",pid=495,fd=3))"},
		{"malformed-line", "partial output"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m := intrusionTestService(t)
			m.sshOutput, m.listeners = "port 2882\n", tc.listeners
			if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err == nil || m.mutations != 0 {
				t.Fatal("unconfirmed SSH listener mutated protection", err)
			}
			if _, err := os.Stat(s.intrusionJailPath(intrusionJailFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unconfirmed listener published managed jail")
			}
		})
	}
	s, m := intrusionTestService(t)
	m.failListenerRead = true
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(5), true, func(string) {}); err == nil || m.mutations != 0 {
		t.Fatal("listener read failure accepted", err)
	}
}

func TestIntrusionKernelIPv4AndIPv6ListenersDeduplicate(t *testing.T) {
	s, m := intrusionTestService(t)
	m.sshOutput = "port 22\nport 2882\n"
	m.listeners = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=495,fd=3))\nLISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=495,fd=4))\nLISTEN 0 128 [::]:2882 [::]:* users:((\"sshd\",pid=495,fd=5))\nLISTEN 0 128 127.0.0.1:8000 0.0.0.0:* users:((\"nginx\",pid=123,fd=3))"
	ports, err := s.intrusionSSHPorts(context.Background())
	if err != nil || !reflect.DeepEqual(ports, []int{22, 2882}) {
		t.Fatal("kernel listener verification failed", ports, err)
	}
}

func TestIntrusionSSHSocketsRequireUnitAndKernelAgreement(t *testing.T) {
	for _, tc := range []struct {
		name, rows, listeners string
		valid                 bool
	}{
		{"matching", "[::]:22 Stream ssh.socket ssh.service", "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))", true},
		{"wrong-service", "[::]:22 Stream ssh.socket nginx.service", "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))", false},
		{"wrong-unit", "[::]:22 Stream foreign.socket ssh.service", "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))", false},
		{"configuration-override", "[::]:2882 Stream ssh.socket ssh.service", "LISTEN 0 128 [::]:2882 [::]:* users:((\"systemd\",pid=1,fd=4))", false},
		{"not-kernel-owner", "[::]:22 Stream ssh.socket ssh.service", "LISTEN 0 128 [::]:22 [::]:* users:((\"nginx\",pid=1,fd=4))", false},
		{"wrong-systemd-pid", "[::]:22 Stream ssh.socket ssh.service", "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=12,fd=4))", false},
		{"missing-rows", "", "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m := intrusionTestService(t)
			m.socketState, m.socketRows, m.listeners = "active", tc.rows, tc.listeners
			_, err := s.intrusionSSHPorts(context.Background())
			if (err == nil) != tc.valid {
				t.Fatal("socket ownership result incorrect", err)
			}
		})
	}
}
