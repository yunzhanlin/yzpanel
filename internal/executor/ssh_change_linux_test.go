//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type sshChangeModel struct {
	s                       *Service
	timerActive             bool
	timerStarts, timerStops int
	reloads, checks         int
	listenerPorts           []int
	failTimer, failReload   bool
	wrongListenerOnce       bool
	wrongPendingListeners   bool
	killAfterWrite          bool
	nativeTimerUnit         string
}

func sshChangeFixture(t *testing.T) (*Service, *sshChangeModel, sshconfig.Settings, string) {
	t.Helper()
	s := sshPreviewFixture(t)
	main := "# deployment note\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\nPasswordAuthentication yes\nPermitRootLogin without-password\nPubkeyAuthentication yes\nMaxAuthTries 6\nAcceptEnv LANG LC_*\n"
	if err := os.WriteFile(s.systemPath(sshconfig.Main), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.systemPath("/etc/ssh/sshd_config.d/local.conf"), []byte("# operator include\nPort 2200\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m := &sshChangeModel{s: s, listenerPorts: []int{22, 2200}}
	s.Config.Run = m.run
	snapshot, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot))
	if err != nil {
		t.Fatal(err)
	}
	original := sshconfig.Settings{Ports: []int{22, 2200}, PasswordAuthentication: "yes", PermitRootLogin: "prohibit-password", PubkeyAuthentication: "yes", MaxAuthTries: 6}
	return s, m, original, snapshot.Revision()
}

// The filesystem and sshd parser are real. Only service reloads, timer state and
// kernel listener rows are adapters; these tests never reload the host's SSH.
func (m *sshChangeModel) output(ctx context.Context, check bool) (string, error) {
	raw, err := os.ReadFile(m.s.systemPath(sshconfig.Main))
	if err != nil {
		return "", err
	}
	input := strings.ReplaceAll(string(raw), "Include /etc/ssh/sshd_config.d/*.conf", "Include \""+m.s.systemPath("/etc/ssh/sshd_config.d/*.conf")+"\"")
	name := filepath.Join(m.s.Config.StateDir, "actual-sshd-parser-input")
	if err := os.WriteFile(name, []byte(input), 0o600); err != nil {
		return "", err
	}
	flag := "-T"
	if check {
		flag = "-t"
	}
	return RunCommand(ctx, "/usr/sbin/sshd", flag, "-f", name)
}

func (m *sshChangeModel) run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "/usr/bin/systemctl" && reflect.DeepEqual(args, []string{"show", "ssh.service", "--property=ActiveState", "--value"}) {
		return "active", nil
	}
	if name == "/usr/bin/systemctl" && reflect.DeepEqual(args, []string{"is-active", "ssh.socket"}) {
		return "inactive", errors.New("inactive")
	}
	if name == "/usr/sbin/sshd" && reflect.DeepEqual(args, []string{"-t"}) {
		m.checks++
		if m.killAfterWrite && m.checks == 2 {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		return m.output(ctx, true)
	}
	if name == "/usr/sbin/sshd" && reflect.DeepEqual(args, []string{"-T"}) {
		return m.output(ctx, false)
	}
	if name == "/usr/bin/systemctl" && len(args) == 2 && strings.HasPrefix(args[1], "panel-ssh-rollback@") {
		switch args[0] {
		case "start":
			m.timerStarts++
			if m.failTimer {
				return "", errors.New("injected timer admission failure")
			}
			if m.nativeTimerUnit != "" {
				if _, err := RunCommand(ctx, "/usr/bin/systemctl", "is-active", "--quiet", m.nativeTimerUnit+".timer"); err != nil {
					return "", err
				}
			}
			m.timerActive = true
		case "stop":
			m.timerActive = false
			m.timerStops++
		case "is-active":
			if m.nativeTimerUnit != "" {
				return RunCommand(ctx, "/usr/bin/systemctl", "is-active", m.nativeTimerUnit+".timer")
			}
			if m.timerActive {
				return "active", nil
			}
			return "inactive", errors.New("inactive")
		default:
			return "", errors.New("unreviewed timer command")
		}
		return "", nil
	}
	if name == "/usr/bin/systemctl" && reflect.DeepEqual(args, []string{"reload", "ssh.service"}) {
		m.reloads++
		if m.failReload {
			m.failReload = false
			return "", errors.New("injected reload failure")
		}
		out, err := m.output(ctx, false)
		if err != nil {
			return "", err
		}
		m.listenerPorts = parseSSHD(out).Ports
		slices.Sort(m.listenerPorts)
		return "", nil
	}
	if name == "/usr/bin/ss" && reflect.DeepEqual(args, []string{"-H", "-ltnp"}) {
		ports := m.listenerPorts
		if m.wrongListenerOnce {
			ports = []int{9999}
			m.wrongListenerOnce = false
		}
		if m.wrongPendingListeners && slices.Contains(m.listenerPorts, 2222) {
			ports = []int{9999}
		}
		out := ""
		for _, port := range ports {
			out += "LISTEN 0 128 0.0.0.0:" + strconv.Itoa(port) + " 0.0.0.0:* users:((\"sshd\",pid=12345,fd=3))\n"
		}
		return out, nil
	}
	return "", errors.New("unreviewed test command: " + name + " " + strings.Join(args, " "))
}

func readSSHChangeTest(t *testing.T, s *Service) sshChangeReceipt {
	t.Helper()
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.close()
	r, err := tx.read("current.json")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func assertSSHOriginalFiles(t *testing.T, s *Service, r sshChangeReceipt) {
	t.Helper()
	for _, image := range r.Files {
		actual, err := sshConfigurationLoader(s.Config.SystemRoot).Read(image.Before.Name)
		if err != nil || !sameSSHChangeFile(actual, image.Before) {
			t.Fatal("original bytes, inode, ownership, mode or mtime lost", image.Before.Name, err)
		}
	}
}

func TestSSHChangePrepareIsPrivateAndIdempotent(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id, actor := core.ID(), core.ID()
	r, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision)
	if err != nil || r.Phase != "prepared" || m.timerStarts != 0 || m.reloads != 0 {
		t.Fatal(r.Phase, err, m)
	}
	assertSSHOriginalFiles(t, s, r)
	repeat, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision)
	if err != nil || !reflect.DeepEqual(repeat, r) {
		t.Fatal("prepared request was replayed", err)
	}
	changed := previewSettings()
	changed.MaxAuthTries++
	if _, err := s.prepareSSHChange(id, actor, changed, original, revision); err == nil {
		t.Fatal("operation identity rebound")
	}
	if _, err := s.prepareSSHChange(core.ID(), actor, previewSettings(), original, revision); err == nil {
		t.Fatal("new operation replaced pending receipt")
	}
	root := filepath.Join(s.Config.StateDir, "ssh-config-changes")
	info, err := os.Lstat(root)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("recovery directory not private", err)
	}
	info, err = os.Lstat(filepath.Join(root, "current.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("journal not private", err)
	}
}

func TestSSHChangePendingRetainsOldPortsAndRestoresOriginalInodes(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id := core.ID()
	r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.applyPreparedSSHChange(context.Background(), id)
	if err != nil || pending.Phase != "pending_login" || !m.timerActive || m.timerStarts != 1 || m.reloads != 1 || !reflect.DeepEqual(m.listenerPorts, []int{22, 2200, 2222}) {
		t.Fatal("pending transition failed", pending.Phase, err, m)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil || m.timerStarts != 1 || m.reloads != 1 {
		t.Fatal("lost-response retry replayed transition", err, m)
	}
	restored, err := s.rollbackSSHChange(context.Background(), id)
	if err != nil || restored.Phase != "rolled_back" || m.timerActive || m.timerStops != 1 || !reflect.DeepEqual(m.listenerPorts, original.Ports) {
		t.Fatal("rollback failed", restored.Phase, err, m)
	}
	assertSSHOriginalFiles(t, s, r)
	if _, err := s.rollbackSSHChange(context.Background(), id); err != nil || m.reloads != 2 {
		t.Fatal("terminal rollback replayed reload", err, m.reloads)
	}
}

func TestSSHChangeAdmissionAndPostWriteFailuresPreserveOriginals(t *testing.T) {
	for _, failure := range []string{"timer", "reload", "listeners"} {
		t.Run(failure, func(t *testing.T) {
			s, m, original, revision := sshChangeFixture(t)
			id := core.ID()
			r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
			if err != nil {
				t.Fatal(err)
			}
			m.failTimer = failure == "timer"
			m.failReload = failure == "reload"
			m.wrongPendingListeners = failure == "listeners"
			result, err := s.applyPreparedSSHChange(context.Background(), id)
			if err == nil {
				t.Fatal("injected failure passed")
			}
			assertSSHOriginalFiles(t, s, r)
			if failure == "timer" {
				if result.Phase != "prepared" || m.reloads != 0 {
					t.Fatal("timer failure changed live state", result.Phase, m)
				}
			} else if result.Phase != "rolled_back" || m.timerActive {
				t.Fatal("post-write failure not compensated", result.Phase, m)
			}
		})
	}
}

func TestSSHChangeLostWriterHelper(t *testing.T) {
	if os.Getenv("PANEL_SSH_CHANGE_LOST_WRITER") != "1" {
		t.Skip("dedicated subprocess only")
	}
	s := New(Config{SystemRoot: os.Getenv("PANEL_SSH_CHANGE_TEST_ROOT"), StateDir: os.Getenv("PANEL_SSH_CHANGE_TEST_STATE")})
	m := &sshChangeModel{s: s, listenerPorts: []int{22, 2200}, killAfterWrite: true}
	s.Config.Run = m.run
	if _, err := s.applyPreparedSSHChange(context.Background(), os.Getenv("PANEL_SSH_CHANGE_TEST_ID")); err != nil {
		t.Fatal(err)
	}
	t.Fatal("helper did not reach SIGKILL boundary")
}

func TestSSHChangeSIGKILLAfterExchangeRecoversFromDisk(t *testing.T) {
	s, _, original, revision := sshChangeFixture(t)
	id := core.ID()
	r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestSSHChangeLostWriterHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "PANEL_SSH_CHANGE_LOST_WRITER=1", "PANEL_SSH_CHANGE_TEST_ROOT="+s.Config.SystemRoot, "PANEL_SSH_CHANGE_TEST_STATE="+s.Config.StateDir, "PANEL_SSH_CHANGE_TEST_ID="+id)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("writer was not killed at exact boundary", err, string(out))
	}
	if got := readSSHChangeTest(t, s); got.Phase != "applying" {
		t.Fatal("original durable receipt lost", got.Phase)
	}
	// A fresh Service/adapter has no writer's in-memory state.
	fresh := New(s.Config)
	m := &sshChangeModel{s: fresh, listenerPorts: original.Ports}
	fresh.Config.Run = m.run
	result, err := fresh.rollbackSSHChange(context.Background(), id)
	if err != nil || result.Phase != "rolled_back" {
		t.Fatal("new process could not recover", result.Phase, err)
	}
	assertSSHOriginalFiles(t, fresh, r)
	t.Log("actual SIGKILL after all file exchanges; new transaction owner restored original file inodes and bytes")
}

func TestSSHChangePartialExchangeRecovery(t *testing.T) {
	s, _, original, revision := sshChangeFixture(t)
	id := core.ID()
	r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	tx.receipt = r
	if err := tx.save("applying"); err != nil {
		t.Fatal(err)
	}
	stage, err := s.sshStageRoot(id, false)
	if err != nil {
		t.Fatal(err)
	}
	err = tx.exchange(stage, 0, false, r.Files[0].Before, r.Files[0].Pending)
	stage.Close()
	tx.close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.rollbackSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	assertSSHOriginalFiles(t, s, r)
}

func TestSSHChangeForeignEditAndNewIncludeAreNeverOverwritten(t *testing.T) {
	for _, kind := range []string{"edited", "new-include"} {
		t.Run(kind, func(t *testing.T) {
			s, _, original, revision := sshChangeFixture(t)
			id := core.ID()
			_, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.applyPreparedSSHChange(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			name := s.systemPath(sshconfig.Main)
			if kind == "new-include" {
				name = s.systemPath("/etc/ssh/sshd_config.d/foreign.conf")
			}
			foreign := []byte("# independent administrator\nAcceptEnv EDITOR\n")
			if err = os.WriteFile(name, foreign, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := s.rollbackSSHChange(context.Background(), id)
			if err == nil || result.Phase != "needs_attention" {
				t.Fatal("foreign change hidden", result.Phase, err)
			}
			actual, _ := os.ReadFile(name)
			if string(actual) != string(foreign) {
				t.Fatal("foreign file overwritten")
			}
		})
	}
}

func TestSSHChangeHistoryAndOwnerBinding(t *testing.T) {
	s, _, original, revision := sshChangeFixture(t)
	id, actor := core.ID(), core.ID()
	r, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.rollbackSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	snapshot, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot))
	if err != nil {
		t.Fatal(err)
	}
	second := core.ID()
	if _, err = s.prepareSSHChange(second, actor, previewSettings(), original, snapshot.Revision()); err != nil {
		t.Fatal(err)
	}
	old, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision)
	if err != nil || old.ID != r.ID || old.Phase != "rolled_back" || readSSHChangeTest(t, s).ID != second {
		t.Fatal("historical retry replaced active operation", err, old.Phase)
	}
	if _, err = s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision); err == nil {
		t.Fatal("another actor rebound historical operation")
	}
}

func TestSSHChangeRejectsUntrustedJournalAndConcurrentOwner(t *testing.T) {
	for _, kind := range []string{"link", "writable", "digest", "lock"} {
		t.Run(kind, func(t *testing.T) {
			s, _, original, revision := sshChangeFixture(t)
			id := core.ID()
			r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(s.Config.StateDir, "ssh-config-changes", "current.json")
			switch kind {
			case "link":
				if err = os.Rename(name, name+".saved"); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(name+".saved", name); err != nil {
					t.Fatal(err)
				}
			case "writable":
				if err = os.Chmod(name, 0o666); err != nil {
					t.Fatal(err)
				}
			case "digest":
				if err = os.WriteFile(name, []byte(`{"receipt":{},"sha256":"invalid"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case "lock":
				tx, e := s.lockSSHChange(false)
				if e != nil {
					t.Fatal(e)
				}
				defer tx.close()
			}
			if _, err = s.applyPreparedSSHChange(context.Background(), id); err == nil {
				t.Fatal("unsafe recovery state accepted")
			}
			assertSSHOriginalFiles(t, s, r)
		})
	}
}

func TestSSHChangeHistoryConflictPreservesForeignArchive(t *testing.T) {
	s, _, original, revision := sshChangeFixture(t)
	id := core.ID()
	if _, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.rollbackSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("independent evidence must not be replaced")
	name := filepath.Join(s.Config.StateDir, "ssh-config-changes", id+".json")
	if err := os.WriteFile(name, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.prepareSSHChange(core.ID(), core.ID(), previewSettings(), original, snapshot.Revision()); err == nil {
		t.Fatal("foreign history overwritten")
	}
	actual, _ := os.ReadFile(name)
	if string(actual) != string(foreign) {
		t.Fatal("foreign history lost")
	}
}

func TestSSHChangeTimerRecoveryHelper(t *testing.T) {
	if os.Getenv("PANEL_SSH_CHANGE_TIMER_HELPER") != "1" {
		t.Skip("independent systemd test helper only")
	}
	s := New(Config{SystemRoot: os.Getenv("PANEL_SSH_CHANGE_TEST_ROOT"), StateDir: os.Getenv("PANEL_SSH_CHANGE_TEST_STATE")})
	m := &sshChangeModel{s: s, listenerPorts: []int{22, 2200, 2222}}
	s.Config.Run = m.run
	r, err := s.rollbackSSHChange(context.Background(), os.Getenv("PANEL_SSH_CHANGE_TEST_ID"))
	if err != nil || r.Phase != "rolled_back" {
		t.Fatal("independent timer recovery failed", r.Phase, err)
	}
	raw, _ := json.Marshal(map[string]any{"PID": os.Getpid(), "invocation_id": os.Getenv("INVOCATION_ID"), "phase": r.Phase})
	if err := os.WriteFile(filepath.Join(s.Config.StateDir, "independent-timer-result.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSSHChangeNativeSystemdTimerRestoresWithoutWriter(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_TIMER") != "1" {
		t.Skip("explicit isolated Debian systemd acceptance only")
	}
	s, m, original, revision := sshChangeFixture(t)
	id := core.ID()
	r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	unit := "panel-m324-ssh-test-" + id
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = RunCommand(ctx, "/usr/bin/systemctl", "stop", unit+".timer", unit+".service")
	}()
	args := []string{"--quiet", "--collect", "--unit=" + unit, "--on-active=5s", "--timer-property=AccuracySec=100ms", "--property=User=root", "--property=UMask=0077", "--property=NoNewPrivileges=true", "--property=PrivateTmp=true", "--property=ProtectHome=true", "--property=ProtectSystem=strict", "--property=ReadWritePaths=" + s.Config.SystemRoot, "--setenv=PANEL_SSH_CHANGE_TIMER_HELPER=1", "--setenv=PANEL_SSH_CHANGE_TEST_ROOT=" + s.Config.SystemRoot, "--setenv=PANEL_SSH_CHANGE_TEST_STATE=" + s.Config.StateDir, "--setenv=PANEL_SSH_CHANGE_TEST_ID=" + id, "--", executable, "-test.run=^TestSSHChangeTimerRecoveryHelper$", "-test.v"}
	if out, err := RunCommand(context.Background(), "/usr/bin/systemd-run", args...); err != nil {
		t.Fatal("could not arm independent systemd timer", err, out)
	}
	m.nativeTimerUnit = unit
	if result, err := s.applyPreparedSSHChange(context.Background(), id); err != nil || result.Phase != "pending_login" {
		t.Fatal("candidate did not enter pending with physical timer already active", result.Phase, err)
	}
	deadline := time.Now().Add(20 * time.Second)
	var result map[string]any
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(filepath.Join(s.Config.StateDir, "independent-timer-result.json"))
		if err == nil && json.Unmarshal(raw, &result) == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if result["phase"] != "rolled_back" || result["invocation_id"] == "" || result["invocation_id"] == nil || result["PID"] == float64(os.Getpid()) {
		t.Fatal("no independent systemd recovery process proved", result)
	}
	assertSSHOriginalFiles(t, s, r)
	if current := readSSHChangeTest(t, s); current.Phase != "rolled_back" {
		t.Fatal("timer did not persist terminal recovery", current.Phase)
	}
	t.Logf("physical five-second systemd timer was active before first exchange; independent helper PID=%v invocation=%v restored originals; host SSH reload remained modeled", result["PID"], result["invocation_id"])
}
