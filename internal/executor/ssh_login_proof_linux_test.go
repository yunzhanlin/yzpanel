//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSSHProofParsesKernelIdentityAndSocketInodes(t *testing.T) {
	stat := "123 (sshd) name) S 99 " + strings.Repeat("0 ", 17) + "1000 0 0"
	identity, err := parseSSHProcStat(stat, 123)
	if err != nil || identity.parent != 99 || identity.ticks != 1000 {
		t.Fatal(identity, err)
	}
	for _, raw := range []string{"124 (sshd) S 99 " + strings.Repeat("0 ", 17) + "1000", "123 (sshd) Z 99 " + strings.Repeat("0 ", 17) + "1000", "123 (sshd) S 99 0", "123 (sshd S 99"} {
		if _, err := parseSSHProcStat(raw, 123); err == nil {
			t.Fatal("invalid process accepted", raw)
		}
	}
	if ns, err := sshTicksNS(12345, 100); err != nil || ns != 123450000000 {
		t.Fatal(ns, err)
	}
	if _, err := sshTicksNS(12345, 0); err == nil {
		t.Fatal("unknown clock frequency accepted")
	}
	raw := "ESTAB 0 0 192.0.2.1:2222 198.51.100.2:50001 users:((\"forged-sshd\",pid=7,fd=4)) ino:444 sk:1\n" +
		"ESTAB 0 0 [2001:db8::1]:2222 [2001:db8::2]:50002 users:((\"sshd\",pid=7,fd=4)) ino:555 sk:2\n" +
		"ESTAB 0 0 192.0.2.1:80 198.51.100.2:50003 users:((\"sshd\",pid=7,fd=4)) ino:666 sk:3\n"
	rows, err := sshProofConnections(raw, map[uint64]bool{555: true, 666: true}, []int{2222})
	if err != nil || len(rows) != 1 || rows[0].ServerIP != "2001:db8::1" || rows[0].ClientPort != 50002 {
		t.Fatal("socket ownership guessed from process name", rows, err)
	}
}

func testSSHProof(t *testing.T, s *Service, id string) sshChangeReceipt {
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
	_, now, err := sshBootStamp()
	if err != nil {
		t.Fatal(err)
	}
	// This is a private receipt fixture, never an HTTP or production input.
	r.LoginProof = &sshLoginProof{PID: os.Getpid(), StartedBootNS: r.AppliedBootNS + 1, CapturedBootNS: now, RecordedAt: time.Now().Unix(), BootID: r.BootID, ClientIP: "192.0.2.10", ClientPort: 54321, ServerIP: "192.0.2.1", ServerPort: r.Desired.Ports[0]}
	tx.receipt = r
	if err := tx.save("pending_login"); err != nil {
		t.Fatal(err)
	}
	return tx.receipt
}

func TestSSHChangeCommitRequiresBoundFreshProofAndKeepsTerminalDecision(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id, actor := core.ID(), core.ID()
	if _, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.commitSSHChange(context.Background(), id, actor); err == nil {
		t.Fatal("web confirmation alone committed SSH")
	}
	testSSHProof(t, s, id)
	if _, err := s.commitSSHChange(context.Background(), id, core.ID()); err == nil {
		t.Fatal("other actor confirmed SSH")
	}
	result, err := s.commitSSHChange(context.Background(), id, actor)
	if err != nil || result.Phase != "committed" || m.timerActive || !reflect.DeepEqual(m.listenerPorts, []int{2222}) {
		t.Fatal(result.Phase, err, m)
	}
	reloads := m.reloads
	if _, err := s.commitSSHChange(context.Background(), id, actor); err != nil || m.reloads != reloads {
		t.Fatal("commit replayed mutation", err)
	}
	if late, err := s.rollbackSSHChange(context.Background(), id); err != nil || late.Phase != "committed" || m.reloads != reloads {
		t.Fatal("late timer undid committed decision", late.Phase, err)
	}
}

func TestSSHChangeCommitFailureRestoresOriginalFiles(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id, actor := core.ID(), core.ID()
	r, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	testSSHProof(t, s, id)
	m.failReload = true
	result, err := s.commitSSHChange(context.Background(), id, actor)
	if err == nil || result.Phase != "rolled_back" || m.timerActive {
		t.Fatal("commit failure not restored", result.Phase, err)
	}
	assertSSHOriginalFiles(t, s, r)
}

func TestSSHChangePartialCommitRecoveredFromOriginalSlot(t *testing.T) {
	s, _, original, revision := sshChangeFixture(t)
	id, actor := core.ID(), core.ID()
	r, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	current := testSSHProof(t, s, id)
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	tx.receipt = current
	if err := tx.save("committing"); err != nil {
		t.Fatal(err)
	}
	stage, err := s.sshStageRoot(id, false)
	if err != nil {
		t.Fatal(err)
	}
	err = tx.exchange(stage, 0, true, current.Files[0].Pending, current.Files[0].Final)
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

func TestSSHProofRejectsOldBootOldSessionWrongPortAndExpiredBudget(t *testing.T) {
	s, _, original, revision := sshChangeFixture(t)
	id := core.ID()
	if _, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	r := testSSHProof(t, s, id)
	for _, mutate := range []func(*sshLoginProof){
		func(p *sshLoginProof) { p.BootID = "00000000-0000-0000-0000-000000000000" },
		func(p *sshLoginProof) { p.StartedBootNS = r.AppliedBootNS },
		func(p *sshLoginProof) { p.ServerPort = 22 },
		func(p *sshLoginProof) { p.StartedBootNS = p.CapturedBootNS + 1 },
		func(p *sshLoginProof) { p.CapturedBootNS = r.ArmedBootNS + int64(301*time.Second) },
		func(p *sshLoginProof) { p.RecordedAt = r.Deadline + 1 },
		func(p *sshLoginProof) { p.ClientIP = "not-an-ip" },
	} {
		p := *r.LoginProof
		mutate(&p)
		if validSSHLoginProof(r, p) {
			t.Fatal("invalid proof accepted", p)
		}
	}
	r.Deadline = time.Now().Unix() - 1
	if sshConfirmationOpen(r) {
		t.Fatal("expired confirmation open")
	}
}

// These two helpers are invoked in separate, freshly authenticated strict-host-
// key SSH connections by the local acceptance harness. Source and service data
// stay in a new private fixture; only login proof uses the real ancestor/socket.
func sshNativeProofService(t *testing.T) (*Service, string) {
	t.Helper()
	base := os.Getenv("PANEL_SSH_NATIVE_PROOF_ROOT")
	if !strings.HasPrefix(base, "/var/lib/panel-m325-qa/proof-") || len(strings.TrimPrefix(base, "/var/lib/panel-m325-qa/proof-")) != 32 {
		t.Fatal("invalid dedicated native proof fixture")
	}
	if err := archivePrivateDirectory(base); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: base, StateDir: filepath.Join(base, "state")})
	m := &sshChangeModel{s: s, listenerPorts: []int{22, 2200}}
	s.Config.Run = m.run
	return s, base
}

func TestSSHProofNativePrepareAndRejectOriginalSSHSession(t *testing.T) {
	if os.Getenv("PANEL_SSH_NATIVE_PROOF_STAGE") != "prepare" {
		t.Skip("dedicated SSH connection harness only")
	}
	s, base := sshNativeProofService(t)
	for _, name := range []string{"etc", "etc/ssh", "etc/ssh/sshd_config.d", "state"} {
		if err := os.Mkdir(filepath.Join(base, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	main := "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPasswordAuthentication yes\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\nMaxAuthTries 6\n"
	if err := os.WriteFile(s.systemPath(sshconfig.Main), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.systemPath("/etc/ssh/sshd_config.d/local.conf"), []byte("Port 2200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := sshconfig.Load(sshConfigurationLoader(base))
	if err != nil {
		t.Fatal(err)
	}
	original := sshconfig.Settings{Ports: []int{22, 2200}, PasswordAuthentication: "yes", PermitRootLogin: "prohibit-password", PubkeyAuthentication: "yes", MaxAuthTries: 6}
	desired := previewSettings()
	desired.Ports = []int{22}
	id, actor := core.ID(), core.ID()
	if _, err := s.prepareSSHChange(id, actor, desired, original, snapshot.Revision()); err != nil {
		t.Fatal(err)
	}
	r, err := s.applyPreparedSSHChange(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := captureSSHLoginProof(context.Background(), r); err == nil {
		t.Fatal("original pre-application SSH session accepted")
	}
	raw, _ := json.Marshal(map[string]any{"id": id, "actor": actor, "old_session_rejected": true, "phase": r.Phase})
	if err := os.WriteFile(filepath.Join(base, "native-proof-info.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Log("actual original SSH connection rejected; private candidate awaits a separately authenticated new connection")
}

func TestSSHProofNativeNewSSHConnectionAndPrivateCommit(t *testing.T) {
	if os.Getenv("PANEL_SSH_NATIVE_PROOF_STAGE") != "confirm" {
		t.Skip("dedicated new SSH connection harness only")
	}
	s, base := sshNativeProofService(t)
	raw, err := os.ReadFile(filepath.Join(base, "native-proof-info.json"))
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		ID    string `json:"id"`
		Actor string `json:"actor"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	r, err := s.recordSSHLoginProof(context.Background(), info.ID)
	if err != nil || r.LoginProof == nil {
		t.Fatal("actual new SSH proof failed", err)
	}
	proof := r.LoginProof
	if _, err := s.commitSSHChange(context.Background(), info.ID, core.ID()); err == nil {
		t.Fatal("another actor confirmed operation")
	}
	committed, err := s.commitSSHChange(context.Background(), info.ID, info.Actor)
	if err != nil || committed.Phase != "committed" {
		t.Fatal("private final commit failed", committed.Phase, err)
	}
	result, _ := json.Marshal(map[string]any{"phase": committed.Phase, "real_new_session_proven": true, "proof_pid": proof.PID, "proof_server_port": proof.ServerPort, "proof_started_after_application": proof.StartedBootNS > r.AppliedBootNS, "applied_boot_ns": r.AppliedBootNS, "proof_started_boot_ns": proof.StartedBootNS, "proof_captured_boot_ns": proof.CapturedBootNS, "host_SSH_configuration_modified": false, "service_reload_and_listener_rows": "modeled"})
	if err := os.WriteFile(filepath.Join(base, "native-proof-result.json"), result, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Log("actual new SSH ancestor/socket proof accepted and bound private commit completed; server port=" + strconv.Itoa(proof.ServerPort))
}
