//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecurityRecoveryObserverReadOnlyAndPrivate(t *testing.T) {
	s, _ := hardeningTestService(t)
	if p := s.securityRecoveryPage(); p.Blocked || p.State != "ready" || len(p.Records) != 0 {
		t.Fatal(p)
	}
	if _, err := os.Stat(filepath.Join(s.Config.StateDir, "security-recovery")); !os.IsNotExist(err) {
		t.Fatal("observer created persistent state", err)
	}
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSecurityRecovery(false)
	if err != nil {
		t.Fatal(err)
	}
	j := securityTestReceipt(t, s)
	j.Before[2] = securityTarget([]byte("PRIVATE-MANIFEST-AND-SECRET"), 0600)
	tx.receipt = j
	if err = tx.save("prepared"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Config.StateDir, "security-recovery", "journal.json")
	raw, _ := os.ReadFile(path)
	p := s.securityRecoveryPage()
	if !p.Blocked || p.State != "applying" || p.Current == nil || p.Current.ID != j.ID {
		t.Fatal("live writer falsely reported as recoverable orphan", p)
	}
	tx.close()
	p = s.securityRecoveryPage()
	if !p.Blocked || p.State != "pending" || p.Current == nil || p.Current.ID != j.ID {
		t.Fatal("orphaned receipt not distinguished", p)
	}
	public, _ := json.Marshal(p)
	for _, forbidden := range []string{"PRIVATE-MANIFEST", "kernel_before", "kernel_after", "before", "after", "sysctl", s.Config.StateDir} {
		if strings.Contains(string(public), forbidden) {
			t.Fatal("private recovery data leaked", forbidden)
		}
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(raw) {
		t.Fatal("status observer modified the receipt")
	}
	status := core.SoftwareAppStatus{ID: "intrusion-prevention", Healthy: true}
	applySecurityRecoveryStatus(&status, p)
	if status.Recovery == nil || !status.Recovery.Blocked || status.Healthy || status.Recovery.Record.App != "system-hardening" {
		t.Fatal("shared mutation lock hidden from other builtin", status)
	}
	if err = os.WriteFile(path, []byte(`{"PRIVATE-PARSE-ERROR":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	p = s.securityRecoveryPage()
	public, _ = json.Marshal(p)
	if p.State != "unavailable" || !p.Blocked || strings.Contains(string(public), "PRIVATE-PARSE-ERROR") {
		t.Fatal("invalid journal exposed error or allowed mutation", string(public))
	}
}

func TestSecurityRecoveryHistoryBoundedAndValidated(t *testing.T) {
	s, _ := hardeningTestService(t)
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSecurityRecovery(false)
	if err != nil {
		t.Fatal(err)
	}
	j := securityTestReceipt(t, s)
	for i := 1; i <= 35; i++ {
		j.ID = fmt.Sprintf("%032x", i)
		j.Phase = "restored"
		j.UpdatedAt = time.Date(2020, 1, 1, 0, 0, i, 0, time.UTC).Format(time.RFC3339Nano)
		raw, _ := json.Marshal(j)
		sum := sha256.Sum256(raw)
		data, _ := json.Marshal(securityEnvelope{raw, hex.EncodeToString(sum[:])})
		if err = securityWrite(tx.root, j.ID+".json", data, 0600, 0); err != nil {
			t.Fatal(err)
		}
	}
	tx.close()
	p := s.securityRecoveryPage()
	if p.Blocked || len(p.Records) != 32 || !p.HasMore || p.Records[1].ID != fmt.Sprintf("%032x", 35) {
		t.Fatal("recent history not bounded or ordered", p)
	}
	base := filepath.Join(s.Config.StateDir, "security-recovery")
	if err = os.Symlink("journal.json", filepath.Join(base, fmt.Sprintf("%032x", 99)+".json")); err != nil {
		t.Fatal(err)
	}
	p = s.securityRecoveryPage()
	if p.Blocked || p.HistoryDetail == "" {
		t.Fatal("untrusted history confused current state or was hidden", p)
	}
	for _, r := range p.Records {
		if r.ID == fmt.Sprintf("%032x", 99) {
			t.Fatal("historical link accepted")
		}
	}
	status := core.SoftwareAppStatus{ID: "system-hardening", Installed: true, Healthy: true}
	applySecurityRecoveryStatus(&status, p)
	if status.Recovery == nil || status.Recovery.State != "committed" || !status.Healthy {
		t.Fatal("terminal record misrepresented", status)
	}
	if err = os.Remove(filepath.Join(base, "journal.json")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(fmt.Sprintf("%032x", 35)+".json", filepath.Join(base, "journal.json")); err != nil {
		t.Fatal(err)
	}
	if p = s.securityRecoveryPage(); !p.Blocked || p.State != "unavailable" {
		t.Fatal("current journal link not refused", p)
	}
}

func TestSecurityRecoveryContainedConfigAndLockLinksRefused(t *testing.T) {
	s, _ := hardeningTestService(t)
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	conf := s.securityPaths("system-hardening")[0]
	data, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(filepath.Dir(conf), "contained-real.conf")
	if err = os.WriteFile(sibling, data, 0644); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Base(sibling), conf); err != nil {
		t.Fatal(err)
	}
	if _, err = s.securityImages("system-hardening"); err == nil {
		t.Fatal("contained config link was followed")
	}
	root, err := s.securityRecoveryRoot(false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	base := filepath.Join(s.Config.StateDir, "security-recovery")
	if err = os.Remove(filepath.Join(base, "mutation.lock")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, "other-lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("other-lock", filepath.Join(base, "mutation.lock")); err != nil {
		t.Fatal(err)
	}
	if tx, e := s.lockSecurityRecovery(false); e == nil {
		tx.close()
		t.Fatal("contained mutation-lock link was followed")
	}
	if p := s.securityRecoveryPage(); !p.Blocked || p.State != "unavailable" {
		t.Fatal("observer hid a contained lock link", p)
	}
	if f, e := openSecurityLeaf(root, "../outside", os.O_RDONLY, 0); e == nil {
		f.Close()
		t.Fatal("fixed leaf accepted traversal")
	}
}
