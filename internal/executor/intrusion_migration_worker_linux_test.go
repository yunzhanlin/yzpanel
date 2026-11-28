//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionMigrationLaunchIsImmutableAndNotAbsentReceipt(t *testing.T) {
	s, _, calls := intrusionRuntimeFixture(t)
	id := core.ID()
	root, err := s.intrusionMigrationWorkerRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	launch := intrusionMigrationLaunch{1, id, intrusionBackendProgram{"/opt/panel/releases/0.1.0-dev.fixture/bin/panel-executor", strings.Repeat("a", 64)}, "85bf00d0-f2cb-4233-aa9b-4a0438efec02", core.Now()}
	raw, _ := json.Marshal(launch)
	raw = append(raw, '\n')
	if err = intrusionBackendExclusiveWrite(root, id+".json", raw); err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	got, again, err := s.intrusionMigrationLaunchRead(id)
	if err != nil || got != launch || string(again) != string(raw) {
		t.Fatal(got, err)
	}
	if receipt, err := s.intrusionJobReceipt(id); err != nil || receipt.State != "pending" || receipt.PlanSHA256 != hardeningJournalDigest(raw) || receipt.RecoveryJobID != "" {
		t.Fatal("launch-only was absent or completed", receipt, err)
	}
	if err = s.startIntrusionMigrationWorker(context.Background(), id, func(string) { t.Fatal("replayed launch") }); err == nil {
		t.Fatal("launch replayed")
	}
	if err = s.intrusionMigrationLaunchAdmission(); err == nil {
		t.Fatal("unclosed launch permitted shared mutation")
	}
	if *calls != 0 || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("launch read changed state or contacted host", *calls)
	}
	if err = os.Remove(filepath.Join(root.Name(), id+".json")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("/dev/null", filepath.Join(root.Name(), id+".json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.intrusionMigrationLaunchRead(id); err == nil {
		t.Fatal("unsafe launch followed")
	}
}

func TestIntrusionMigrationWorkerRejectsUnboundCLI(t *testing.T) {
	for _, id := range []string{"", "../escape", core.ID()} {
		if err := RunIntrusionMigrationWorker(context.Background(), id, func(string) { t.Fatal("unqualified worker progressed") }); err == nil {
			t.Fatal(id)
		}
	}
}

func TestIntrusionMigrationWorkerResourceAndIdentityContract(t *testing.T) {
	id, invocation := core.ID(), core.ID()
	props := map[string]string{
		"Id": intrusionMigrationWorkerUnit(id), "Transient": "yes", "MainPID": "1234", "InvocationID": invocation, "ControlGroup": "/system.slice/" + intrusionMigrationWorkerUnit(id),
		"MemoryHigh": "201326592", "MemoryMax": "268435456", "MemorySwapMax": "0", "CPUQuotaPerSecUSec": "1s", "TasksMax": "64", "RuntimeMaxUSec": "1min 30s",
		"Restart": "no", "User": "root", "Group": "root", "NoNewPrivileges": "yes", "ProtectSystem": "strict", "DropInPaths": "",
		"ReadWritePaths": "/etc/panel/security-apps /etc/fail2ban /etc/systemd/system/fail2ban.service.d /var/lib/panel-executor",
		"PrivateTmp":     "yes", "PrivateMounts": "yes", "PrivateDevices": "yes", "ProtectHome": "yes", "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
		"CapabilityBoundingSet": "cap_dac_override cap_net_admin cap_sys_ptrace", "AmbientCapabilities": ""}
	if err := validateIntrusionMigrationWorkerProperties(props, id, 1234, invocation); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{"MainPID": "1235", "InvocationID": core.ID(), "MemoryMax": "infinity", "MemorySwapMax": "infinity", "CPUQuotaPerSecUSec": "2s", "ReadWritePaths": "/", "DropInPaths": "/foreign.conf", "PrivateMounts": "no", "CapabilityBoundingSet": "cap_sys_admin", "AmbientCapabilities": "cap_net_admin", "Restart": "on-failure"} {
		t.Run(key, func(t *testing.T) {
			original := props[key]
			props[key] = value
			err := validateIntrusionMigrationWorkerProperties(props, id, 1234, invocation)
			props[key] = original
			if err == nil {
				t.Fatal("foreign worker contract accepted")
			}
		})
	}
}

func TestOwnedIntrusionMigrationWorkerSystemdContract(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M632_PROFILE") != "debian12-original-profile-readonly" {
		t.Skip("owned profile inspection only")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-panel-candidate-m554-debian12" {
		t.Fatal("wrong owned QA")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != os.Getenv("PANEL_OWNED_M632_BOOT") {
		t.Fatal("wrong owned boot")
	}
	id := strings.Repeat("6", 32)
	s := New(Config{})
	raw, err := s.Config.Run(context.Background(), "/usr/bin/systemctl", "show", intrusionMigrationWorkerUnit(id), intrusionMigrationWorkerPropertyQuery)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("actual original unit properties\n" + raw)
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatal("invalid property")
		}
		props[k] = v
	}
	if err = validateIntrusionMigrationWorkerProperties(props, id, os.Getpid(), os.Getenv("INVOCATION_ID")); err != nil {
		t.Fatal(err)
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(group) != "0::"+props["ControlGroup"]+"\n" {
		t.Fatal("wrong actual cgroup", err)
	}
}
