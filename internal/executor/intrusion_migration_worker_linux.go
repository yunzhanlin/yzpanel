//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionMigrationWorkerDirectory = "intrusion-migration-workers"
const intrusionMigrationWorkerFlag = "--intrusion-migration-worker"
const intrusionMigrationWorkerPropertyQuery = "--property=Id,Transient,MainPID,InvocationID,ControlGroup,MemoryHigh,MemoryMax,MemorySwapMax,CPUQuotaPerSecUSec,TasksMax,RuntimeMaxUSec,Restart,User,Group,NoNewPrivileges,ProtectSystem,DropInPaths,ReadWritePaths,PrivateTmp,PrivateMounts,PrivateDevices,ProtectHome,ProtectKernelTunables,ProtectKernelModules,ProtectControlGroups,CapabilityBoundingSet,AmbientCapabilities"

type intrusionMigrationLaunch struct {
	Format    int                     `json:"format"`
	JobID     string                  `json:"job_id"`
	Program   intrusionBackendProgram `json:"program"`
	BootID    string                  `json:"boot_id"`
	CreatedAt string                  `json:"created_at"`
}

type intrusionMigrationWorkerClaim struct {
	JobID        string `json:"job_id"`
	IntentSHA256 string `json:"intent_sha256"`
	InvocationID string `json:"invocation_id"`
	PID          int    `json:"pid"`
	At           string `json:"at"`
}

func intrusionMigrationWorkerUnit(id string) string {
	return "panel-intrusion-migrate-" + id + ".service"
}

func intrusionMigrationWorkerProperties() []string {
	return []string{"Type=exec", "User=root", "Group=root", "Restart=no", "KillMode=control-group", "UMask=0077",
		"CPUQuota=100%", "MemoryHigh=192M", "MemoryMax=256M", "MemorySwapMax=0", "TasksMax=64", "RuntimeMaxSec=90s",
		"NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateMounts=yes", "PrivateDevices=yes", "ProtectHome=yes",
		"ProtectSystem=strict", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
		"RestrictNamespaces=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_NET_ADMIN", "AmbientCapabilities=",
		"SystemCallFilter=~ptrace process_vm_writev",
		"ReadWritePaths=/etc/panel/security-apps /etc/fail2ban /etc/systemd/system/fail2ban.service.d /var/lib/panel-executor"}
}

func (s *Service) intrusionMigrationWorkerRoot(create bool) (*os.Root, error) {
	parent, err := s.securityParent(s.Config.StateDir, false, 0700)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	root, _, err := intrusionBackendOpenPrivate(parent, intrusionMigrationWorkerDirectory, create)
	return root, err
}

func (s *Service) intrusionMigrationLaunchRead(id string) (out intrusionMigrationLaunch, raw []byte, err error) {
	if !core.ValidID(id) {
		return out, nil, errors.New("迁移辅助进程原任务无效")
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		return out, nil, err
	}
	defer root.Close()
	raw, pin, err := intrusionRejoinRead(root, id+".json", id+".json", 8192)
	if err != nil {
		return out, nil, err
	}
	if !pin.Exists {
		return out, nil, os.ErrNotExist
	}
	if pin.Mode != 0600 || !intrusionStartupRestartCanonical(raw, &out) || out.Format != 1 || out.JobID != id ||
		!intrusionBackendReleaseProgram.MatchString(out.Program.Path) || !intrusionBackendDigestValid(out.Program.SHA256) ||
		!hardeningBootID.MatchString(out.BootID) || !hardeningCanonicalTime(out.CreatedAt) {
		return out, nil, errors.New("迁移辅助进程原意图不完整")
	}
	return out, raw, nil
}

// The original intent is exclusive and durable before the one systemd-run.
// Missing or ambiguous replies never authorize another submission.
func (s *Service) startIntrusionMigrationWorker(ctx context.Context, id string, add func(string)) error {
	if !core.ValidID(id) || ctx.Err() != nil {
		return errors.New("迁移辅助进程原任务或期限无效")
	}
	if _, _, err := s.intrusionMigrationLaunchRead(id); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("原迁移辅助进程已有启动意图，请查询同一任务"), err)
	}
	compatible, err := s.lockIntrusionCompatibility(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if compatible != nil {
			compatible()
		}
	}()
	if err = s.intrusionFactoryTransitionPending(); err != nil {
		return err
	}
	if err = s.intrusionMigrationLaunchAdmission(); err != nil {
		return err
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	program, err := intrusionBackendProgramRead(path, true)
	if err != nil {
		return err
	}
	boot, err := s.intrusionJournalBoot()
	if err != nil {
		return err
	}
	launch := intrusionMigrationLaunch{1, id, program, boot, core.Now()}
	raw, err := json.Marshal(launch)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	root, err := s.intrusionMigrationWorkerRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, id+".json", raw); err != nil {
		return err
	}
	// The durable launch now blocks competing mutations. Drop the parent
	// compatibility lease before the helper can acquire its own original lock.
	compatible()
	compatible = nil
	args := []string{"--unit=" + intrusionMigrationWorkerUnit(id), "--no-block"}
	for _, property := range intrusionMigrationWorkerProperties() {
		args = append(args, "--property="+property)
	}
	args = append(args, "--", program.Path, intrusionMigrationWorkerFlag, id)
	if _, err = s.Config.Run(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return errors.Join(errors.New("原迁移辅助进程启动回复未知，请按原任务查询，未再次启动"), err)
	}
	add("原迁移辅助进程已提交，等待原守卫与独立观察回执")
	return errors.New("原迁移辅助进程已提交，结果待核对")
}

// Launch evidence also covers the interval before the helper saves its guard.
// Retained launches cease blocking only after the existing full startup-history
// verifier can account for the original terminal and guard removal.
func (s *Service) intrusionMigrationLaunchAdmission() error {
	return s.intrusionMigrationLaunchAdmissionContext(context.Background())
}

func (s *Service) intrusionMigrationLaunchAdmissionContext(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(3*intrusionJournalRecords + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 3*intrusionJournalRecords {
		return errors.New("迁移辅助进程库存未知或超限")
	}
	for _, name := range names {
		if e := ctx.Err(); e != nil {
			return e
		}
		id := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".json"), ".started"), ".closed")
		if !core.ValidID(id) || name != id+".json" && name != id+".started.json" && name != id+".closed.json" {
			return errors.New("迁移辅助进程存在未知或部分记录")
		}
		_, launch, readErr := s.intrusionMigrationLaunchRead(id)
		if readErr != nil {
			return readErr
		}
		if name == id+".started.json" {
			raw, pin, err := intrusionRejoinRead(root, name, name, 8192)
			var claim intrusionMigrationWorkerClaim
			if err != nil || !pin.Exists || pin.Mode != 0600 || decodeIntrusionV2JSON(raw, &claim) != nil || claim.JobID != id || claim.IntentSHA256 != hardeningJournalDigest(launch) || !core.ValidID(claim.InvocationID) || claim.PID < 1 || !hardeningCanonicalTime(claim.At) {
				return errors.New("迁移辅助进程原执行声明不完整")
			}
		}
		if _, err = s.intrusionMigrationResultRead(id); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, _, err = s.intrusionStartupTerminalRead(id); err != nil {
			// New-format history cannot fall through the old reader or turn mere
			// terminal presence into closure. This check is read-only and deliberately
			// does not recurse into launch/pending admission.
			if err = s.intrusionStartupCurrentTargetHistoryClosedContext(ctx, id); err != nil {
				return errors.Join(errors.New("原迁移辅助进程结果尚未闭合，请核对原任务"), err)
			}
		}
	}
	return ctx.Err()
}

// A root-only CLI with exactly one original job argument. All paths, budgets
// and executable identity come from the sealed intent and this fixed profile.
func RunIntrusionMigrationWorker(ctx context.Context, id string, add func(string)) error {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return errors.New("迁移辅助进程需要 root 和有效原任务")
	}
	if err := core.CheckIntrusionMigrationRelease(); err != nil {
		return err
	}
	s := New(Config{StateDir: "/var/lib/panel-executor"})
	return s.runIntrusionMigrationWorker(ctx, id, add)
}

func (s *Service) runIntrusionMigrationWorker(ctx context.Context, id string, add func(string)) error {
	intent, raw, err := s.intrusionMigrationLaunchRead(id)
	if err != nil {
		return err
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	program, err := intrusionBackendProgramRead(path, true)
	if err != nil || program != intent.Program {
		return errors.Join(errors.New("迁移工作程序与原启动意图不同"), err)
	}
	boot, err := s.intrusionJournalBoot()
	if err != nil || boot != intent.BootID {
		return errors.New("迁移工作启动身份已改变")
	}
	command, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || !bytes.Equal(command, []byte(path+"\x00"+intrusionMigrationWorkerFlag+"\x00"+id+"\x00")) {
		return errors.New("迁移工作进程命令不属于原固定入口")
	}
	unit := intrusionMigrationWorkerUnit(id)
	props, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit, intrusionMigrationWorkerPropertyQuery)
	if err != nil {
		return err
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(props), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, exists := values[k]; !ok || exists {
			return errors.New("迁移工作单元属性未知或重复")
		}
		values[k] = v
	}
	if err = validateIntrusionMigrationWorkerProperties(values, id, os.Getpid(), os.Getenv("INVOCATION_ID")); err != nil {
		return err
	}
	cgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(cgroup) != "0::"+values["ControlGroup"]+"\n" {
		return errors.New("迁移工作进程实际 cgroup 不匹配")
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()
	claim, err := intrusionBackendGuardEncode(intrusionMigrationWorkerClaim{id, hardeningJournalDigest(raw), values["InvocationID"], os.Getpid(), core.Now()})
	if err != nil {
		return err
	}
	if err = intrusionBackendExclusiveWrite(root, id+".started.json", claim); err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, 85*time.Second)
	defer cancel()
	unlock, err := s.lockWebMutationContext(bounded, false)
	if err != nil {
		return errors.Join(err, s.closeIntrusionMigrationBeforePreparation(bounded, id, err))
	}
	defer unlock()
	bounded = context.WithValue(bounded, intrusionJobContextKey{}, id)
	runErr := s.migrateIntrusionBackend(bounded, add)
	return errors.Join(runErr, s.closeIntrusionMigrationBeforePreparation(bounded, id, runErr))
}

func validateIntrusionMigrationWorkerProperties(values map[string]string, id string, pid int, invocation string) error {
	if !core.ValidID(id) || pid < 1 || !core.ValidID(invocation) {
		return errors.New("迁移工作进程身份不完整")
	}
	unit := intrusionMigrationWorkerUnit(id)
	expected := map[string]string{"Id": unit, "Transient": "yes", "MainPID": fmt.Sprint(pid), "InvocationID": invocation, "ControlGroup": "/system.slice/" + unit,
		"MemoryHigh": "201326592", "MemoryMax": "268435456", "MemorySwapMax": "0", "CPUQuotaPerSecUSec": "1s", "TasksMax": "64", "RuntimeMaxUSec": "1min 30s",
		"Restart": "no", "User": "root", "Group": "root", "NoNewPrivileges": "yes", "ProtectSystem": "strict", "DropInPaths": "",
		"ReadWritePaths": "/etc/panel/security-apps /etc/fail2ban /etc/systemd/system/fail2ban.service.d /var/lib/panel-executor",
		"PrivateTmp":     "yes", "PrivateMounts": "yes", "PrivateDevices": "yes", "ProtectHome": "yes", "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
		"CapabilityBoundingSet": "cap_dac_override cap_net_admin cap_sys_ptrace", "AmbientCapabilities": ""}
	for k, v := range expected {
		got, exists := values[k]
		if !exists || got != v {
			return fmt.Errorf("迁移工作单元 %s 未匹配固定约束", k)
		}
	}
	return nil
}
