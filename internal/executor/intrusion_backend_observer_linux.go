//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionBackendRecoveryDirectory = "intrusion-backend-recovery"
const intrusionBackendObserverFlag = "--observe-intrusion-backend-recovery"
const intrusionBackendObserverDelay = "45s"
const intrusionBackendArmBytes = 3 << 20

type intrusionBackendProgram struct{ Path, SHA256 string }
type intrusionBackendArm struct {
	Format      int                     `json:"format"`
	ID          string                  `json:"id"`
	Attempt     string                  `json:"attempt"`
	CreatedAt   string                  `json:"created_at"`
	Program     intrusionBackendProgram `json:"program"`
	GuardSHA256 string                  `json:"guard_sha256"`
	Guard       intrusionBackendGuard   `json:"guard"`
}
type intrusionBackendObserverRecord struct {
	Format        int    `json:"format"`
	ID            string `json:"id"`
	Attempt       string `json:"attempt"`
	GuardSHA256   string `json:"guard_sha256"`
	ProgramSHA256 string `json:"program_sha256"`
	State         string `json:"state"`
	At            string `json:"at"`
}

func intrusionBackendRecoveryKey(id, attempt string) (string, error) {
	if !core.ValidID(id) || !core.ValidID(attempt) || id == attempt {
		return "", errors.New("独立入侵观察需要原任务和不同尝试身份")
	}
	return id + ":" + attempt, nil
}
func intrusionBackendRecoveryKeyParts(key string) (string, string, error) {
	if len(key) != 65 || key[32] != ':' {
		return "", "", errors.New("独立入侵观察参数不是固定原身份")
	}
	id, attempt := key[:32], key[33:]
	_, err := intrusionBackendRecoveryKey(id, attempt)
	return id, attempt, err
}
func intrusionBackendObserverUnit(id, attempt string) string {
	return "panel-intrusion-backend-observe-" + id + "-" + attempt + ".service"
}

var intrusionBackendReleaseProgram = regexp.MustCompile(`^/opt/panel/releases/[A-Za-z0-9][A-Za-z0-9._+-]{0,127}/bin/panel-executor$`)

func intrusionBackendProgramRead(path string, production bool) (intrusionBackendProgram, error) {
	out := intrusionBackendProgram{Path: path}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || strings.ContainsAny(path, " \t\r\n\x00;") || production && !intrusionBackendReleaseProgram.MatchString(path) {
		return out, errors.New("独立入侵观察程序不是固定发布程序")
	}
	root, err := intrusionBackendProgramParent(filepath.Dir(path))
	if err != nil {
		return out, err
	}
	defer root.Close()
	info, err := root.Lstat(filepath.Base(path))
	if err != nil || !hardeningFileInfo(info, false) || info.Mode().Perm()&0111 == 0 || info.Size() < 1 || info.Size() > 128<<20 {
		return out, errors.New("独立入侵观察程序身份、权限或容量异常")
	}
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return out, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !intrusionUpgradeSame(info, opened) {
		return out, errors.New("独立观察程序打开期间改变")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (128<<20)+1))
	after, e := f.Stat()
	visible, ve := root.Lstat(filepath.Base(path))
	if err != nil || e != nil || ve != nil || n != info.Size() || !intrusionUpgradeSame(info, after) || !intrusionUpgradeSame(info, visible) {
		return out, errors.New("独立观察程序读取期间改变")
	}
	out.SHA256 = hex.EncodeToString(h.Sum(nil))
	return out, nil
}

func intrusionBackendProgramParent(path string) (*os.Root, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		info, e := root.Lstat(part)
		if e != nil || !intrusionAdmissionDirectory(info) {
			root.Close()
			return nil, errors.New("独立观察程序祖先目录不可信")
		}
		child, e := root.OpenRoot(part)
		if e != nil {
			root.Close()
			return nil, e
		}
		opened, e := child.Stat(".")
		if e != nil || !intrusionUpgradeSame(info, opened) {
			child.Close()
			root.Close()
			return nil, errors.New("独立观察程序目录打开期间改变")
		}
		root.Close()
		root = child
	}
	return root, nil
}

func intrusionBackendArmEncode(value any) ([]byte, error) {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if len(b) > intrusionBackendArmBytes {
		return nil, errors.New("独立入侵观察记录超过固定容量")
	}
	return b, nil
}
func intrusionBackendArmDecodeUncached(raw []byte) (intrusionBackendArm, error) {
	var a intrusionBackendArm
	if len(raw) == 0 || len(raw) > intrusionBackendArmBytes || decodeIntrusionV2JSON(raw, &a) != nil || a.Format != 1 || !hardeningCanonicalTime(a.CreatedAt) || a.CreatedAt < a.Guard.StartedAt || a.ID != a.Guard.ID || a.Attempt != a.Guard.Attempt || !intrusionBackendDigestValid(a.Program.SHA256) || !filepath.IsAbs(a.Program.Path) || filepath.Clean(a.Program.Path) != a.Program.Path || strings.ContainsAny(a.Program.Path, " \t\r\n\x00;") {
		return a, errors.New("独立入侵观察原记录未知或不完整")
	}
	if _, err := intrusionBackendRecoveryKey(a.ID, a.Attempt); err != nil {
		return a, err
	}
	g, err := intrusionBackendGuardEncode(a.Guard)
	if err != nil {
		return a, err
	}
	if _, err = intrusionBackendGuardDecode(g); err != nil {
		return a, err
	}
	if a.GuardSHA256 != hardeningJournalDigest(g) {
		return a, errors.New("独立入侵观察未绑定完整guard")
	}
	canonical, err := intrusionBackendArmEncode(a)
	if err != nil || !bytes.Equal(canonical, raw) {
		return a, errors.New("独立观察不是原完整规范记录，未修补")
	}
	return a, nil
}

func (s *Service) intrusionBackendObserverRoot(id, attempt string, create bool) (*os.Root, bool, error) {
	if _, err := intrusionBackendRecoveryKey(id, attempt); err != nil {
		return nil, false, err
	}
	parent, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, false, err
	}
	defer parent.Close()
	base, _, err := intrusionBackendOpenPrivate(parent, intrusionBackendRecoveryDirectory, create)
	if err != nil {
		return nil, false, err
	}
	defer base.Close()
	f, err := base.Open(".")
	if err != nil {
		return nil, false, err
	}
	items, err := f.ReadDir(intrusionJournalRecords + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(items) > intrusionJournalRecords {
		return nil, false, errors.New("独立入侵观察库存超过固定容量")
	}
	name := id + "-" + attempt
	for _, item := range items {
		n := item.Name()
		info, e := base.Lstat(n)
		if len(n) != 65 || n[32] != '-' || !core.ValidID(n[:32]) || !core.ValidID(n[33:]) || e != nil || !hardeningJournalDirectoryInfo(info) {
			return nil, false, errors.New("独立入侵观察库存含未知证据")
		}
		if n[:32] == id && n != name {
			return nil, false, errors.New("原入侵任务已绑定另一观察尝试，未重提")
		}
	}
	if create && len(items) >= intrusionJournalRecords {
		if _, e := base.Lstat(name); errors.Is(e, os.ErrNotExist) {
			return nil, false, errors.New("独立入侵观察库存已满，未清理证据")
		}
	}
	child, created, err := intrusionBackendOpenPrivate(base, name, create)
	if err != nil {
		return nil, false, err
	}
	info, e := base.Lstat(name)
	opened, oe := child.Stat(".")
	if e != nil || oe != nil || !os.SameFile(info, opened) || !s.intrusionManifestAnchorCurrent(parent) {
		child.Close()
		return nil, false, errors.New("独立观察命名身份改变")
	}
	return child, created, nil
}

func intrusionBackendObserverRead(root *os.Root, name string) ([]byte, error) {
	limit := int64(16 << 10)
	if name == "arm.json" {
		limit = intrusionBackendArmBytes
	} else if name != "fence.json" && name != "observation.json" {
		return nil, errors.New("独立观察只读取固定记录")
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !hardeningFileInfo(info, true) || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > limit {
		return nil, errors.New("独立观察记录身份或容量异常")
	}
	f, err := openRootPathNoLinks(root, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !intrusionUpgradeSame(info, opened) {
		return nil, errors.New("独立观察记录打开期间改变")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	after, e := f.Stat()
	visible, ve := root.Lstat(name)
	anchor, ae := root.Stat(".")
	named, ne := os.Lstat(root.Name())
	if err != nil || e != nil || ve != nil || ae != nil || ne != nil || !os.SameFile(anchor, named) || !hardeningJournalDirectoryInfo(named) || int64(len(raw)) != info.Size() || !intrusionUpgradeSame(info, after) || !intrusionUpgradeSame(info, visible) {
		return nil, errors.New("独立观察记录读取期间改变")
	}
	return raw, nil
}

func (s *Service) intrusionBackendObserverArmRead(id, attempt string) (intrusionBackendArm, error) {
	var out intrusionBackendArm
	root, _, err := s.intrusionBackendObserverRoot(id, attempt, false)
	if err != nil {
		return out, err
	}
	defer root.Close()
	raw, err := intrusionBackendObserverRead(root, "arm.json")
	if err != nil {
		return out, err
	}
	out, err = intrusionBackendArmDecode(raw)
	if err != nil || out.ID != id || out.Attempt != attempt {
		return out, errors.New("独立观察原身份不匹配")
	}
	return out, nil
}

// Only the fixed original controller calls this. A failed or lost systemd-run
// reply is UNKNOWN: retain arm.json and inspect the same service/timer. Never
// issue another start, even if a later observation is missing or timed out.
func (s *Service) armIntrusionBackendObserver(ctx context.Context, lock *os.File, g intrusionBackendGuard, program intrusionBackendProgram) (intrusionBackendArm, error) {
	a := intrusionBackendArm{Format: 1, ID: g.ID, Attempt: g.Attempt, CreatedAt: core.Now(), Guard: g, Program: program}
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return a, err
	}
	a.GuardSHA256 = hardeningJournalDigest(raw)
	encoded, err := intrusionBackendArmEncode(a)
	if err != nil {
		return a, err
	}
	if _, err = intrusionBackendArmDecode(encoded); err != nil {
		return a, err
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		return a, err
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return a, err
	}
	actual, err := intrusionBackendProgramRead(program.Path, false)
	if err != nil || actual != program {
		return a, errors.New("独立观察程序不等于原已核程序")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return a, err
	}
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || string(boot) != p.BootID+"\n" {
		return a, errors.New("启用独立观察前boot改变")
	}
	_, prepared, err := s.intrusionBackendPlanRead(g.ID)
	if err != nil || !bytes.Equal(prepared, g.Preparation) {
		return a, errors.New("独立观察缺少原不可变准备")
	}
	writable, err := s.intrusionStartupObserverWritablePaths(g)
	if err != nil {
		return a, err
	}
	if g.Protection != nil {
		if err = intrusionStartupProtectedNamespace(g); err != nil {
			return a, err
		}
		c, e := openIntrusionNftCAS()
		if e != nil {
			return a, e
		}
		generation, e := c.generation(ctx)
		c.Close()
		if e != nil || generation != g.Protection.BeforeGeneration {
			return a, errors.New("受保护Startup arm前原内核代次改变")
		}
	}
	root, created, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, true)
	if err != nil {
		return a, err
	}
	defer root.Close()
	if !created {
		return a, errors.New("原独立观察尝试目录已存在，未修补或重启")
	}
	if err = intrusionBackendExclusiveWrite(root, "arm.json", encoded); err != nil {
		return a, err
	}
	unit := intrusionBackendObserverUnit(g.ID, g.Attempt)
	key, _ := intrusionBackendRecoveryKey(g.ID, g.Attempt)
	props := []string{"Type=exec", "Restart=no", "CPUQuota=100%", "MemoryHigh=192M", "MemoryMax=256M", "MemorySwapMax=0", "TasksMax=64", "NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateMounts=yes", "PrivateDevices=yes", "ProtectSystem=strict", "ProtectHome=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "RestrictNamespaces=yes", "CapabilityBoundingSet=CAP_DAC_OVERRIDE", "ReadWritePaths=" + strings.Join(writable, " "), "UMask=0077", "RuntimeMaxSec=45s"}
	if g.Startup != nil {
		// Read the exact original daemon's proc namespace/executable identity.
		// Block the two modifying ptrace syscalls while retaining that proc
		// permission. This profile belongs only to the fixed transient task.
		props = append(props, "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_PTRACE", "SystemCallFilter=~ptrace process_vm_writev")
	}
	if g.Protection != nil {
		props = append(props, "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_NET_ADMIN CAP_SYS_PTRACE", "NetworkNamespacePath=/proc/1/ns/net")
	}
	args := []string{"--unit=" + unit, "--on-active=" + intrusionBackendObserverDelay, "--timer-property=AccuracySec=1s", "--timer-property=RandomizedDelaySec=0"}
	for _, p := range props {
		args = append(args, "--property="+p)
	}
	args = append(args, program.Path, intrusionBackendObserverFlag, key)
	if _, err = s.Config.Run(ctx, "/usr/bin/systemd-run", args...); err != nil {
		return a, err
	}
	if err = s.intrusionBackendObserverWaiting(ctx, a); err != nil {
		return a, err
	}
	return a, nil
}

func intrusionBackendObserverProps(raw string) (map[string]string, error) {
	if len(raw) > 32<<10 || !strings.HasSuffix(raw, "\n") || strings.ContainsAny(raw, "\r\x00") {
		return nil, errors.New("独立观察单元属性未知")
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, errors.New("独立观察属性不完整")
		}
		if _, seen := out[k]; seen {
			return nil, errors.New("独立观察属性重复")
		}
		out[k] = v
	}
	return out, nil
}
func (s *Service) intrusionBackendObserverWaiting(ctx context.Context, a intrusionBackendArm) error {
	unit := strings.TrimSuffix(intrusionBackendObserverUnit(a.ID, a.Attempt), ".service") + ".timer"
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit, "--property=Id,ActiveState,SubState,Unit,DropInPaths")
	if err != nil {
		return err
	}
	p, err := intrusionBackendObserverProps(raw)
	if err != nil || len(p) != 5 || p["Id"] != unit || p["ActiveState"] != "active" || p["SubState"] != "waiting" || p["Unit"] != intrusionBackendObserverUnit(a.ID, a.Attempt) || p["DropInPaths"] != "" {
		return errors.New("原独立观察timer不是明确等待状态，未重新启动")
	}
	raw, err = s.Config.Run(ctx, "/usr/bin/systemctl", "show", intrusionBackendObserverUnit(a.ID, a.Attempt), "--property="+intrusionBackendObserverPropertiesFor(a.Guard))
	if err != nil {
		return err
	}
	p, err = intrusionBackendObserverProps(raw)
	if err != nil {
		return err
	}
	return s.intrusionBackendObserverServiceValidate(a, p, false)
}

const intrusionBackendObserverServiceProperties = "Id,MainPID,ControlPID,ActiveState,ExecStart,InvocationID,DropInPaths,CPUQuotaPerSecUSec,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,NoNewPrivileges,ReadWritePaths,ProtectSystem"

func intrusionBackendObserverPropertiesFor(g intrusionBackendGuard) string {
	if g.Protection != nil {
		return intrusionBackendObserverServiceProperties + ",CapabilityBoundingSet,SystemCallFilter,NetworkNamespacePath"
	}
	if g.Startup != nil {
		return intrusionBackendObserverServiceProperties + ",CapabilityBoundingSet,SystemCallFilter"
	}
	return intrusionBackendObserverServiceProperties
}

func (s *Service) intrusionBackendObserverServiceValidate(a intrusionBackendArm, p map[string]string, running bool) error {
	unit := intrusionBackendObserverUnit(a.ID, a.Attempt)
	key, _ := intrusionBackendRecoveryKey(a.ID, a.Attempt)
	want := "path=" + a.Program.Path + " ; argv[]=" + a.Program.Path + " " + intrusionBackendObserverFlag + " " + key + " ;"
	count := 15
	if a.Guard.Startup != nil {
		count = 17
		caps := "cap_dac_override cap_sys_ptrace"
		if a.Guard.Protection != nil {
			count = 18
			caps = "cap_dac_override cap_net_admin cap_sys_ptrace"
			if p["NetworkNamespacePath"] != "/proc/1/ns/net" {
				return errors.New("受保护Startup独立恢复网络命名空间路径不符")
			}
		}
		filter := strings.Fields(strings.TrimPrefix(p["SystemCallFilter"], "~"))
		slices.Sort(filter)
		if p["CapabilityBoundingSet"] != caps || !strings.HasPrefix(p["SystemCallFilter"], "~") || !slices.Equal(filter, []string{"process_vm_writev", "ptrace"}) {
			return errors.New("独立启动观察的proc权限或修改调用限制不符")
		}
	}
	if len(p) != count || p["Id"] != unit || p["ControlPID"] != "0" || p["DropInPaths"] != "" || strings.Count(p["ExecStart"], "argv[]=") != 1 || !strings.HasPrefix(p["ExecStart"], "{ "+want) {
		return errors.New("独立入侵观察单元程序或原身份不符")
	}
	if running {
		if p["MainPID"] != strconv.Itoa(os.Getpid()) || p["ActiveState"] != "active" || !core.ValidID(p["InvocationID"]) || os.Getenv("INVOCATION_ID") != p["InvocationID"] {
			return errors.New("独立入侵观察实际进程身份不符")
		}
	} else if p["MainPID"] != "0" || p["ActiveState"] != "inactive" {
		return errors.New("独立观察已经启动或状态未知，未作为新截止时间")
	}
	writable, err := s.intrusionStartupObserverWritablePaths(a.Guard)
	if err != nil {
		return err
	}
	// systemd exposes this path list in its own order; require the exact set,
	// with no duplicates, optional prefixes or broad parent substitutions.
	actual := strings.Fields(p["ReadWritePaths"])
	slices.Sort(writable)
	slices.Sort(actual)
	if !slices.Equal(writable, actual) {
		return errors.New("独立入侵观察固定可写目录不符")
	}
	for k, v := range map[string]string{"CPUQuotaPerSecUSec": "1s", "MemoryHigh": "201326592", "MemoryMax": "268435456", "MemorySwapMax": "0", "TasksMax": "64", "NoNewPrivileges": "yes", "ProtectSystem": "strict"} {
		if p[k] != v {
			return fmt.Errorf("独立入侵观察预算/权限字段不符: %s", k)
		}
	}
	return nil
}

func (s *Service) armNativeIntrusionBackendObserver(ctx context.Context, lock *os.File, g intrusionBackendGuard) (intrusionBackendArm, error) {
	var empty intrusionBackendArm
	path, err := os.Executable()
	if err != nil {
		return empty, err
	}
	program, err := intrusionBackendProgramRead(path, true)
	if err != nil {
		return empty, err
	}
	return s.armIntrusionBackendObserver(ctx, lock, g, program)
}

func intrusionBackendObserverRecordDecode(raw []byte, a intrusionBackendArm, states ...string) (intrusionBackendObserverRecord, error) {
	var r intrusionBackendObserverRecord
	if len(raw) == 0 || len(raw) > 16<<10 || decodeIntrusionV2JSON(raw, &r) != nil || r.Format != 1 || r.ID != a.ID || r.Attempt != a.Attempt || r.GuardSHA256 != a.GuardSHA256 || r.ProgramSHA256 != a.Program.SHA256 || !hardeningCanonicalTime(r.At) || r.At < a.CreatedAt {
		return r, errors.New("独立观察回执未绑定原记录")
	}
	found := false
	for _, state := range states {
		if r.State == state {
			found = true
		}
	}
	canonical, err := intrusionBackendArmEncode(r)
	if !found || err != nil || !bytes.Equal(raw, canonical) {
		return r, errors.New("独立观察回执不是原完整允许状态")
	}
	return r, nil
}

// Optional for older private fixtures that never armed this protocol. Once an
// arm exists, ANY unknown, partial, fenced or observed result blocks dispatch.
// Read-only inspection of a guard remains possible after fencing.
func (s *Service) intrusionBackendObserverDispatchAdmission(g intrusionBackendGuard, raw []byte) error {
	return s.intrusionBackendObserverDispatchWithExecutable(g, raw, nil)
}

func (s *Service) intrusionBackendObserverDispatchWithExecutable(g intrusionBackendGuard, raw []byte, executable *intrusionStartupExecutable) error {
	root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := intrusionBackendObserverRead(root, "arm.json")
	if err != nil {
		return err
	}
	a, err := intrusionBackendArmDecode(data)
	if err != nil || a.GuardSHA256 != hardeningJournalDigest(raw) {
		return errors.New("旧动作派发不属于原独立观察记录")
	}
	if executable != nil && executable.program != a.Program {
		executable = nil
	}
	if err = executable.check(a.Program); err != nil {
		return errors.New("派发前原独立观察程序改变")
	}
	for _, name := range []string{"fence.json", "observation.json"} {
		if _, err = root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("独立入侵观察已接管或结果未知；禁止晚到发布和步骤派发")
		}
	}
	return nil
}

func (s *Service) observeIntrusionBackendAt(ctx context.Context, id, attempt string, program intrusionBackendProgram, validateUnit func(context.Context, intrusionBackendArm) error) (intrusionBackendObserverRecord, error) {
	var result intrusionBackendObserverRecord
	a, err := s.intrusionBackendObserverArmRead(id, attempt)
	if err != nil {
		return result, err
	}
	if a.Program != program || validateUnit == nil {
		return result, errors.New("独立入侵观察程序或单元绑定不完整")
	}
	if err = validateUnit(ctx, a); err != nil {
		return result, err
	}
	actual, err := intrusionBackendProgramRead(program.Path, false)
	if err != nil || actual != program {
		return result, errors.New("独立入侵观察实际程序改变")
	}
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	root, _, err := s.intrusionBackendObserverRoot(id, attempt, false)
	if err != nil {
		return result, err
	}
	defer root.Close()
	armNow, err := intrusionBackendObserverRead(root, "arm.json")
	if err != nil {
		return result, err
	}
	expectedArm, err := intrusionBackendArmEncode(a)
	if err != nil || !bytes.Equal(armNow, expectedArm) {
		return result, errors.New("取得独立观察锁后原arm记录改变")
	}
	p, err := intrusionBackendPlanDecode(a.Guard.Preparation, a.ID)
	if err != nil {
		return result, err
	}
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || string(boot) != p.BootID+"\n" {
		return result, errors.New("独立观察原boot已改变")
	}
	result = intrusionBackendObserverRecord{Format: 1, ID: id, Attempt: attempt, GuardSHA256: a.GuardSHA256, ProgramSHA256: program.SHA256, State: "fenced", At: core.Now()}
	// This durable fence precedes all negative observations under the SAME EX
	// lock. A late producer is then denied by GuardStore and IntentStore.
	oldObservation, oldObservationErr := intrusionBackendObserverRead(root, "observation.json")
	if oldObservationErr == nil {
		if _, e := intrusionBackendObserverRecordDecode(oldObservation, a, "not_published", "prepared_no_dispatch", "needs_attention"); e != nil {
			return result, e
		}
	} else if !errors.Is(oldObservationErr, os.ErrNotExist) {
		return result, oldObservationErr
	}
	if old, e := intrusionBackendObserverRead(root, "fence.json"); e == nil {
		if _, e = intrusionBackendObserverRecordDecode(old, a, "fenced"); e != nil {
			return result, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return result, e
	} else {
		if oldObservationErr == nil {
			return result, errors.New("原观察结果的fence缺失，未补写或重解释")
		}
		data, e := intrusionBackendArmEncode(result)
		if e != nil {
			return result, e
		}
		if _, e = intrusionBackendObserverRecordDecode(data, a, "fenced"); e != nil {
			return result, e
		}
		if e = intrusionBackendExclusiveWrite(root, "fence.json", data); e != nil {
			return result, e
		}
	}
	guardRaw, err := intrusionBackendGuardEncode(a.Guard)
	if err != nil {
		return result, err
	}
	lease, err := s.drainIntrusionTicketDispatch(ctx, lock, a.Guard, guardRaw)
	if err != nil {
		return result, err
	} // Keep the fence and the original intent.
	if lease != nil {
		defer lease.Close()
	}
	// Late format-4 evidence cannot enter the early cold rollback or legacy
	// zero-dispatch cleanup, even when a restart reply was lost.
	replaced, err := s.recoverIntrusionStartupTarget(ctx, lock, a, guardRaw)
	if err != nil {
		return result, err
	}
	if !replaced {
		if err = s.recoverIntrusionColdFactoryBeforeLease(ctx, lock, a, guardRaw); err != nil {
			return result, err
		}
		replaced, err = s.recoverIntrusionStartupReplacement(ctx, lock, a, guardRaw)
		if err != nil {
			return result, err
		}
	}
	if !replaced {
		restoredDefinition, err := s.restoreIntrusionStartupDefinition(ctx, lock, a, guardRaw)
		if err != nil {
			return result, err
		}
		if err = s.recoverIntrusionStartupProtection(ctx, lock, a, guardRaw, restoredDefinition); err != nil {
			return result, err
		}
		// Startup file cleanup is a prerequisite-only operation. It retains the
		// original fence/guard and cannot be interpreted as backend recovery.
		if a.Guard.Startup != nil && restoredDefinition == "" {
			pending, current, pe := s.intrusionBackendGuardPending()
			if pe == nil {
				if pending.ID != a.ID || pending.Attempt != a.Attempt || !bytes.Equal(current, guardRaw) {
					return result, errors.New("启动独立恢复原guard改变，未撤回文件")
				}
				if _, err = s.retractIntrusionStartupFiles(ctx, lock, a.Guard, guardRaw); err != nil {
					return result, err
				}
			} else if !errors.Is(pe, os.ErrNotExist) {
				return result, pe
			}
		}
	}
	if oldObservationErr == nil {
		// A cached receipt never grants permission to skip draining current
		// original work. Its bytes/time remain unchanged after a read.
		return intrusionBackendObserverRecordDecode(oldObservation, a, "not_published", "prepared_no_dispatch", "needs_attention")
	}
	result.State = "needs_attention"
	_, prepared, pe := s.intrusionBackendPlanRead(a.ID)
	preparationCurrent := pe == nil && bytes.Equal(prepared, a.Guard.Preparation)
	g, raw, e := s.intrusionBackendGuardPending()
	if preparationCurrent && errors.Is(e, os.ErrNotExist) {
		// Absence only when the original operation directory is also positively
		// absent through the already trusted named roots. Never repair it.
		p, pe := s.intrusionJournalRoot()
		if pe != nil {
			return result, pe
		}
		defer p.Close()
		absent := func() bool {
			for _, name := range []string{intrusionBackendOperations, intrusionBackendTicketDirectory, intrusionPendingName, intrusionStartupFileDirectory, intrusionStartupProtectionDirectory} {
				if _, e := p.Lstat(name); !errors.Is(e, os.ErrNotExist) {
					return false
				}
			}
			return true
		}
		if absent() && s.intrusionManifestAnchorCurrent(p) && s.intrusionFactoryTransitionPending() == nil {
			if absent() && s.intrusionFactoryTransitionPending() == nil {
				result.State = "not_published"
			}
		}
	} else if preparationCurrent && e == nil && g.ID == a.ID && g.Attempt == a.Attempt && hardeningJournalDigest(raw) == a.GuardSHA256 {
		// A native protection ledger always retains needs_attention. Do not
		// spend the fixed recovery deadline repeating the complete startup
		// BEFORE reader for a classification this attempt cannot receive.
		// This is after native recovery, file retraction and original fencing;
		// none of their dispatch or verification boundaries are skipped.
		if (g.Protection == nil || s.intrusionStartupProtectedDispatchRecordsAbsent()) && s.intrusionFactoryTransitionPending() == nil {
			intents, ie := s.intrusionBackendIntentsRead(lock, g, raw)
			if ie == nil && len(intents) == 0 {
				result.State = "prepared_no_dispatch"
			}
		}
	}
	// No original guard/intent/configuration/kernel is deleted or rewritten.
	// Prepared/unknown is an OBSERVATION, never a recovered/rolled-back result.
	result.At = core.Now()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	data, err := intrusionBackendArmEncode(result)
	if err != nil {
		return result, err
	}
	if _, err = intrusionBackendObserverRecordDecode(data, a, "not_published", "prepared_no_dispatch", "needs_attention"); err != nil {
		return result, err
	}
	if err = intrusionBackendExclusiveWrite(root, "observation.json", data); err != nil {
		return result, err
	}
	return result, nil
}

func (s *Service) requireIntrusionBackendObserverUnit(ctx context.Context, a intrusionBackendArm) error {
	unit := intrusionBackendObserverUnit(a.ID, a.Attempt)
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return err
	}
	found := false
	for _, line := range strings.Split(string(group), "\n") {
		if strings.HasSuffix(line, "/"+unit) {
			found = true
		}
	}
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit, "--property="+intrusionBackendObserverPropertiesFor(a.Guard))
	if err != nil {
		return err
	}
	p, err := intrusionBackendObserverProps(raw)
	if err != nil || !found {
		return errors.New("独立入侵观察不属于原systemd单元")
	}
	return s.intrusionBackendObserverServiceValidate(a, p, true)
}

// Fixed privileged CLI, no caller commands/paths/root overrides. It currently
// fences/classifies backend work and retracts only qualified fixed startup
// files. This is not the complete service switch or backend migration rollback.
func ObserveIntrusionBackendRecovery(key string) (intrusionBackendObserverRecord, error) {
	var out intrusionBackendObserverRecord
	id, attempt, err := intrusionBackendRecoveryKeyParts(key)
	if err != nil || os.Geteuid() != 0 {
		return out, errors.New("独立入侵观察需要root和固定原身份")
	}
	path, err := os.Executable()
	if err != nil {
		return out, err
	}
	program, err := intrusionBackendProgramRead(path, true)
	if err != nil {
		return out, err
	}
	s := New(Config{StateDir: "/var/lib/panel-executor"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.observeIntrusionBackendAt(ctx, id, attempt, program, s.requireIntrusionBackendObserverUnit)
}
