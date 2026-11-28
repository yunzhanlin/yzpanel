//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

//go:embed intrusion_current_rpc.py
var intrusionCurrentRPCBody string
var intrusionCurrentRPCScript = intrusionProcessIdentityScript + "\n" + intrusionCurrentRPCBody

type intrusionCurrentLease struct {
	spec       intrusionCurrentGateSpec
	control    *intrusionCurrentControl
	conn       *net.UnixConn
	scan       *bufio.Scanner
	ready      intrusionCurrentFrame
	last       intrusionCurrentFrame
	readyAt    int64
	lastAt     int64
	sourcePins []intrusionRejoinPin
	phasePins  []intrusionRejoinPin
	checks     int
	startupSHA string // Only the fixed format-3 startup wrapper; never an RPC field.
}

func intrusionCurrentClock() (int64, error) {
	var ts unix.Timespec
	e := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return ts.Nano(), e
}

func newIntrusionCurrentSpec(s *Service, g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, manager intrusionRejoinManagerIdentity, control string) (v intrusionCurrentGateSpec, err error) {
	exe, e := os.Executable()
	if e != nil {
		return v, e
	}
	program, e := intrusionBackendProgramRead(exe, false)
	if e != nil {
		return v, e
	}
	stat, e := os.ReadFile("/proc/self/stat")
	if e != nil {
		return v, e
	}
	parsed, e := parseProcStat(os.Getpid(), string(stat), uint64(os.Getpagesize()))
	if e != nil {
		return v, e
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		return v, e
	}
	clock, e := intrusionCurrentClock()
	if e != nil {
		return v, e
	}
	v = intrusionCurrentGateSpec{2, g.ID, g.Attempt, control, hardeningJournalDigest(raw), p.BootID, s.Config.SecurityDir, manager, current.Legacy.Version, current.Legacy.Recipe, strconv.Itoa(os.Getpid()), strconv.FormatUint(parsed.StartTime, 10), program, intrusionTargetNetNS(), clock, clock + intrusionCurrentGateLifetimeNS}
	if _, _, e = renderIntrusionCurrentGate(g, raw, current, v); e != nil {
		return v, e
	}
	return v, nil
}

// Check the named EX lock against its original sealed binding; a non-nil
// descriptor by itself is not authority. Never drain/reacquire a different lock.
func (s *Service) requireIntrusionCurrentBoundary(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, b *intrusionBackendRecoveryBoundary, c *intrusionCurrentControl) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if b == nil || b.lease == nil || b.GuardSHA256 != hardeningJournalDigest(raw) {
		return errors.New("当前恢复缺原独立EX")
	}
	if e := s.intrusionBackendGuardRequire(lock, g, raw); e != nil {
		return e
	}
	module, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		return e
	}
	defer module.Close()
	binding, e := s.readIntrusionTicketBinding(module, g, raw)
	if e != nil {
		return e
	}
	info, e := b.lease.Stat()
	visible, ve := module.Lstat("dispatch.lock")
	if e != nil || ve != nil || !intrusionTicketLeaseInfo(info, binding) || !intrusionTicketLeaseInfo(visible, binding) {
		return errors.New("当前恢复原EX锁命名身份改变")
	}
	if e = unix.Flock(int(b.lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return errors.New("当前恢复未持有原EX锁")
	}
	if _, e = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); e != nil {
		return e
	}
	if c != nil {
		history, e := s.readIntrusionRejoinHistory(module, g, raw)
		if e != nil {
			return e
		}
		pins, e := s.intrusionRejoinOriginalPins(g, raw, history)
		if e != nil || !reflect.DeepEqual(pins, c.intent.OriginalPins) {
			return errors.New("原恢复历史、结果或独立记录改变")
		}
		if e = s.requireIntrusionCurrentPrior(g, c); e != nil {
			return e
		}
		current := intrusionBackendObservation{Legacy: intrusionLegacyActionObservation{PID: c.intent.Spec.Manager.PID, ProcessStart: c.intent.Spec.Manager.Start}}
		manager, e := s.readIntrusionRejoinManager(ctx, current)
		if e != nil || manager != c.intent.Spec.Manager {
			return errors.New("当前恢复实际管理器生命期改变")
		}
		if strconv.Itoa(os.Getpid()) != c.intent.Spec.WorkerPID || intrusionTargetNetNS() != c.intent.Spec.NetNS {
			return errors.New("当前恢复工作进程改变")
		}
		program, e := intrusionBackendProgramRead(c.intent.Spec.Worker.Path, false)
		if e != nil || program != c.intent.Spec.Worker {
			return errors.New("当前恢复程序改变")
		}
	}
	return nil
}

func (s *Service) currentSourcePins(g intrusionBackendGuard, c *intrusionCurrentControl) ([]intrusionRejoinPin, error) {
	all, e := s.intrusionCurrentModuleInventory(g, "")
	if e != nil {
		return nil, e
	}
	out := []intrusionRejoinPin{}
	prefix := "current/" + c.intent.Control + "/"
	for _, p := range all {
		if strings.HasPrefix(p.Label, prefix) {
			out = append(out, p)
		}
	}
	name, _ := intrusionCurrentGateModuleName(c.intent.Control)
	specRaw, e := intrusionBackendGuardEncode(c.intent.Spec)
	if e != nil {
		return nil, e
	}
	hashes := map[string]string{prefix + "lease-spec.json": core.Hash(string(specRaw)), prefix + "binding.json": c.intent.BindingSHA256, prefix + name: c.intent.ModuleSHA256}
	if len(out) != 6 {
		return nil, errors.New("当前源/缓存完整图像缺项")
	}
	for _, p := range out {
		if !p.Exists {
			return nil, errors.New("当前源/缓存原项缺失")
		}
		if h, ok := hashes[p.Label]; ok && p.SHA256 != h {
			return nil, errors.New("当前源/参数/绑定与原意图不同")
		}
	}
	return out, nil
}
func (c *intrusionCurrentControl) currentPhasePins() ([]intrusionRejoinPin, error) {
	out := []intrusionRejoinPin{}
	for _, leaf := range intrusionCurrentControlLeaves {
		raw, p, e := intrusionRejoinRead(c.record, leaf, leaf, intrusionBackendGuardBytes)
		if e != nil || !p.Exists || len(raw) == 0 {
			return nil, errors.New("当前协调缺完整原阶段记录")
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	return out, nil
}

func (s *Service) openIntrusionCurrentLease(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, manager intrusionRejoinManagerIdentity, control string, b *intrusionBackendRecoveryBoundary) (out *intrusionCurrentLease, err error) {
	if s.Config.SystemRoot != "/" || s.Config.Run == nil || s.Config.Inspect == nil {
		return nil, errors.New("当前协调仅允许实际系统固定执行器")
	}
	if e := s.requireIntrusionCurrentBoundary(ctx, lock, g, raw, b, nil); e != nil {
		return nil, e
	}
	spec, e := newIntrusionCurrentSpec(s, g, raw, current, manager, control)
	if e != nil {
		return nil, e
	}
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + intrusionCurrentGateAddress(g, control), Net: "unix"})
	if e != nil {
		return nil, e
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(8 * time.Second))
	c, old, e := s.prepareIntrusionCurrentControl(ctx, lock, g, raw, current, spec, b)
	if e != nil {
		return nil, e
	}
	if old != nil || c == nil {
		return nil, errors.New("当前明确控制已存在，只能读原件")
	}
	lease := &intrusionCurrentLease{spec: spec, control: c}
	defer func() {
		if err != nil {
			lease.Close()
		}
	}()
	for _, phase := range []string{"stage", "begin"} {
		if e = s.requireIntrusionCurrentBoundary(ctx, lock, g, raw, b, c); e != nil {
			return nil, e
		}
		if phase == "begin" {
			pins, e := s.currentSourcePins(g, c)
			if e != nil || !reflect.DeepEqual(pins, lease.sourcePins) {
				return nil, errors.New("当前开始前源图像改变")
			}
		}
		if e = c.before(phase); e != nil {
			return nil, e
		}
		bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
		reply, e := s.Config.Run(bounded, "/usr/bin/python3", "-I", "-B", "-c", intrusionCurrentRPCScript, manager.PID, manager.Start, phase, c.intent.ModulePath)
		ended := bounded.Err()
		cancel()
		if e != nil || ended != nil {
			return nil, errors.New("当前协调派发结果未知，保留原意图，未重发")
		}
		if e = c.after(phase, reply); e != nil {
			return nil, e
		}
		if phase == "stage" {
			lease.sourcePins, e = s.currentSourcePins(g, c)
			if e != nil {
				return nil, e
			}
		}
	}
	lease.phasePins, e = c.currentPhasePins()
	if e != nil {
		return nil, e
	}
	lease.conn, e = listener.AcceptUnix()
	if e != nil {
		return nil, e
	}
	fd, e := lease.conn.SyscallConn()
	if e != nil {
		return nil, e
	}
	var cred *unix.Ucred
	var ce error
	if e = fd.Control(func(fd uintptr) { cred, ce = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); e != nil || ce != nil || cred == nil || strconv.Itoa(int(cred.Pid)) != manager.PID || cred.Uid != 0 || cred.Gid != 0 {
		return nil, errors.New("当前协调连接非原完整服务主体")
	}
	lease.scan = bufio.NewScanner(lease.conn)
	lease.scan.Buffer(make([]byte, 1024), 256<<10)
	lease.ready, lease.readyAt, e = lease.readFrame(ctx, "ready")
	if e != nil {
		return nil, e
	}
	lease.last, lease.lastAt = lease.ready, lease.readyAt
	if e = lease.requireFreshLifetime(); e != nil {
		return nil, e
	}
	if e = s.requireIntrusionCurrentBoundary(ctx, lock, g, raw, b, c); e != nil {
		return nil, e
	}
	return lease, nil
}
func (l *intrusionCurrentLease) readFrame(ctx context.Context, phase string) (v intrusionCurrentFrame, at int64, err error) {
	if ctx.Err() != nil {
		return v, 0, ctx.Err()
	}
	deadline := time.Now().Add(4 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	l.conn.SetReadDeadline(deadline)
	if !l.scan.Scan() {
		return v, 0, errors.New("当前协调帧未知，未重读或重发")
	}
	at, e := intrusionCurrentClock()
	if e != nil {
		return v, 0, e
	}
	if l.spec.Format == 3 && l.control == nil && intrusionBackendDigestValid(l.startupSHA) {
		v, e = intrusionCurrentFrameDecodeFormat(append([]byte{}, l.scan.Bytes()...), l.spec, l.startupSHA, phase, at, 3)
	} else if l.spec.Format == 2 && l.control != nil && l.startupSHA == "" {
		v, e = intrusionCurrentFrameDecode(append([]byte{}, l.scan.Bytes()...), l.spec, l.control.intent.ModuleSHA256, phase, at)
	} else {
		e = errors.New("协调读取缺固定格式和原模块绑定")
	}
	return v, at, e
}
func (l *intrusionCurrentLease) requireFreshLifetime() error {
	now, e := intrusionCurrentClock()
	if e != nil {
		return e
	}
	if now < l.spec.IssuedBoottimeNS || l.spec.DeadlineBoottimeNS-now < 8*int64(time.Second) {
		return errors.New("当前协调租期不足原生预算")
	}
	// Do not hold a ticket across its natural expiry. This is a bound check on
	// actual epoch fields, never reconstruction from display labels or extension.
	wall := float64(time.Now().UnixNano()) / 1e9
	remaining := float64(l.spec.DeadlineBoottimeNS-now) / 1e9
	for _, r := range l.last.Rows {
		if r.Start > wall || r.Duration > 0 && r.End <= wall+remaining+1 {
			return errors.New("当前票据自然期限不能覆盖协调租期，未延长封禁")
		}
	}
	return nil
}
func (l *intrusionCurrentLease) Check(ctx context.Context) error {
	return l.exchange(ctx, "check")
}

func (l *intrusionCurrentLease) exchange(ctx context.Context, operation string) error {
	if l.conn == nil || l.checks >= 15 {
		return errors.New("当前协调查询次数已满")
	}
	if e := l.requireFreshLifetime(); e != nil {
		return e
	}
	l.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	l.checks++
	if _, e := l.conn.Write([]byte("{\"operation\":\"" + operation + "\"}\n")); e != nil {
		return errors.New("当前协调请求结果未知，未重发")
	}
	v, at, e := l.readFrame(ctx, "checked")
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(v.Rows, l.ready.Rows) || !reflect.DeepEqual(v.Wire, l.ready.Wire) {
		return errors.New("原当前票据身份、计时或完成状态改变")
	}
	l.last, l.lastAt = v, at
	return l.requireFreshLifetime()
}
func (l *intrusionCurrentLease) Close() error {
	if l.conn != nil {
		l.conn.SetWriteDeadline(time.Now().Add(time.Second))
		l.conn.Write([]byte("{\"operation\":\"release\"}\n"))
		l.conn.Close()
		l.conn = nil
	}
	if l.control != nil {
		return l.control.Close()
	}
	return nil
}
func (s *Service) requireIntrusionCurrentLease(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, b *intrusionBackendRecoveryBoundary, l *intrusionCurrentLease) error {
	if e := s.requireIntrusionCurrentBoundary(ctx, lock, g, raw, b, l.control); e != nil {
		return e
	}
	sources, e := s.currentSourcePins(g, l.control)
	if e != nil || !reflect.DeepEqual(sources, l.sourcePins) {
		return errors.New("当前协调自身源/缓存完整身份改变")
	}
	phases, e := l.control.currentPhasePins()
	if e != nil || !reflect.DeepEqual(phases, l.phasePins) {
		return errors.New("当前协调原阶段身份改变")
	}
	return l.Check(ctx)
}

// Pure evidence validator used by the new checkpoint codec as well as tests.
// It never executes a recorded module or consults today's manager/clock.
func intrusionCurrentControlIntentDecode(raw []byte, g intrusionBackendGuard, guard []byte, current intrusionBackendObservation) (v intrusionCurrentControlIntent, err error) {
	if len(raw) == 0 || len(raw) > intrusionBackendGuardBytes || decodeIntrusionV2JSON(raw, &v) != nil || v.Format != 2 || v.ID != g.ID || v.Attempt != g.Attempt || v.Control != v.Spec.Control || v.GuardSHA256 != hardeningJournalDigest(guard) || !intrusionCleanupCanonicalTime(v.At) || !intrusionBackendDigestValid(v.ModuleSHA256) || !intrusionBackendDigestValid(v.BindingSHA256) {
		return v, errors.New("当前原意图格式或绑定不完整")
	}
	// Validate the stable protocol contract without regenerating stored code.
	spec := v.Spec
	if e := validateIntrusionCurrentGateSpec(g, guard, current, spec); e != nil {
		return v, e
	}
	name, _ := intrusionCurrentGateModuleName(spec.Control)
	if v.ModulePath != filepath.Join(spec.SecurityDir, intrusionCurrentGateDirectory, intrusionBackendOperationName(g), spec.Control, name) {
		return v, errors.New("当前原意图模块路径不闭合")
	}
	encoded, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(raw, encoded) {
		return v, errors.New("当前原意图不是规范原字节")
	}
	return v, nil
}
