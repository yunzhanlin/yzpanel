//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type intrusionStartupGateIntent struct {
	Format        int                      `json:"format"`
	ID            string                   `json:"id"`
	Attempt       string                   `json:"attempt"`
	Control       string                   `json:"control"`
	GuardSHA256   string                   `json:"guard_sha256"`
	Spec          intrusionCurrentGateSpec `json:"spec"`
	ModulePath    string                   `json:"module_path"`
	ModuleSHA256  string                   `json:"module_sha256"`
	BindingSHA256 string                   `json:"binding_sha256"`
	At            string                   `json:"at"`
}

type intrusionStartupLease struct {
	*intrusionCurrentLease
	s                      *Service
	lock                   *os.File
	g                      intrusionBackendGuard
	guard                  []byte
	executable             *intrusionStartupExecutable
	record                 *os.Root
	intent                 intrusionStartupGateIntent
	raw                    []byte
	expected               map[string][]byte
	pins                   map[string]intrusionRejoinPin
	cache                  []intrusionRejoinPin
	protectionAcknowledged bool
	publicationAttempted   bool
	coldFactory            string
}

func (l *intrusionStartupLease) Close() error {
	err := l.intrusionCurrentLease.Close()
	if l.record != nil {
		err = errors.Join(err, l.record.Close())
		l.record = nil
	}
	if l.executable != nil {
		err = errors.Join(err, l.executable.file.Close())
		l.executable = nil
	}
	return err
}

func (l *intrusionStartupLease) Check(ctx context.Context) error {
	if err := l.intrusionCurrentLease.Check(ctx); err != nil {
		return err
	}
	return l.require(ctx)
}

type intrusionStartupCapture struct {
	Format       int                         `json:"format"`
	GuardSHA256  string                      `json:"guard_sha256"`
	ModuleSHA256 string                      `json:"module_sha256"`
	Frame        intrusionCurrentFrame       `json:"frame"`
	Current      intrusionBackendObservation `json:"current"`
	Static       intrusionCurrentStatic      `json:"static"`
	At           string                      `json:"at"`
}

// Stored capture is immutable audit, never a replacement for a fresh active
// authenticated lease when the later native protection writer is added.
func (l *intrusionStartupLease) Capture(ctx context.Context) (out intrusionStartupCapture, err error) {
	if _, exists := l.expected["snapshot.json"]; exists {
		return out, errors.New("原启动捕获已保存，不刷新或当作新派发输入")
	}
	if err = l.Check(ctx); err != nil {
		return out, err
	}
	current, proof, err := l.s.observeIntrusionCurrentLockedFormat(ctx, l.spec, l.intent.ModuleSHA256, l.last, 3)
	if err != nil {
		return out, err
	}
	if !intrusionStartupSourceStaticEqual(l.g, current) {
		return out, errors.New("启动协调锁内完整静态状态与原准备不同")
	}
	if l.g.Startup != nil && l.g.Startup.Format == 4 {
		fingerprint, e := l.s.readIntrusionStartupColdSource(l.g, l.guard, &current)
		if e != nil || l.coldFactory == "" || fingerprint != l.coldFactory {
			return out, errors.Join(errors.New("冷目标捕获不属于原发布文件"), e)
		}
	}
	if err = l.Check(ctx); err != nil {
		return out, err
	}
	out = intrusionStartupCapture{1, hardeningJournalDigest(l.guard), l.intent.ModuleSHA256, l.last, current, proof, core.Now()}
	raw, err := intrusionBackendGuardEncode(out)
	if err != nil {
		return out, err
	}
	if err = intrusionBackendExclusiveWrite(l.record, "snapshot.json", raw); err != nil {
		return out, err
	}
	if err = l.remember("snapshot.json", raw); err != nil {
		return out, err
	}
	return out, nil
}

func (l *intrusionStartupLease) require(ctx context.Context) error {
	return l.requireWithStartupFiles(ctx, nil)
}

func (l *intrusionStartupLease) requireWithStartupFiles(ctx context.Context, files *intrusionStartupFileControl) error {
	return l.requireWithStartupDefinition(ctx, files, "stock")
}

func (l *intrusionStartupLease) requireWithStartupDefinition(ctx context.Context, files *intrusionStartupFileControl, kind string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// NoBackendDispatch already checks the original guard before and after
	// reading its closed operation inventory under the same exclusive lock.
	if err := l.s.intrusionStartupNoBackendDispatch(l.lock, l.g, l.guard); err != nil {
		return err
	}
	if l.g.Startup != nil && l.g.Startup.Format == 4 {
		fingerprint, e := l.s.readIntrusionStartupColdSource(l.g, l.guard, nil)
		if e != nil || l.coldFactory == "" || fingerprint != l.coldFactory {
			return errors.Join(errors.New("冷目标租约期间原发布归属改变"), e)
		}
	}
	view, err := l.s.readIntrusionStartupDefinitionRuntime(ctx, l.g)
	if err != nil {
		return err
	}
	if view.Kind != kind || kind == "stock" && !view.OriginalExec || kind == "owned" && view.Dirty {
		return errors.New("启动协调期间实际加载定义改变")
	}
	if files == nil {
		image, err := l.s.readIntrusionStartupImage()
		if err != nil || !reflect.DeepEqual(image, l.g.Startup.Before) {
			return errors.New("启动协调期间完整启动图像改变")
		}
	} else {
		if files.s != l.s || files.lock != l.lock || !bytes.Equal(files.guard, l.guard) {
			return errors.New("启动文件投影不属于原协调")
		}
		if _, err := files.projectionForPublication(); err != nil {
			return err
		}
	}
	if strconv.Itoa(os.Getpid()) != l.spec.WorkerPID || intrusionTargetNetNS() != l.spec.NetNS {
		return errors.New("启动协调工作进程改变")
	}
	if err := l.executable.check(l.spec.Worker); err != nil {
		return err
	}
	root, err := intrusionBackendProgramParent(l.record.Name())
	if err != nil {
		return err
	}
	defer root.Close()
	a, ae := root.Stat(".")
	b, be := l.record.Stat(".")
	if ae != nil || be != nil || !os.SameFile(a, b) {
		return errors.New("启动协调记录命名身份改变")
	}
	f, err := l.record.Open(".")
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(11)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 10 {
		return errors.New("启动协调记录超过固定容量")
	}
	for _, e := range entries {
		if e.Name() == "__pycache__" && len(l.cache) > 0 {
			continue
		}
		if _, ok := l.expected[e.Name()]; !ok {
			return errors.New("启动协调含未知或部分记录")
		}
	}
	for name, want := range l.expected {
		raw, p, err := intrusionRejoinRead(l.record, name, name, 256<<10)
		if err != nil || !p.Exists || !bytes.Equal(raw, want) || p != l.pins[name] {
			return errors.New("启动协调原记录或源码改变")
		}
	}
	if len(l.cache) > 0 {
		pins, err := l.cachePins()
		if err != nil || !reflect.DeepEqual(pins, l.cache) {
			return errors.New("启动协调原私有缓存改变")
		}
	}
	return nil
}

func (l *intrusionStartupLease) remember(name string, raw []byte) error {
	actual, pin, err := intrusionRejoinRead(l.record, name, name, 256<<10)
	if err != nil || !pin.Exists || !bytes.Equal(raw, actual) {
		return errors.New("启动协调记录未完整读回")
	}
	l.expected[name] = bytes.Clone(raw)
	l.pins[name] = pin
	return nil
}

func (l *intrusionStartupLease) cachePins() ([]intrusionRejoinPin, error) {
	root, _, err := intrusionBackendOpenPrivate(l.record, "__pycache__", false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	dir, err := intrusionRejoinPinFor("__pycache__/", info, nil)
	if err != nil {
		return nil, err
	}
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDir(2)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) != 1 {
		return nil, errors.New("启动协调缓存不是固定单件")
	}
	name := "current_" + l.spec.Control + ".cpython-311.pyc"
	if entries[0].Name() != name {
		return nil, errors.New("启动协调缓存名未知")
	}
	_, pin, err := intrusionRejoinRead(root, name, name, 512<<10)
	if err != nil || !pin.Exists {
		return nil, errors.New("启动协调缓存身份未知")
	}
	return []intrusionRejoinPin{dir, pin}, nil
}

func (l *intrusionStartupLease) dispatch(ctx context.Context, phase, rpc string) error {
	if phase != "stage" && phase != "begin" {
		return errors.New("启动协调非固定阶段")
	}
	if err := l.require(ctx); err != nil {
		return err
	}
	if err := l.s.intrusionBackendObserverDispatchWithExecutable(l.g, l.guard, l.executable); err != nil {
		return err
	}
	if phase == "begin" {
		if _, ok := l.expected["current-stage.result.json"]; !ok {
			return errors.New("启动协调缺原stage回执")
		}
	}
	leaf := "current-" + phase + ".intent.json"
	intent, err := intrusionBackendGuardEncode(struct {
		Format       int    `json:"format"`
		Control      string `json:"control"`
		IntentSHA256 string `json:"intent_sha256"`
		Phase        string `json:"phase"`
		At           string `json:"at"`
	}{1, l.spec.Control, core.Hash(string(l.raw)), phase, core.Now()})
	if err != nil {
		return err
	}
	if err = intrusionBackendExclusiveWrite(l.record, leaf, intent); err != nil {
		return err
	}
	if err = l.remember(leaf, intent); err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	reply, err := l.s.Config.Run(bounded, "/usr/bin/python3", "-I", "-B", "-c", rpc, l.spec.Manager.PID, l.spec.Manager.Start, phase, l.intent.ModulePath)
	timed := bounded.Err()
	cancel()
	if err != nil || timed != nil {
		return errors.New("启动协调原RPC结果未知，保留意图且未重发")
	}
	if err = intrusionStartupReplyValidate(l.spec, l.intent.ModuleSHA256, phase, reply); err != nil {
		return err
	}
	if phase == "stage" {
		l.cache, err = l.cachePins()
		if err != nil {
			return err
		}
	}
	if err = l.require(ctx); err != nil {
		return err
	}
	result, err := intrusionBackendGuardEncode(intrusionCurrentPhaseReply{3, l.spec.Control, core.Hash(string(l.raw)), core.Hash(string(intent)), reply, core.Now()})
	if err != nil {
		return err
	}
	leaf = "current-" + phase + ".result.json"
	if err = intrusionBackendExclusiveWrite(l.record, leaf, result); err != nil {
		return err
	}
	if err = l.remember(leaf, result); err != nil {
		return err
	}
	return nil
}

func (s *Service) openIntrusionStartupLease(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, control string) (out *intrusionStartupLease, err error) {
	if s.Config.SystemRoot != "/" || s.Config.Run == nil || s.Config.Inspect == nil {
		return nil, errors.New("启动协调仅允许实际系统固定处理器")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return nil, err
	}
	if err = s.intrusionStartupNoBackendDispatch(lock, g, raw); err != nil {
		return nil, err
	}
	current, err := s.observeIntrusionBackend(ctx)
	if err != nil {
		return nil, err
	}
	coldFactory := ""
	if g.Startup != nil && g.Startup.Format == 4 {
		coldFactory, err = s.readIntrusionStartupColdSource(g, raw, &current)
		if err != nil {
			return nil, err
		}
	}
	manager, err := s.readIntrusionRejoinManager(ctx, current)
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	program, executable, err := pinIntrusionStartupExecutable(exe)
	if err != nil {
		return nil, err
	}
	defer func() {
		if executable != nil {
			executable.file.Close()
		}
	}()
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return nil, err
	}
	process, err := parseProcStat(os.Getpid(), string(stat), uint64(os.Getpagesize()))
	if err != nil {
		return nil, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return nil, err
	}
	clock, err := intrusionCurrentClock()
	if err != nil {
		return nil, err
	}
	spec := intrusionCurrentGateSpec{3, g.ID, g.Attempt, control, hardeningJournalDigest(raw), p.BootID, s.Config.SecurityDir, manager, current.Legacy.Version, current.Legacy.Recipe, strconv.Itoa(os.Getpid()), strconv.FormatUint(process.StartTime, 10), program, intrusionTargetNetNS(), clock, clock + intrusionCurrentGateLifetimeNS}
	module, binding, rpc, err := renderIntrusionStartupGate(g, raw, current, spec)
	if err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@panel-startup-" + core.Hash(g.ID + ":" + g.Attempt + ":" + control)[:48], Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	anchor, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer anchor.Close()
	base, _, err := intrusionBackendOpenPrivate(anchor, intrusionStartupGateDirectory, true)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	operation, created, err := intrusionBackendOpenPrivate(base, intrusionBackendOperationName(g), true)
	if err != nil {
		return nil, err
	}
	defer operation.Close()
	if !created {
		return nil, errors.New("原启动协调尝试已有证据，只能观察原件，不另开控制")
	}
	record, created, err := intrusionBackendOpenPrivate(operation, control, true)
	if err != nil {
		return nil, err
	}
	if !created {
		record.Close()
		return nil, errors.New("原启动协调控制已存在，未重发")
	}
	name, _ := intrusionCurrentGateModuleName(control)
	path := filepath.Join(record.Name(), name)
	intent := intrusionStartupGateIntent{3, g.ID, g.Attempt, control, hardeningJournalDigest(raw), spec, path, core.Hash(string(module)), core.Hash(string(binding)), core.Now()}
	intentRaw, err := intrusionBackendGuardEncode(intent)
	if err != nil {
		record.Close()
		return nil, err
	}
	l := &intrusionStartupLease{intrusionCurrentLease: &intrusionCurrentLease{spec: spec, startupSHA: intent.ModuleSHA256}, s: s, lock: lock, g: g, guard: bytes.Clone(raw), executable: executable, record: record, intent: intent, raw: intentRaw, expected: map[string][]byte{}, pins: map[string]intrusionRejoinPin{}}
	l.coldFactory = coldFactory
	executable = nil // The lease now owns the open executable.
	defer func() {
		if err != nil {
			l.Close()
		}
	}()
	specRaw, _ := intrusionBackendGuardEncode(spec)
	for _, file := range []struct {
		name string
		data []byte
	}{{"current.intent.json", intentRaw}, {"lease-spec.json", specRaw}, {name, module}, {"binding.json", binding}} {
		if err = intrusionBackendExclusiveWrite(record, file.name, file.data); err != nil {
			return nil, err
		}
		if err = l.remember(file.name, file.data); err != nil {
			return nil, err
		}
	}
	for _, phase := range []string{"stage", "begin"} {
		if err = l.dispatch(ctx, phase, rpc); err != nil {
			return nil, err
		}
	}
	// The listener exists during stage/begin so the original peer can
	// connect. Start the bounded accept wait only now, while still enforcing
	// the original absolute lease deadline and its required remaining time.
	now, err := intrusionCurrentClock()
	if err != nil {
		return nil, err
	}
	wait := min(8*time.Second, time.Duration(spec.DeadlineBoottimeNS-now)-8*time.Second)
	if ctx.Err() != nil || now < spec.IssuedBoottimeNS || wait <= 0 {
		return nil, errors.New("启动协调接受连接前原租期不足，未续期")
	}
	deadline := time.Now().Add(wait)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err = listener.SetDeadline(deadline); err != nil {
		return nil, err
	}
	l.conn, err = listener.AcceptUnix()
	if err != nil {
		return nil, err
	}
	fd, err := l.conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var ce error
	if err = fd.Control(func(fd uintptr) { cred, ce = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || ce != nil || cred == nil || strconv.Itoa(int(cred.Pid)) != manager.PID || cred.Uid != 0 || cred.Gid != 0 {
		return nil, errors.New("启动协调不是原daemon主体")
	}
	l.scan = bufio.NewScanner(l.conn)
	l.scan.Buffer(make([]byte, 1024), 256<<10)
	l.ready, l.readyAt, err = l.readFrame(ctx, "ready")
	if err != nil {
		return nil, err
	}
	l.last, l.lastAt = l.ready, l.readyAt
	if err = l.requireFreshLifetime(); err != nil {
		return nil, err
	}
	if err = l.require(ctx); err != nil {
		return nil, err
	}
	return l, nil
}

// Inspect the actual closed legacy inventory before a files-only observer may
// retract files. Never infer release merely from a missing socket or record.
func (s *Service) intrusionStartupGateRetractionAdmission(ctx context.Context, g intrusionBackendGuard) error {
	present, err := s.validateIntrusionStartupGateRetractionRecords(g)
	if err != nil || !present {
		return err
	}
	current, err := s.observeIntrusionBackend(ctx)
	if err != nil {
		return errors.New("启动协调尚未证明释放，未撤回文件")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil || current.Legacy.PID != g.Startup.Manager.PID || current.Legacy.ProcessStart != g.Startup.Manager.Start {
		return errors.New("启动协调释放后的原运行主体未知")
	}
	if g.Startup.Format == 4 {
		// Keep the ACTUAL cold target observation. The original forward file
		// custody and complete source projection must both qualify.
		if err := qualifyIntrusionStartupSourceStatic(g, current); err != nil {
			return err
		}
		raw, encodeErr := intrusionBackendGuardEncode(g)
		if encodeErr != nil {
			return encodeErr
		}
		_, err = s.readIntrusionStartupColdSource(g, raw, &current)
		return err
	}
	if !intrusionRejoinedStaticEqual(p.Observation, current) {
		return errors.New("启动协调释放后的原静态范围未知")
	}
	return nil
}

// Historical closed gate verification only; callers still need current
// original-service/complete phase reads before any recovery mutation.
func (s *Service) validateIntrusionStartupGateRetractionRecords(g intrusionBackendGuard) (bool, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return false, err
	}
	defer root.Close()
	_, err = root.Lstat(intrusionStartupGateDirectory)
	if errors.Is(err, os.ErrNotExist) {
		if !s.intrusionManifestAnchorCurrent(root) {
			return false, errors.New("启动协调缺失观察祖先改变")
		}
		if _, err = root.Lstat(intrusionStartupGateDirectory); !errors.Is(err, os.ErrNotExist) {
			return false, errors.New("启动协调缺失观察改变")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	gate, _, err := intrusionBackendOpenPrivate(root, intrusionStartupGateDirectory, false)
	if err != nil {
		return false, err
	}
	defer gate.Close()
	op, _, err := intrusionBackendOpenPrivate(gate, intrusionBackendOperationName(g), false)
	if err != nil {
		return false, err
	}
	defer op.Close()
	f, err := op.Open(".")
	if err != nil {
		return false, err
	}
	entries, err := f.ReadDir(2)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) != 1 || !core.ValidID(entries[0].Name()) {
		return false, errors.New("启动协调原控制库存未知")
	}
	record, _, err := intrusionBackendOpenPrivate(op, entries[0].Name(), false)
	if err != nil {
		return false, err
	}
	defer record.Close()
	guard, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return false, err
	}
	if err = s.validateIntrusionStartupCaptureRecords(record, g, guard); err != nil {
		return false, err
	}
	return true, nil
}
