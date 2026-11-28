//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupDefinitionDirectory = "definition"
const intrusionStartupSystemd = "org.freedesktop.systemd1"
const intrusionStartupSystemdManager = "/org/freedesktop/systemd1"
const intrusionStartupSystemdUnit = "/org/freedesktop/systemd1/unit/fail2ban_2eservice"

type intrusionStartupDefinitionView struct {
	Kind         string
	Dirty        bool
	OriginalExec bool
	Raw          string
}

func intrusionStartupUnstartedCommand(program, arguments string) string {
	return "{ path=" + program + " ; argv[]=" + program + " " + arguments +
		" ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
}

// A loaded drop-in is not a running new process. Only the two exact definition
// fields can differ while every stock property, including invocation, agrees.
func intrusionStartupDecodeDefinition(raw string, before map[string]string) (intrusionStartupDefinitionView, error) {
	var view intrusionStartupDefinitionView
	bad := errors.New("启动定义不是原发行定义或确切的待切换定义")
	if len(raw) == 0 || len(raw) > 16384 || !strings.HasSuffix(raw, "\n") || strings.ContainsAny(raw, "\x00\r") {
		return view, bad
	}
	lines := strings.Split(raw, "\n")
	dropin, exec := "", ""
	for i, line := range lines {
		switch key, val, _ := strings.Cut(line, "="); key {
		case "NeedDaemonReload":
			if val == "yes" {
				view.Dirty = true
				lines[i] = "NeedDaemonReload=no"
			} else if val != "no" {
				return view, bad
			}
		case "DropInPaths":
			dropin = val
			lines[i] = "DropInPaths="
		case "ExecStart":
			exec = val
			lines[i] = "ExecStart=" + before["ExecStart"]
		}
	}
	// The stock decoder still checks for duplicates and unknown keys after
	// the two narrow replacements. Missing keys never acquire default values.
	props, err := intrusionStartupService(strings.Join(lines, "\n"))
	if err != nil || !reflect.DeepEqual(props, before) {
		return view, bad
	}
	switch {
	case dropin == "" && (exec == before["ExecStart"] || exec == intrusionStartupUnstartedCommand("/usr/bin/fail2ban-server", "-xf start")):
		view.Kind = "stock"
		view.OriginalExec = exec == before["ExecStart"]
	case dropin == "/"+intrusionStartupDropIn && intrusionStartupCommand(exec, "/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher):
		view.Kind = "owned"
	default:
		return view, bad
	}
	view.Raw = raw
	return view, nil
}

// Only the one-use credential version suppresses automatic restart while
// the original instance is being replaced. Keep v1 and stock decoding exact.
func intrusionStartupDecodePlanDefinition(raw string, plan *intrusionStartupPlan) (intrusionStartupDefinitionView, error) {
	if !plan.usesHandoff() {
		return intrusionStartupDecodeDefinition(raw, plan.Properties)
	}
	owned := strings.Contains("\n"+raw, "\nDropInPaths=/"+intrusionStartupDropIn+"\n")
	input := raw
	if owned {
		if !strings.Contains("\n"+raw, "\nRestart=no\n") {
			return intrusionStartupDefinitionView{}, errors.New("一次性启动定义必须关闭自动重启")
		}
		input = strings.Replace(input, "Restart=no\n", "Restart=on-failure\n", 1)
	}
	view, err := intrusionStartupDecodeDefinition(input, plan.Properties)
	if err == nil {
		view.Raw = raw
	}
	return view, err
}

var intrusionStartupBusOwnerPattern = regexp.MustCompile(`^:[0-9]{1,10}\.[0-9]{1,10}$`)

func (s *Service) intrusionStartupDefinitionBus(ctx context.Context, signature string, args ...string) (json.RawMessage, error) {
	var reply struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if s.Config.Run == nil || ctx.Err() != nil {
		return nil, errors.New("启动定义缺固定systemd总线执行器")
	}
	raw, err := s.Config.Run(ctx, "/usr/bin/busctl", append([]string{"--system", "--json=short"}, args...)...)
	if err != nil {
		return nil, err
	}
	if len(raw) > 4096 || decodeIntrusionV2JSON([]byte(raw), &reply) != nil || reply.Type != signature || len(reply.Data) == 0 {
		return nil, errors.New("启动定义systemd总线回复类型异常")
	}
	return reply.Data, nil
}

func (s *Service) intrusionStartupDefinitionOwner(ctx context.Context) (string, error) {
	raw, err := s.intrusionStartupDefinitionBus(ctx, "s", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
		"org.freedesktop.DBus", "GetNameOwner", "s", intrusionStartupSystemd)
	var owners []string
	if err != nil || json.Unmarshal(raw, &owners) != nil || len(owners) != 1 || !intrusionStartupBusOwnerPattern.MatchString(owners[0]) {
		return "", errors.New("启动定义未取得确切systemd总线主体")
	}
	return owners[0], nil
}

func (s *Service) intrusionStartupDefinitionIdle(ctx context.Context, owner string) error {
	job, err := s.readIntrusionStartupDefinitionJob(ctx, owner)
	if err != nil {
		return err
	}
	if job != 0 {
		return errors.New("启动定义原服务存在作业，未执行加载")
	}
	return nil
}

func (s *Service) readIntrusionStartupDefinitionJob(ctx context.Context, owner string) (uint32, error) {
	return s.readIntrusionStartupUnitJob(ctx, owner, "fail2ban.service")
}

func intrusionStartupDefinitionJobID(raw json.RawMessage) (uint32, error) {
	bad := errors.New("启动定义无法确认systemd作业身份")
	var job []json.RawMessage
	var id uint32
	var path string
	if json.Unmarshal(raw, &job) != nil || len(job) != 2 || bytes.Equal(job[0], []byte("null")) ||
		json.Unmarshal(job[0], &id) != nil || json.Unmarshal(job[1], &path) != nil {
		return 0, bad
	}
	expected := "/"
	if id != 0 {
		expected = "/org/freedesktop/systemd1/job/" + strconv.FormatUint(uint64(id), 10)
	}
	if path != expected {
		return 0, bad
	}
	return id, nil
}

func (s *Service) intrusionStartupDefinitionReload(ctx context.Context, owner string) error {
	// The only dispatch in this helper. A transport error is ambiguous and
	// never causes this request to be repeated.
	if ctx.Err() != nil || s.Config.Run == nil || !intrusionStartupBusOwnerPattern.MatchString(owner) {
		return errors.New("启动定义加载上下文或总线主体已失效")
	}
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := s.Config.Run(bounded, "/usr/bin/busctl", "--system", "call", owner, intrusionStartupSystemdManager,
		intrusionStartupSystemd+".Manager", "Reload")
	if err != nil || bounded.Err() != nil || strings.TrimSpace(out) != "" {
		return errors.Join(errors.New("启动定义原加载回复未知，未重发"), err, bounded.Err())
	}
	return nil
}

type intrusionStartupDefinitionIntent struct {
	Format      int    `json:"format"`
	Step        string `json:"step"`
	GuardSHA    string `json:"guard_sha256"`
	FilesSHA    string `json:"files_sha256"`
	Owner       string `json:"owner"`
	PreviousSHA string `json:"previous_sha256"`
	At          string `json:"at"`
}

type intrusionStartupDefinitionReceipt struct {
	Format     int    `json:"format"`
	IntentSHA  string `json:"intent_sha256"`
	State      string `json:"state"`
	Properties string `json:"properties"`
	At         string `json:"at"`
}

type intrusionStartupDefinitionRecords struct {
	Load, Restore         intrusionStartupDefinitionIntent
	LoadRaw, RestoreRaw   []byte
	LoadAck, RestoreAck   bool
	LoadSeen, RestoreSeen bool
	StopPin               intrusionRejoinPin
}

func (c *intrusionStartupFileControl) readDefinition(root *os.Root) (intrusionStartupDefinitionRecords, error) {
	return c.readDefinitionWithRestart(root, nil)
}

func (c *intrusionStartupFileControl) readDefinitionWithRestart(root *os.Root, ledger *intrusionStartupRestartLedger) (out intrusionStartupDefinitionRecords, err error) {
	return c.readDefinitionForPurpose(root, ledger, false)
}

// Only the typed first-target GET reader uses targetQuery. It can admit an
// accepted claim before loaded.json exists, never permanent-file evidence or
// a mutation. Ordinary definition/ledger readers retain full loaded proof.
func (c *intrusionStartupFileControl) readDefinitionForPurpose(root *os.Root, ledger *intrusionStartupRestartLedger, targetQuery bool) (out intrusionStartupDefinitionRecords, err error) {
	if c.g.Format != 2 || c.g.Startup == nil || c.g.Protection == nil {
		return out, errors.New("旧守卫不接受定义加载历史")
	}
	if targetQuery && (c.g.Startup.Format != 4 || ledger == nil) {
		return out, errors.New("首次目标查询只能读取原格式4接收账簿")
	}
	visible, ve := c.root.Lstat(intrusionStartupDefinitionDirectory)
	opened, oe := root.Stat(".")
	if ve != nil || oe != nil || !hardeningJournalDirectoryInfo(visible) || !os.SameFile(visible, opened) {
		return out, errors.New("定义加载原记录目录命名身份改变")
	}
	files, _, err := c.records()
	if err != nil {
		return out, err
	}
	if files["launcher.receipt.json"] == nil || files["service-dropin.receipt.json"] == nil {
		return out, errors.New("定义加载缺原完整文件发布回执")
	}
	inventory, err := root.Open(".")
	if err != nil {
		return out, err
	}
	allowed := []string{"load.intent.json", "load.ack.json", "load.observed.json", "restore.intent.json", "restore.ack.json", "restore.observed.json"}
	if c.g.Startup.usesHandoff() {
		allowed = append(allowed, intrusionStartupHandoffDirectory)
	}
	if c.g.Startup.Format == 4 {
		allowed = append(allowed, intrusionStartupTargetDirectory)
	}
	if c.g.Startup.Format == 3 || c.g.Startup.Format == 4 {
		allowed = append(allowed, intrusionStartupStopLeaf)
	}
	targetPending := false
	if ledger != nil {
		if (c.g.Startup.Format != 3 && c.g.Startup.Format != 4) || !ledger.ClaimPin.Exists || !ledger.RestartPin.Exists ||
			ledger.Scope.GuardSHA != hardeningJournalDigest(c.guard) || c.g.Startup.HandoffRoot != c.s.Config.SecurityDir {
			inventory.Close()
			return out, errors.New("定义加载观察缺原替换接收或守卫")
		}
		allowed = append(allowed, intrusionStartupRestartAckLeaf)
		if c.g.Startup.Format == 4 {
			if targetQuery {
				state, e := c.s.readIntrusionStartupTargetQueryState(c.g, c.guard, *ledger)
				if e != nil {
					inventory.Close()
					return out, e
				}
				targetPending = !state.Loaded.Exists
			} else {
				if _, _, e := c.s.readIntrusionStartupTargetConsumption(c.g, c.guard, *ledger); e != nil {
					inventory.Close()
					return out, e
				}
			}
		}
		allowed = append(allowed, intrusionStartupSteadyLeaf, intrusionStartupSteadyLoadIntentLeaf,
			intrusionStartupSteadyLoadAckLeaf, intrusionStartupSteadyLoadObservedLeaf)
	}
	entries, err := inventory.ReadDir(len(allowed) + 1)
	inventory.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > len(allowed) {
		return out, errors.New("定义加载原记录库存异常")
	}
	var hasLoadIntent, hasSteadyIntent, hasSteadyLoad bool
	for _, entry := range entries {
		hasLoadIntent = hasLoadIntent || entry.Name() == "load.intent.json"
		hasSteadyIntent = hasSteadyIntent || entry.Name() == intrusionStartupSteadyLeaf
		hasSteadyLoad = hasSteadyLoad || strings.HasPrefix(entry.Name(), "steady.load.")
		if !slices.Contains(allowed, entry.Name()) {
			return out, errors.New("定义加载原记录库存含未知对象")
		}
		if entry.Name() == intrusionStartupTargetDirectory {
			target, _, e := intrusionBackendOpenPrivate(root, intrusionStartupTargetDirectory, false)
			if e != nil {
				return out, e
			}
			e = readIntrusionStartupTargetInventory(target)
			target.Close()
			if e != nil {
				return out, e
			}
		}
	}
	if hasSteadyLoad && !hasSteadyIntent {
		return out, errors.New("持久启动加载记录缺原文件交换意图")
	}
	if targetPending && (hasSteadyIntent || hasSteadyLoad) {
		return out, errors.New("未确认首次目标加载，不能读取已有永久化记录作为查询前提")
	}
	handoffSHA := ""
	if ledger != nil {
		handoffSHA = ledger.CapsulePin.SHA256
	} else if c.g.Startup.usesHandoff() {
		handoffSHA, err = c.readStartupHandoff(root, hasLoadIntent)
		if err != nil {
			return out, err
		}
	}
	filesSHA := intrusionStartupDefinitionFilesSHA(files, handoffSHA)
	read := func(leaf string) ([]byte, error) {
		raw, pin, e := intrusionRejoinRead(root, leaf, leaf, 24<<10)
		if e != nil || pin.Exists && (pin.Mode != 0600 || len(raw) == 0) {
			return nil, errors.New("定义加载原记录类型或内容无效")
		}
		return raw, nil
	}
	canonical := func(raw []byte, value any) bool {
		if decodeIntrusionV2JSON(raw, value) != nil {
			return false
		}
		again, e := intrusionBackendGuardEncode(value)
		return e == nil && bytes.Equal(again, raw)
	}
	for _, step := range []string{"load", "restore"} {
		intent, in, acked, seen := &out.Load, &out.LoadRaw, &out.LoadAck, &out.LoadSeen
		prev, want := "", "owned"
		if step == "restore" {
			intent, in, acked, seen = &out.Restore, &out.RestoreRaw, &out.RestoreAck, &out.RestoreSeen
			prev, want = hardeningJournalDigest(out.LoadRaw), "stock"
		}
		*in, err = read(step + ".intent.json")
		if err != nil {
			return out, err
		}
		if *in != nil && (!canonical(*in, intent) || intent.Format != 1 || intent.Step != step ||
			intent.GuardSHA != hardeningJournalDigest(c.guard) || intent.FilesSHA != filesSHA ||
			!intrusionStartupBusOwnerPattern.MatchString(intent.Owner) || intent.PreviousSHA != prev || !hardeningCanonicalTime(intent.At) ||
			step == "restore" && (out.LoadRaw == nil || intent.Owner != out.Load.Owner || intent.At < out.Load.At || files["rollback.intent.json"] == nil)) {
			return out, errors.New("定义加载意图未绑定原任务或原文件")
		}
		for _, state := range []string{"ack", "observed"} {
			raw, e := read(step + "." + state + ".json")
			if e != nil {
				return out, e
			}
			if raw == nil {
				continue
			}
			var r intrusionStartupDefinitionReceipt
			if *in == nil || !canonical(raw, &r) || r.Format != 1 || r.IntentSHA != hardeningJournalDigest(*in) ||
				r.State != state || !hardeningCanonicalTime(r.At) || r.At < intent.At {
				return out, errors.New("定义加载回执未绑定原完整意图")
			}
			if state == "ack" {
				if r.Properties != "" {
					return out, errors.New("加载确认不应附带观察状态")
				}
				*acked = true
				continue
			}
			v, e := intrusionStartupDecodePlanDefinition(r.Properties, c.g.Startup)
			if e != nil || v.Kind != want || v.Dirty || step == "load" && !*acked {
				return out, errors.New("定义加载观察不是原期望的当前定义")
			}
			*seen = true
		}
	}
	if c.g.Startup.Format == 3 || c.g.Startup.Format == 4 {
		p := c.g.Protection
		_, out.StopPin, err = readIntrusionStartupStopIntent(root, handoffSHA, out.Load.Owner, p.IssuedBoottimeNS, p.RecoveryDeadlineBoottimeNS)
		if err != nil || out.StopPin.Exists && !out.LoadSeen || ledger != nil && ledger.StopPin != out.StopPin {
			return out, errors.Join(errors.New("启动停止准备与已观察的原加载记录不符"), err)
		}
	}
	return out, nil
}

func intrusionStartupDefinitionFilesSHA(files map[string][]byte, handoffSHA string) string {
	filesSHA := intrusionStartupOriginalRecords(files)
	if handoffSHA != "" {
		return core.Hash(filesSHA + ":" + handoffSHA)
	}
	return filesSHA
}

func intrusionStartupWriteDefinition(root *os.Root, leaf string, value any) ([]byte, error) {
	raw, err := intrusionBackendGuardEncode(value)
	if err != nil {
		return nil, err
	}
	return raw, intrusionBackendExclusiveWrite(root, leaf, raw)
}

func (l *intrusionStartupLease) publishAndLoadProtectedStartupFiles(ctx context.Context) error {
	return l.withProtectedStartupFiles(ctx, func(c *intrusionStartupFileControl, proof *intrusionStartupPublicationProof) error {
		s := l.s
		owner, err := s.intrusionStartupDefinitionOwner(ctx)
		if err != nil {
			return err
		}
		if err = s.intrusionStartupDefinitionIdle(ctx, owner); err != nil {
			return err
		}
		files, _, err := c.records()
		if err != nil || files["launcher.receipt.json"] == nil || files["service-dropin.receipt.json"] == nil {
			return errors.New("定义加载缺原完整文件回执")
		}
		root, created, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, true)
		if err != nil {
			return err
		}
		defer root.Close()
		if !created {
			return errors.New("已有定义加载原记录，未重发")
		}
		handoffSHA := ""
		if c.g.Startup.usesHandoff() {
			if err = s.requireStartupHandoffCredentials(ctx, owner, c.g.Startup, "stock"); err != nil {
				return err
			}
			handoffSHA, err = l.publishStartupHandoff(ctx, root, proof)
			if err != nil {
				return err
			}
		}
		intent := intrusionStartupDefinitionIntent{1, "load", hardeningJournalDigest(c.guard), intrusionStartupDefinitionFilesSHA(files, handoffSHA), owner, "", core.Now()}
		raw, err := intrusionStartupWriteDefinition(root, "load.intent.json", intent)
		if err != nil {
			return err
		}
		if err = c.boundary(ctx); err != nil {
			return err
		}
		if err = s.intrusionStartupDefinitionIdle(ctx, owner); err != nil {
			return err
		}
		if err = s.intrusionBackendObserverDispatchWithExecutable(c.g, c.guard, c.executable); err != nil {
			return err
		}
		records, err := c.readDefinition(root)
		if err != nil || !bytes.Equal(records.LoadRaw, raw) || records.LoadAck || records.LoadSeen || records.RestoreRaw != nil {
			return errors.New("定义加载派发前原意图改变")
		}
		if err = l.requireFreshLifetime(); err != nil {
			return err
		}
		if err = s.intrusionStartupDefinitionReload(ctx, owner); err != nil {
			return err
		}
		_, err = intrusionStartupWriteDefinition(root, "load.ack.json", intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(raw), "ack", "", core.Now()})
		if err != nil {
			return err
		}
		if err = s.intrusionStartupDefinitionIdle(ctx, owner); err != nil {
			return err
		}
		view, err := s.readIntrusionStartupDefinitionRuntime(ctx, c.g)
		if err != nil || view.Kind != "owned" || view.Dirty {
			return errors.New("定义加载已回复但无法核对原进程和预期加载定义")
		}
		if err = s.requireStartupHandoffCredentials(ctx, owner, c.g.Startup, view.Kind); err != nil {
			return err
		}
		if _, err = c.projectionForPublication(); err != nil {
			return err
		}
		if err = proof.check(ctx, l); err != nil {
			return err
		}
		_, err = intrusionStartupWriteDefinition(root, "load.observed.json", intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(raw), "observed", view.Raw, core.Now()})
		if err != nil || c.g.Startup.Format != 3 && c.g.Startup.Format != 4 {
			return err
		}
		return l.restartWithProtectedStartupDefinition(ctx, c, proof, root, owner, handoffSHA)
	})
}

func (l *intrusionStartupLease) restartWithProtectedStartupDefinition(ctx context.Context, c *intrusionStartupFileControl, proof *intrusionStartupPublicationProof, root *os.Root, owner, handoffSHA string) error {
	records, err := c.readDefinition(root)
	if err != nil || !records.LoadSeen || records.RestoreRaw != nil {
		return errors.Join(errors.New("启动替换缺原加载观察"), err)
	}
	handoff, _, err := intrusionBackendOpenPrivate(root, intrusionStartupHandoffDirectory, false)
	if err != nil {
		return err
	}
	defer handoff.Close()
	s := l.s
	arm, err := s.intrusionBackendObserverArmRead(l.g.ID, l.g.Attempt)
	if err != nil || arm.Program != l.spec.Worker || arm.GuardSHA256 != hardeningJournalDigest(l.guard) {
		return errors.Join(errors.New("启动替换缺原独立观察"), err)
	}
	boundary := func(ctx context.Context) error {
		if err := l.requireWithStartupDefinition(ctx, c, "owned"); err != nil {
			return err
		}
		if err := s.requireStartupHandoffCredentials(ctx, owner, c.g.Startup, "owned"); err != nil {
			return err
		}
		if err := s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
			return err
		}
		return proof.check(ctx, l)
	}
	if c.g.Startup.Format == 4 {
		// Bind the immutable target decision BEFORE even arming the original
		// stop lease. Losing any reply leaves original evidence for the
		// target-aware observer, never a second prepare/restart dispatch.
		if err = s.prepareIntrusionStartupTargetDecision(ctx, l.lock, l.g, l.guard, boundary); err != nil {
			return err
		}
		targetBoundary, err := s.bindIntrusionStartupTargetRestart(ctx, l.lock, l.g, l.guard)
		if err != nil {
			return err
		}
		originalBoundary := boundary
		boundary = func(ctx context.Context) error {
			if err := originalBoundary(ctx); err != nil {
				return err
			}
			return targetBoundary(ctx)
		}
	}
	scope := intrusionStartupHandoffIdentity(l.g, l.guard, proof.modelPin.SHA256, proof.nativePins[1].SHA256)
	_, err = s.dispatchIntrusionStartupRestartWithStop(ctx, root, handoff, scope, handoffSHA, owner, boundary, func(ctx context.Context) error {
		return l.intrusionCurrentLease.exchange(ctx, "arm_stop")
	})
	return err
}

func (c *intrusionStartupFileControl) requireDefinitionDisk(launcherPresent bool) error {
	if _, err := c.projection(); err != nil {
		return err
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		path, _, err := intrusionStartupFileTarget(c.g, name)
		if err != nil {
			return err
		}
		parent, err := intrusionBackendProgramParent(filepath.Dir(c.s.systemPath("/" + path)))
		if err != nil {
			return err
		}
		_, pin, err := intrusionStartupReadTarget(parent, filepath.Base(path))
		parent.Close()
		if err != nil || pin.Exists != (name == "launcher" && launcherPresent) {
			return errors.New("恢复加载定义阶段的原启动文件状态不符")
		}
		trash, err := c.trash(name)
		if err != nil {
			return err
		}
		_, pin, err = intrusionStartupReadTarget(trash, c.trashLeaf(name))
		trash.Close()
		if err != nil || pin.Exists {
			return errors.New("恢复加载定义前原隔离项未证实清空")
		}
	}
	return nil
}

// Only the independently fenced observer may restore a dispatched (or
// ambiguous) definition. This phase does not allow a service start/restart:
// the exact original manager process and idle job state must still hold.
func (s *Service) restoreIntrusionStartupDefinition(ctx context.Context, lock *os.File, a intrusionBackendArm, raw []byte) (string, error) {
	g := a.Guard
	if g.Startup == nil {
		return "", nil
	}
	filesRoot, _, err := s.intrusionStartupFileRoot(g, false)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	root, _, err := intrusionBackendOpenPrivate(filesRoot, intrusionStartupDefinitionDirectory, false)
	filesRoot.Close()
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer root.Close()
	c, err := s.openIntrusionStartupFileControl(lock, g, raw, false)
	if err != nil {
		return "", err
	}
	defer c.Close()
	records, err := c.readDefinition(root)
	if err != nil {
		return "", err
	}
	if records.LoadRaw == nil {
		// An empty private directory precedes the exclusive intent. It
		// cannot authorize any load or alter the stock recovery branch.
		return "", nil
	}
	boundary := &intrusionStartupProtectedRecoveryBoundary{s: s, lock: lock, arm: a, raw: raw}
	current := func(ctx context.Context) (intrusionStartupDefinitionView, error) {
		var view intrusionStartupDefinitionView
		if err := boundary.checkIdentity(ctx); err != nil {
			return view, err
		}
		if err := s.intrusionStartupDefinitionIdle(ctx, records.Load.Owner); err != nil {
			return view, err
		}
		return s.readIntrusionStartupDefinitionRuntime(ctx, g)
	}
	initial, err := current(ctx)
	if err != nil {
		return "", err
	}
	if err = s.requireStartupHandoffCredentials(ctx, records.Load.Owner, g.Startup, initial.Kind); err != nil {
		return "", err
	}
	if err = s.intrusionStartupGateRetractionAdmission(ctx, g); err != nil {
		return "", err
	}
	var restoreReplyErr error
	if records.RestoreRaw == nil {
		c.boundary = func(ctx context.Context) error {
			if _, err := current(ctx); err != nil {
				return err
			}
			_, err := c.projection()
			return err
		}
		if err = c.retractStartupFileStage(ctx, []string{"service-dropin"}, false); err != nil {
			return "", err
		}
		if err = c.requireDefinitionDisk(true); err != nil {
			return "", err
		}
		at := core.Now()
		if !hardeningCanonicalTime(at) || at < records.Load.At {
			return "", errors.New("恢复加载新意图时间倒退，未写记录：" + records.Load.At + " -> " + at)
		}
		intent := intrusionStartupDefinitionIntent{1, "restore", records.Load.GuardSHA, records.Load.FilesSHA,
			records.Load.Owner, hardeningJournalDigest(records.LoadRaw), at}
		restoreRaw, err := intrusionStartupWriteDefinition(root, "restore.intent.json", intent)
		if err != nil {
			return "", err
		}
		again, err := c.readDefinition(root)
		if err != nil || !bytes.Equal(records.LoadRaw, again.LoadRaw) || records.StopPin != again.StopPin ||
			!bytes.Equal(restoreRaw, again.RestoreRaw) || again.RestoreAck || again.RestoreSeen {
			return "", errors.New("恢复加载派发前原意图改变")
		}
		if _, err = current(ctx); err != nil {
			return "", err
		}
		if err = c.requireDefinitionDisk(true); err != nil {
			return "", err
		}
		restoreReplyErr = s.intrusionStartupDefinitionReload(ctx, records.Load.Owner)
		if restoreReplyErr == nil {
			at := core.Now()
			if !hardeningCanonicalTime(at) || at < intent.At {
				return "", errors.New("恢复加载回复已收到但新确认时间倒退，未写回执：" + intent.At + " -> " + at)
			}
			_, err = intrusionStartupWriteDefinition(root, "restore.ack.json",
				intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(restoreRaw), "ack", "", at})
			if err != nil {
				return "", err
			}
		}
		records = again
	}
	// An existing restore intent, even one without a reply, is read-only.
	// A new read can establish stock state, but it cannot invent the ACK.
	view, err := current(ctx)
	if err != nil || view.Kind != "stock" || view.Dirty {
		return "", errors.Join(errors.New("恢复加载原定义仍未证实，未重发"), restoreReplyErr, err)
	}
	if err = s.requireStartupHandoffCredentials(ctx, records.Load.Owner, g.Startup, view.Kind); err != nil {
		return "", err
	}
	if !records.RestoreSeen {
		if err = c.requireDefinitionDisk(true); err != nil {
			return "", err
		}
		at := core.Now()
		if !hardeningCanonicalTime(at) || at < records.Restore.At {
			return "", errors.New("恢复加载当前观察时间倒退，未写回执：" + records.Restore.At + " -> " + at)
		}
		_, err = intrusionStartupWriteDefinition(root, "restore.observed.json",
			intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(records.RestoreRaw), "observed", view.Raw, at})
		if err != nil {
			return "", err
		}
	}
	c.boundary = func(ctx context.Context) error {
		v, err := current(ctx)
		if err != nil || v.Kind != "stock" || v.Dirty {
			return errors.New("原定义未保持，未撤回启动器")
		}
		_, err = c.projection()
		return err
	}
	if err = c.Retract(ctx); err != nil {
		return "", err
	}
	if err = c.requireDefinitionDisk(false); err != nil {
		return "", err
	}
	return records.Load.Owner, nil
}
