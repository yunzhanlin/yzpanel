//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupRestartLeaf = "restart.intent.json"
const intrusionStartupStopLeaf = "restart.stop.intent.json"
const intrusionStartupClaimLeaf = "claim.json"
const intrusionStartupRestartAckLeaf = "restart.ack.json"
const intrusionStartupSystemdJobPrefix = "/org/freedesktop/systemd1/job/"

var intrusionStartupRestartUnit = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}\.service$`)
var intrusionStartupUnitEscapes = strings.NewReplacer("_", "_5f", "-", "_2d", ".", "_2e")

// Field order matches Python's sorted compact serialization. The launcher
// binds its exclusive claim to the original intent bytes, including newline.
type intrusionStartupRestartIntent struct {
	ArmedBoottime int64  `json:"armed_boottime_ns"`
	CapsuleSHA    string `json:"capsule_sha256"`
	Format        int    `json:"format"`
	ManagerOwner  string `json:"manager_owner"`
}

type intrusionStartupRestartClaim struct {
	BootID       string `json:"boot_id"`
	CapsuleSHA   string `json:"capsule_sha256"`
	Format       int    `json:"format"`
	InvocationID string `json:"invocation_id"`
	NetNS        uint64 `json:"netns"`
	PID          uint32 `json:"pid"`
	RestartSHA   string `json:"restart_intent_sha256"`
	Start        uint64 `json:"start_ticks"`
}

type intrusionStartupRestartAck struct {
	Format       int    `json:"format"`
	IntentSHA    string `json:"intent_sha256"`
	Job          uint32 `json:"job"`
	ManagerOwner string `json:"manager_owner"`
}

type intrusionStartupRestartLedger struct {
	Scope      intrusionStartupHandoffScope
	Capsule    intrusionStartupHandoffCapsule
	CapsulePin intrusionRejoinPin
	IntentPin  intrusionRejoinPin
	Stop       intrusionStartupRestartIntent
	StopPin    intrusionRejoinPin
	Restart    intrusionStartupRestartIntent
	RestartPin intrusionRejoinPin
	Claim      intrusionStartupRestartClaim
	ClaimPin   intrusionRejoinPin
	Ack        intrusionStartupRestartAck
}

func intrusionStartupReadRestartRecord(root *os.Root, leaf string, max int64) ([]byte, intrusionRejoinPin, error) {
	raw, pin, err := intrusionRejoinRead(root, leaf, leaf, max)
	if err != nil || pin.Exists && (len(raw) == 0 || pin.Mode != 0600) {
		return nil, pin, errors.Join(errors.New("启动替换记录不完整或不安全"), err)
	}
	return raw, pin, nil
}

func writeIntrusionStartupRestartRecord(root *os.Root, leaf string, value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	return raw, intrusionBackendExclusiveWrite(root, leaf, raw)
}

func intrusionStartupRestartCanonical[T any](raw []byte, out *T) bool {
	if decodeIntrusionV2JSON(raw, out) != nil {
		return false
	}
	expected, err := json.Marshal(out)
	return err == nil && bytes.Equal(append(expected, '\n'), raw)
}

func readIntrusionStartupStopIntent(definition *os.Root, capsuleSHA, owner string, issued, deadline int64) (intent intrusionStartupRestartIntent, pin intrusionRejoinPin, err error) {
	raw, pin, err := intrusionStartupReadRestartRecord(definition, intrusionStartupStopLeaf, 8192)
	if err != nil || pin.Exists && (!intrusionStartupRestartCanonical(raw, &intent) || intent.Format != 1 ||
		!intrusionBackendDigestValid(capsuleSHA) || intent.CapsuleSHA != capsuleSHA ||
		!intrusionStartupBusOwnerPattern.MatchString(owner) || intent.ManagerOwner != owner ||
		intent.ArmedBoottime < issued || intent.ArmedBoottime >= deadline) {
		return intent, pin, errors.Join(errors.New("启动停止准备意图未绑定原交接和管理器"), err)
	}
	return intent, pin, nil
}

func intrusionStartupRestartScopeValid(scope intrusionStartupHandoffScope) bool {
	ids := []string{scope.Job, scope.Attempt, scope.Control, scope.OldInvocation}
	for i, id := range ids {
		if !core.ValidID(id) || id == strings.Repeat("0", 32) || slices.Contains(ids[:i], id) {
			return false
		}
	}
	return intrusionStartupRestartUnit.MatchString(scope.Unit) && scope.Cgroup == "/system.slice/"+scope.Unit &&
		scope.OldPID > 0 && scope.OldPID <= 1<<22 && scope.OldStart > 0 && scope.OldStart < 1<<63 &&
		scope.NetNS > 0 && scope.NetNS < 1<<63 && scope.IssuedBoottime > 0 && scope.Deadline > scope.IssuedBoottime &&
		scope.Deadline-scope.IssuedBoottime <= intrusionStartupProtectionRecoveryNS &&
		intrusionBackendDigestValid(scope.GuardSHA) && intrusionBackendDigestValid(scope.ModelSHA) &&
		intrusionBackendDigestValid(scope.OriginSHA)
}

// This reader recognizes custody and dispatch records only. A claim proves
// that the launcher accepted the capsule. Live tickets, service health and
// replacement of the temporary kernel rules require their own observation.
func readIntrusionStartupRestartLedger(definition, handoff *os.Root, scope intrusionStartupHandoffScope, capsuleSHA, owner string) (out intrusionStartupRestartLedger, err error) {
	if !intrusionStartupRestartScopeValid(scope) || !intrusionBackendDigestValid(capsuleSHA) ||
		!intrusionStartupBusOwnerPattern.MatchString(owner) ||
		!strings.HasSuffix(definition.Name(), "/"+scope.Job+"-"+scope.Attempt+"/"+intrusionStartupDefinitionDirectory) ||
		handoff.Name() != path.Join(definition.Name(), intrusionStartupHandoffDirectory) {
		return out, errors.New("启动替换缺原任务、管理器或交接目录")
	}
	file, err := handoff.Open(".")
	if err != nil {
		return out, err
	}
	entries, err := file.ReadDir(5)
	file.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 4 {
		return out, errors.New("启动替换交接库存异常")
	}
	for _, entry := range entries {
		if !slices.Contains([]string{"intent.json", "capsule.json", intrusionStartupRestartLeaf, intrusionStartupClaimLeaf}, entry.Name()) {
			return out, errors.New("启动替换交接含未知文件")
		}
	}
	capsule, cp, err := intrusionStartupReadRestartRecord(handoff, "capsule.json", intrusionStartupHandoffLimit)
	if err != nil || cp.SHA256 != capsuleSHA {
		return out, errors.New("启动替换原交接数据改变")
	}
	var bound intrusionStartupHandoffCapsule
	if intrusionCurrentExactJSON(capsule, &bound, "format", "scope", "captured_at", "rows") != nil ||
		bound.Format != 1 || bound.Scope != scope {
		return out, errors.New("启动替换原交接数据未绑定固定范围")
	}
	expected, err := intrusionStartupHandoffIntent(scope, capsule)
	if err != nil {
		return out, err
	}
	intent, ip, err := intrusionStartupReadRestartRecord(handoff, "intent.json", 8192)
	if err != nil || !bytes.Equal(intent, expected) {
		return out, errors.New("启动替换原交接意图改变")
	}
	out.Scope, out.Capsule, out.CapsulePin, out.IntentPin = scope, bound, cp, ip
	out.Stop, out.StopPin, err = readIntrusionStartupStopIntent(definition, capsuleSHA, owner, scope.IssuedBoottime, scope.Deadline)
	if err != nil {
		return out, err
	}
	restart, rp, err := intrusionStartupReadRestartRecord(handoff, intrusionStartupRestartLeaf, 8192)
	if err != nil {
		return out, err
	}
	out.RestartPin = rp
	if rp.Exists && (!intrusionStartupRestartCanonical(restart, &out.Restart) || out.Restart.Format != 1 ||
		out.Restart.CapsuleSHA != capsuleSHA || out.Restart.ManagerOwner != owner ||
		out.Restart.ArmedBoottime < scope.IssuedBoottime || out.Restart.ArmedBoottime >= scope.Deadline ||
		out.StopPin.Exists && out.Restart.ArmedBoottime < out.Stop.ArmedBoottime) {
		return out, errors.New("启动替换意图未绑定原交接和管理器")
	}
	claim, claimPin, err := intrusionStartupReadRestartRecord(handoff, intrusionStartupClaimLeaf, 8192)
	if err != nil {
		return out, err
	}
	out.ClaimPin = claimPin
	if claimPin.Exists && (!rp.Exists || !intrusionStartupRestartCanonical(claim, &out.Claim) ||
		out.Claim.Format != 1 || out.Claim.CapsuleSHA != capsuleSHA || out.Claim.RestartSHA != rp.SHA256 ||
		out.Claim.BootID != scope.BootID || out.Claim.NetNS != scope.NetNS ||
		out.Claim.PID == 0 || out.Claim.PID > 1<<22 || out.Claim.PID == scope.OldPID || out.Claim.Start <= scope.OldStart ||
		!core.ValidID(out.Claim.InvocationID) || out.Claim.InvocationID == strings.Repeat("0", 32) ||
		out.Claim.InvocationID == scope.OldInvocation) {
		return out, errors.New("启动替换接收记录未绑定原意图和新进程")
	}
	ack, ap, err := intrusionStartupReadRestartRecord(definition, intrusionStartupRestartAckLeaf, 8192)
	if err != nil {
		return out, err
	}
	if ap.Exists && (!rp.Exists || !intrusionStartupRestartCanonical(ack, &out.Ack) || out.Ack.Format != 1 ||
		out.Ack.IntentSHA != rp.SHA256 || out.Ack.ManagerOwner != owner || out.Ack.Job == 0) {
		return out, errors.New("启动替换确认未绑定原意图或systemd作业")
	}
	return out, nil
}

func (s *Service) readIntrusionStartupUnitJob(ctx context.Context, owner, unit string) (uint32, error) {
	if !intrusionStartupBusOwnerPattern.MatchString(owner) || !intrusionStartupRestartUnit.MatchString(unit) {
		return 0, errors.New("启动替换缺固定服务或管理器")
	}
	object := intrusionStartupSystemdManager + "/unit/" + intrusionStartupUnitEscapes.Replace(unit)
	raw, err := s.intrusionStartupDefinitionBus(ctx, "o", "call", owner, intrusionStartupSystemdManager,
		intrusionStartupSystemd+".Manager", "GetUnit", "s", unit)
	var paths []string
	if err != nil || json.Unmarshal(raw, &paths) != nil || !slices.Equal(paths, []string{object}) {
		return 0, errors.New("启动替换未取得原systemd服务对象")
	}
	raw, err = s.intrusionStartupDefinitionBus(ctx, "(uo)", "get-property", owner, object, intrusionStartupSystemd+".Unit", "Job")
	id, parseErr := intrusionStartupDefinitionJobID(raw)
	if err != nil || parseErr != nil {
		return 0, errors.New("启动替换原服务有作业或状态不明")
	}
	current, err := s.intrusionStartupDefinitionOwner(ctx)
	if err != nil || current != owner {
		return 0, errors.New("启动替换原systemd管理器已变更")
	}
	return id, nil
}

func intrusionStartupRestartReply(raw json.RawMessage) (uint32, error) {
	var paths []string
	if json.Unmarshal(raw, &paths) == nil && len(paths) == 1 {
		if value, ok := strings.CutPrefix(paths[0], intrusionStartupSystemdJobPrefix); ok {
			n, err := strconv.ParseUint(value, 10, 32)
			if err == nil && n != 0 && strconv.FormatUint(n, 10) == value {
				return uint32(n), nil
			}
		}
	}
	return 0, errors.New("启动替换回复缺确切systemd作业")
}

// This is a single dispatch, never a retry. The caller owns a live boundary
// that verifies the original service, loaded definition and native protection.
// Preserve any durable reservation even when that boundary subsequently fails.
func (s *Service) dispatchIntrusionStartupRestart(ctx context.Context, definition, handoff *os.Root, scope intrusionStartupHandoffScope, capsuleSHA, owner string, boundary func(context.Context) error) (uint32, error) {
	return s.dispatchIntrusionStartupRestartWithStop(ctx, definition, handoff, scope, capsuleSHA, owner, boundary, nil)
}

func (s *Service) dispatchIntrusionStartupRestartWithStop(ctx context.Context, definition, handoff *os.Root, scope intrusionStartupHandoffScope, capsuleSHA, owner string, boundary, armStop func(context.Context) error) (uint32, error) {
	before, err := readIntrusionStartupRestartLedger(definition, handoff, scope, capsuleSHA, owner)
	if err != nil || before.StopPin.Exists || before.RestartPin.Exists || before.ClaimPin.Exists || before.Ack.Job != 0 || boundary == nil {
		return 0, errors.Join(errors.New("启动替换已登记或交接账簿异常，仅能观察"), err)
	}
	check := func() error {
		if err := boundary(ctx); err != nil {
			return err
		}
		job, err := s.readIntrusionStartupUnitJob(ctx, owner, scope.Unit)
		if err != nil || job != 0 {
			return errors.Join(errors.New("启动替换原服务作业非空或不明"), err)
		}
		return nil
	}
	if armStop == nil {
		if err = check(); err != nil {
			return 0, err
		}
	}
	now, err := intrusionCurrentClock()
	if err != nil || now < scope.IssuedBoottime || now >= scope.Deadline || ctx.Err() != nil {
		return 0, errors.New("启动替换原窗口已失效")
	}
	intent := intrusionStartupRestartIntent{ArmedBoottime: now, CapsuleSHA: capsuleSHA, Format: 1, ManagerOwner: owner}
	stopPin := before.StopPin
	if armStop != nil {
		// Reserving the private stop record does not touch the live service.
		// Check the live boundary directly before arming and after its reply.
		stopRaw, err := writeIntrusionStartupRestartRecord(definition, intrusionStartupStopLeaf, intent)
		if err != nil {
			return 0, err
		}
		if err = check(); err != nil {
			return 0, err
		}
		armed, err := readIntrusionStartupRestartLedger(definition, handoff, scope, capsuleSHA, owner)
		if err != nil || armed.CapsulePin != before.CapsulePin || armed.IntentPin != before.IntentPin ||
			armed.Stop != intent || armed.StopPin.SHA256 != hardeningJournalDigest(stopRaw) || armed.RestartPin.Exists {
			return 0, errors.Join(errors.New("启动停止准备前原账簿已变更"), err)
		}
		stopPin = armed.StopPin
		if err = armStop(ctx); err != nil {
			return 0, errors.Join(errors.New("启动替换未确认原服务停止协调，保留停止准备意图"), err)
		}
		if err = check(); err != nil {
			return 0, err
		}
		now, err = intrusionCurrentClock()
		if err != nil || now < intent.ArmedBoottime || now >= scope.Deadline || ctx.Err() != nil {
			return 0, errors.New("启动替换原窗口已失效，保留停止准备意图")
		}
		intent.ArmedBoottime = now
	}
	// The old service's stop lease alone does not authorize a restart. Once
	// this dispatch intent is visible, loss of the reply is ambiguous.
	raw, err := writeIntrusionStartupRestartRecord(handoff, intrusionStartupRestartLeaf, intent)
	if err != nil {
		return 0, err
	}
	if armStop == nil {
		if err = check(); err != nil {
			return 0, err
		}
	}
	again, err := readIntrusionStartupRestartLedger(definition, handoff, scope, capsuleSHA, owner)
	if err != nil || again.CapsulePin != before.CapsulePin || again.IntentPin != before.IntentPin || again.StopPin != stopPin ||
		again.Restart != intent || again.RestartPin.SHA256 != hardeningJournalDigest(raw) || again.ClaimPin.Exists || again.Ack.Job != 0 {
		return 0, errors.Join(errors.New("启动替换派发前原账簿已变更"), err)
	}
	now, err = intrusionCurrentClock()
	if err != nil || now < intent.ArmedBoottime || now >= scope.Deadline || ctx.Err() != nil {
		return 0, errors.New("启动替换原窗口已失效，保留派发意图")
	}
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	reply, err := s.intrusionStartupDefinitionBus(bounded, "o", "call", owner, intrusionStartupSystemdManager,
		intrusionStartupSystemd+".Manager", "TryRestartUnit", "ss", scope.Unit, "fail")
	if err != nil || bounded.Err() != nil {
		return 0, errors.Join(errors.New("启动替换原回复未知，仅能观察"), err, bounded.Err())
	}
	job, err := intrusionStartupRestartReply(reply)
	if err != nil {
		return 0, err
	}
	ack := intrusionStartupRestartAck{Format: 1, IntentSHA: again.RestartPin.SHA256, Job: job, ManagerOwner: owner}
	_, err = writeIntrusionStartupRestartRecord(definition, intrusionStartupRestartAckLeaf, ack)
	return job, err
}
