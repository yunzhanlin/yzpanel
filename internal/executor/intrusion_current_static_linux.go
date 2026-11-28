//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"

	"local/panel/internal/core"
)

// Separate explicit proof of the temporary action. This is never accepted by
// the ordinary legacy parser, whose closed action inventory remains unchanged.
type intrusionCurrentGateIdentity struct {
	Format       int    `json:"format"`
	ID           string `json:"id"`
	Attempt      string `json:"attempt"`
	Control      string `json:"control"`
	GuardSHA256  string `json:"guard_sha256"`
	SpecSHA256   string `json:"spec_sha256"`
	ModuleSHA256 string `json:"module_sha256"`
	PID          string `json:"pid"`
	Start        string `json:"start"`
	WorkerPID    string `json:"worker_pid"`
	WorkerStart  string `json:"worker_start"`
	NetNS        uint64 `json:"netns"`
	Deadline     int64  `json:"deadline_boottime_ns"`
}

type intrusionCurrentStatic struct {
	Format         int                          `json:"format"`
	PID            string                       `json:"pid"`
	ProcessStart   string                       `json:"process_start"`
	Version        string                       `json:"version"`
	Actions        []string                     `json:"actions"`
	Identity       intrusionCurrentGateIdentity `json:"identity"`
	Recipe         intrusionActionRecipe        `json:"recipe"`
	Limits         map[string]int               `json:"limits"`
	JournalMatch   string                       `json:"journal_match"`
	FilterMetadata intrusionFilterMetadata      `json:"filter_metadata"`
}

type intrusionCurrentTicket struct {
	IP       string  `json:"ip"`
	Object   uint64  `json:"object"`
	Start    float64 `json:"start"`
	Duration int64   `json:"duration"`
	End      float64 `json:"end"`
	Banned   bool    `json:"banned"`
	Restored bool    `json:"restored"`
	BanCount uint64  `json:"bancount"`
	Epoch    uint64  `json:"epoch"`
}

type intrusionCurrentFrame struct {
	Format       int                      `json:"format"`
	ID           string                   `json:"id"`
	Attempt      string                   `json:"attempt"`
	Control      string                   `json:"control"`
	GuardSHA256  string                   `json:"guard_sha256"`
	ModuleSHA256 string                   `json:"module_sha256"`
	Phase        string                   `json:"phase"`
	Deadline     int64                    `json:"deadline_boottime_ns"`
	NetNS        uint64                   `json:"netns"`
	PID          string                   `json:"pid"`
	Start        string                   `json:"start"`
	Rows         []intrusionCurrentTicket `json:"rows"`
	Wire         intrusionLiveBanWire     `json:"wire"`
}

// A canonical spelling and all fields are required, including false and zero.
// The common decoder still checks duplicates, aliases, unknowns and depth.
func intrusionCurrentExactJSON(raw []byte, out any, keys ...string) error {
	var fields map[string]json.RawMessage
	if decodeIntrusionV2JSON(raw, &fields) != nil || len(fields) != len(keys) {
		return errors.New("当前协调记录缺完整规范字段")
	}
	for _, key := range keys {
		if fields[key] == nil || string(fields[key]) == "null" {
			return errors.New("当前协调记录含别名或空字段")
		}
	}
	return decodeIntrusionV2JSON(raw, out)
}

func (v *intrusionCurrentGateIdentity) UnmarshalJSON(raw []byte) error {
	type plain intrusionCurrentGateIdentity
	return intrusionCurrentExactJSON(raw, (*plain)(v), "format", "id", "attempt", "control", "guard_sha256", "spec_sha256", "module_sha256", "pid", "start", "worker_pid", "worker_start", "netns", "deadline_boottime_ns")
}
func (v *intrusionCurrentTicket) UnmarshalJSON(raw []byte) error {
	type plain intrusionCurrentTicket
	return intrusionCurrentExactJSON(raw, (*plain)(v), "ip", "object", "start", "duration", "end", "banned", "restored", "bancount", "epoch")
}
func (v *intrusionCurrentFrame) UnmarshalJSON(raw []byte) error {
	type plain intrusionCurrentFrame
	return intrusionCurrentExactJSON(raw, (*plain)(v), "format", "id", "attempt", "control", "guard_sha256", "module_sha256", "phase", "deadline_boottime_ns", "netns", "pid", "start", "rows", "wire")
}
func (v *intrusionCurrentStatic) UnmarshalJSON(raw []byte) error {
	type plain intrusionCurrentStatic
	return intrusionCurrentExactJSON(raw, (*plain)(v), "format", "pid", "process_start", "version", "actions", "identity", "recipe", "limits", "journal_match", "filter_metadata")
}

func intrusionCurrentIdentity(spec intrusionCurrentGateSpec, moduleSHA string) intrusionCurrentGateIdentity {
	raw, _ := json.Marshal(spec)
	return intrusionCurrentGateIdentity{spec.Format, spec.ID, spec.Attempt, spec.Control, spec.GuardSHA256, core.Hash(string(raw)), moduleSHA, spec.Manager.PID, spec.Manager.Start, spec.WorkerPID, spec.WorkerStart, spec.NetNS, spec.DeadlineBoottimeNS}
}

func intrusionCurrentStaticDecode(raw []byte, spec intrusionCurrentGateSpec, moduleSHA string) (v intrusionCurrentStatic, err error) {
	return intrusionCurrentStaticDecodeFormat(raw, spec, moduleSHA, 2)
}

func intrusionCurrentStaticDecodeFormat(raw []byte, spec intrusionCurrentGateSpec, moduleSHA string, format int) (v intrusionCurrentStatic, err error) {
	if format != 2 && format != 3 || len(raw) == 0 || len(raw) > 32<<10 || decodeIntrusionV2JSON(raw, &v) != nil || spec.Format != format || !intrusionBackendDigestValid(moduleSHA) || v.Format != 1 || v.PID != spec.Manager.PID || v.ProcessStart != spec.Manager.Start || v.Version != spec.Version || !slices.Equal(v.Actions, []string{intrusionLegacyAction, intrusionCurrentGateAction}) || v.Identity != intrusionCurrentIdentity(spec, moduleSHA) || !reflect.DeepEqual(v.Recipe, spec.Legacy) {
		return v, errors.New("当前静态读取缺已封闭的临时协调动作身份")
	}
	if _, err = intrusionLegacyRecipeValidate(v.Recipe); err != nil {
		return v, err
	}
	if len(v.Limits) != 4 || !intrusionFilterMetadataValid(v.FilterMetadata) || v.FilterMetadata.Version != v.Version {
		return v, errors.New("当前静态读取缺完整限额或过滤器")
	}
	read := func(_ string, args ...string) (string, error) {
		if len(args) != 3 {
			return "", errors.New("非固定静态键")
		}
		n, ok := v.Limits[args[2]]
		if !ok || n < 1 || n > 604800 {
			return "", errors.New("未知静态限额")
		}
		return strconv.Itoa(n) + "\n", nil
	}
	if _, err = intrusionRuntimeLimits(read); err != nil {
		return v, err
	}
	if n, ok := v.Limits["maxmatches"]; !ok || n < 1 || n > 604800 {
		return v, errors.New("当前匹配容量未知")
	}
	if _, err = intrusionRuntimeJournalMatch("Current match filter:\n" + v.JournalMatch + "\n"); err != nil {
		return v, err
	}
	return v, nil
}

// Only fresh authenticated channel frames may feed a writer. The separate
// record decoder above is usable on historical evidence without reading a
// clock. Labels are opaque, not a source for reconstructing ticket timestamps.
func intrusionCurrentFrameDecode(raw []byte, spec intrusionCurrentGateSpec, moduleSHA, phase string, now int64) (v intrusionCurrentFrame, err error) {
	return intrusionCurrentFrameDecodeFormat(raw, spec, moduleSHA, phase, now, 2)
}

func intrusionCurrentFrameDecodeFormat(raw []byte, spec intrusionCurrentGateSpec, moduleSHA, phase string, now int64, format int) (v intrusionCurrentFrame, err error) {
	if now < spec.IssuedBoottimeNS || now >= spec.DeadlineBoottimeNS || spec.DeadlineBoottimeNS-now < 8*int64(time.Second) {
		return v, errors.New("当前协调帧身份、阶段或剩余原生预算不足")
	}
	return intrusionCurrentFrameRecordDecode(raw, spec, moduleSHA, phase, format)
}

// Structural historical verification has no clock and grants no fresh native
// dispatch authority. Never give a retained frame a fabricated 'now' value.
func intrusionCurrentFrameRecordDecode(raw []byte, spec intrusionCurrentGateSpec, moduleSHA, phase string, format int) (v intrusionCurrentFrame, err error) {
	if format != 2 && format != 3 || len(raw) == 0 || len(raw) > 256<<10 || decodeIntrusionV2JSON(raw, &v) != nil || spec.Format != format || !intrusionBackendDigestValid(moduleSHA) || phase != "ready" && phase != "checked" || v.Format != 1 || v.ID != spec.ID || v.Attempt != spec.Attempt || v.Control != spec.Control || v.GuardSHA256 != spec.GuardSHA256 || v.ModuleSHA256 != moduleSHA || v.Phase != phase || v.NetNS != spec.NetNS || v.PID != spec.Manager.PID || v.Start != spec.Manager.Start || v.Deadline != spec.DeadlineBoottimeNS || v.Rows == nil || len(v.Rows) > 512 || v.Wire.Version != spec.Version {
		return v, errors.New("协调记录的原完整帧身份、阶段或字段无效")
	}
	wire, _ := json.Marshal(v.Wire)
	bans, e := intrusionLiveBansDecode(wire, spec.Manager.PID, spec.Manager.Start)
	if e != nil || len(bans) != len(v.Rows) {
		return v, errors.New("当前协调完整计时与真实票据不一致")
	}
	seen := map[uint64]bool{}
	for i, row := range v.Rows {
		ip, e := netip.ParseAddr(row.IP)
		if e != nil || ip != bans[i].Address || ip.String() != row.IP || row.Object == 0 || row.Object > 1<<53-1 || seen[row.Object] || !row.Banned || row.Start <= 0 || row.Start >= 1<<53 || math.IsInf(row.Start, 0) || math.IsNaN(row.Start) || math.IsInf(row.End, 0) || math.IsNaN(row.End) || row.Duration != bans[i].Duration || row.Duration > 0 && row.End != row.Start+float64(row.Duration) || row.End < row.Start || row.BanCount == 0 || row.BanCount > 1<<53-1 || row.Epoch > 1<<53-1 {
			return v, errors.New("当前票据未完成防护、对象重复或生命期未知")
		}
		seen[row.Object] = true
	}
	return v, nil
}

// This consumes a validated full static wire scope and a fresh gate frame.
// The resulting legacy-only field is an EXPLICIT comparison projection; the
// actual two-action inventory and identity stay in proof for durable storage.
func (s *Service) observeIntrusionCurrentLocked(ctx context.Context, spec intrusionCurrentGateSpec, moduleSHA string, frame intrusionCurrentFrame) (ob intrusionBackendObservation, proof intrusionCurrentStatic, err error) {
	return s.observeIntrusionCurrentLockedFormat(ctx, spec, moduleSHA, frame, 2)
}

func (s *Service) observeIntrusionCurrentLockedFormat(ctx context.Context, spec intrusionCurrentGateSpec, moduleSHA string, frame intrusionCurrentFrame, format int) (ob intrusionBackendObservation, proof intrusionCurrentStatic, err error) {
	var clock unix.Timespec
	if e := unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); e != nil {
		return ob, proof, e
	}
	data, e := json.Marshal(frame)
	if e != nil {
		return ob, proof, e
	}
	if _, e = intrusionCurrentFrameDecodeFormat(data, spec, moduleSHA, frame.Phase, clock.Nano(), format); e != nil {
		return ob, proof, e
	}
	if s.Config.Inspect == nil || frame.PID != spec.Manager.PID || frame.Start != spec.Manager.Start {
		return ob, proof, errors.New("缺当前协调读取器")
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := s.Config.Inspect(bounded, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, spec.Manager.PID, "current-static")
	if err != nil || bounded.Err() != nil {
		return ob, proof, errors.New("当前静态只读未完成，未改用锁内banip或重试")
	}
	proof, err = intrusionCurrentStaticDecodeFormat([]byte(raw), spec, moduleSHA, format)
	if err != nil {
		return ob, proof, err
	}
	ob.Legacy = intrusionLegacyActionObservation{1, proof.PID, proof.ProcessStart, proof.Version, []string{intrusionLegacyAction}, proof.Recipe}
	ob.Timing = frame.Wire
	read := func(_ string, args ...string) (string, error) {
		n, ok := proof.Limits[args[2]]
		if !ok {
			return "", errors.New("未知当前静态键")
		}
		return strconv.Itoa(n) + "\n", nil
	}
	ob.Settings, err = intrusionRuntimeLimits(read)
	if err != nil {
		return ob, proof, err
	}
	ob.MaxMatches = proof.Limits["maxmatches"]
	ob.JournalMatch = proof.JournalMatch
	ob.FilterMetadata = proof.FilterMetadata
	ob, err = s.completeIntrusionBackendFiles(ctx, ob)
	return ob, proof, err
}
