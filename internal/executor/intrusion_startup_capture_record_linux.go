//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"local/panel/internal/core"
)

func intrusionStartupReplyValidate(spec intrusionCurrentGateSpec, moduleSHA, phase, reply string) error {
	var v struct {
		Format   int                          `json:"format"`
		Passed   bool                         `json:"passed"`
		Phase    string                       `json:"phase"`
		Result   string                       `json:"result"`
		Identity intrusionCurrentGateIdentity `json:"identity"`
	}
	if phase != "stage" && phase != "begin" || len(reply) == 0 || len(reply) > 32<<10 || intrusionCurrentExactJSON([]byte(reply), &v, "format", "passed", "phase", "result", "identity") != nil || v.Format != 3 || !v.Passed || v.Phase != phase || v.Identity != intrusionCurrentIdentity(spec, moduleSHA) || phase == "stage" && v.Result != intrusionCurrentGateAction || phase == "begin" && v.Result != "started" {
		return errors.New("启动协调回复非完整原身份，不当作成功")
	}
	return nil
}

type intrusionStartupPhaseIntent struct {
	Format       int    `json:"format"`
	Control      string `json:"control"`
	IntentSHA256 string `json:"intent_sha256"`
	Phase        string `json:"phase"`
	At           string `json:"at"`
}

// Historical source/intent/result/capture verification ONLY. The current
// observer separately proves the complete original live legacy inventory.
func (s *Service) validateIntrusionStartupCaptureRecords(record *os.Root, g intrusionBackendGuard, guard []byte) error {
	return s.validateIntrusionStartupCaptureRecordsAt(record, record.Name(), g, guard)
}

func (s *Service) validateIntrusionStartupCaptureRecordsAt(record *os.Root, originalPath string, g intrusionBackendGuard, guard []byte) error {
	read := func(name string) ([]byte, error) {
		raw, pin, err := intrusionRejoinRead(record, name, name, 256<<10)
		if err != nil || !pin.Exists || len(raw) == 0 {
			return nil, errors.New("启动协调缺原完整记录，未撤回文件")
		}
		return raw, nil
	}
	if filepath.Base(record.Name()) != filepath.Base(originalPath) {
		return errors.New("原捕获控制目录与原路径不同")
	}
	intent, err := validateIntrusionStartupCaptureContent(read, filepath.Base(record.Name()), originalPath, s.Config.SecurityDir, g, guard)
	if err != nil {
		return err
	}
	known := intrusionStartupCaptureKnownNames(intent.Control)
	f, err := record.Open(".")
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(11)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 10 {
		return errors.New("启动协调原控制容量未知")
	}
	for _, entry := range entries {
		if !known[entry.Name()] {
			return errors.New("启动协调原控制含未知记录")
		}
	}
	l := &intrusionStartupLease{intrusionCurrentLease: &intrusionCurrentLease{spec: intent.Spec}, record: record}
	_, err = l.cachePins()
	return err
}

// Shared immutable-byte protocol validation for active files and archived
// evidence. It neither reads an arbitrary path nor executes stored code.
func validateIntrusionStartupCaptureContent(read func(string) ([]byte, error), control, originalPath, securityDir string, g intrusionBackendGuard, guard []byte) (intrusionStartupGateIntent, error) {
	var intent intrusionStartupGateIntent
	canonical := func(raw []byte, v any) bool {
		encoded, err := intrusionBackendGuardEncode(v)
		return err == nil && bytes.Equal(encoded, raw)
	}
	intentRaw, err := read("current.intent.json")
	if err != nil {
		return intent, err
	}
	if decodeIntrusionV2JSON(intentRaw, &intent) != nil || !canonical(intentRaw, intent) || intent.Format != 3 || intent.ID != g.ID || intent.Attempt != g.Attempt || intent.Control != control || intent.GuardSHA256 != hardeningJournalDigest(guard) || intent.Spec.SecurityDir != securityDir || !hardeningCanonicalTime(intent.At) || intent.At < g.StartedAt {
		return intent, errors.New("启动协调原意图无效")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return intent, err
	}
	var renderSnapshot []byte
	renderSource := p.Observation
	if g.Startup != nil && g.Startup.Format == 4 {
		renderSnapshot, err = read("snapshot.json")
		var snapshot intrusionStartupCapture
		if err != nil || decodeIntrusionV2JSON(renderSnapshot, &snapshot) != nil || !canonical(renderSnapshot, snapshot) {
			return intent, errors.New("冷目标历史源码缺原完整捕获")
		}
		renderSource = snapshot.Current
	}
	module, binding, _, err := renderIntrusionStartupGate(g, guard, renderSource, intent.Spec)
	if err != nil {
		return intent, err
	}
	name, _ := intrusionCurrentGateModuleName(intent.Control)
	if intent.ModulePath != filepath.Join(originalPath, name) || intent.ModuleSHA256 != core.Hash(string(module)) || intent.BindingSHA256 != core.Hash(string(binding)) {
		return intent, errors.New("启动协调源码原绑定无效")
	}
	specRaw, _ := intrusionBackendGuardEncode(intent.Spec)
	for _, f := range []struct {
		name string
		raw  []byte
	}{{name, module}, {"binding.json", binding}, {"lease-spec.json", specRaw}} {
		actual, err := read(f.name)
		if err != nil || !bytes.Equal(actual, f.raw) {
			return intent, errors.New("启动协调原源码图像改变")
		}
	}
	previous := intent.At
	for _, phase := range []string{"stage", "begin"} {
		leaf := "current-" + phase + ".intent.json"
		raw, err := read(leaf)
		if err != nil {
			return intent, err
		}
		var v intrusionStartupPhaseIntent
		if decodeIntrusionV2JSON(raw, &v) != nil || !canonical(raw, v) || v.Format != 1 || v.Control != intent.Control || v.IntentSHA256 != core.Hash(string(intentRaw)) || v.Phase != phase || !hardeningCanonicalTime(v.At) || v.At < previous {
			return intent, errors.New("启动协调原派发意图无效")
		}
		leaf = "current-" + phase + ".result.json"
		result, err := read(leaf)
		if err != nil {
			return intent, err
		}
		var r intrusionCurrentPhaseReply
		if decodeIntrusionV2JSON(result, &r) != nil || !canonical(result, r) || r.Format != 3 || r.Control != intent.Control || r.IntentSHA256 != core.Hash(string(intentRaw)) || r.PhaseIntentSHA256 != core.Hash(string(raw)) || !hardeningCanonicalTime(r.At) || r.At < v.At || intrusionStartupReplyValidate(intent.Spec, intent.ModuleSHA256, phase, r.Reply) != nil {
			return intent, errors.New("启动协调原回执无效或被替换")
		}
		previous = r.At
	}
	raw, err := read("snapshot.json")
	if err != nil {
		return intent, err
	}
	var snap intrusionStartupCapture
	if len(renderSnapshot) > 0 && !bytes.Equal(raw, renderSnapshot) || decodeIntrusionV2JSON(raw, &snap) != nil || !canonical(raw, snap) || snap.Format != 1 || snap.GuardSHA256 != hardeningJournalDigest(guard) || snap.ModuleSHA256 != intent.ModuleSHA256 || !hardeningCanonicalTime(snap.At) || snap.At < previous || !intrusionStartupSourceStaticEqual(g, snap.Current) || !reflect.DeepEqual(snap.Current.Timing, snap.Frame.Wire) {
		return intent, errors.New("启动协调原捕获无效")
	}
	frame, _ := json.Marshal(snap.Frame)
	if _, err = intrusionCurrentFrameRecordDecode(frame, intent.Spec, intent.ModuleSHA256, snap.Frame.Phase, 3); err != nil {
		return intent, err
	}
	static, _ := json.Marshal(snap.Static)
	if _, err = intrusionCurrentStaticDecodeFormat(static, intent.Spec, intent.ModuleSHA256, 3); err != nil {
		return intent, err
	}
	return intent, nil
}

func intrusionStartupCaptureKnownNames(control string) map[string]bool {
	name, _ := intrusionCurrentGateModuleName(control)
	return map[string]bool{"current.intent.json": true, name: true, "binding.json": true, "lease-spec.json": true, "snapshot.json": true, "__pycache__": true,
		"current-stage.intent.json": true, "current-stage.result.json": true, "current-begin.intent.json": true, "current-begin.result.json": true}
}
