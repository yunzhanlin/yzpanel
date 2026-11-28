//go:build linux

package executor

import (
	_ "embed"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"

	"local/panel/internal/core"
)

//go:embed intrusion_current_gate.py
var intrusionCurrentGateBody string

const intrusionCurrentGateDirectory = "intrusion-legacy-current"
const intrusionCurrentGateAction = "panel-current-lease"
const intrusionCurrentGateLifetimeNS = int64(30_000_000_000)

type intrusionCurrentGateSpec struct {
	Format             int                            `json:"format"`
	ID                 string                         `json:"id"`
	Attempt            string                         `json:"attempt"`
	Control            string                         `json:"control"`
	GuardSHA256        string                         `json:"guard_sha256"`
	Boot               string                         `json:"boot"`
	SecurityDir        string                         `json:"security_dir"`
	Manager            intrusionRejoinManagerIdentity `json:"manager"`
	Version            string                         `json:"version"`
	Legacy             intrusionActionRecipe          `json:"legacy"`
	WorkerPID          string                         `json:"worker_pid"`
	WorkerStart        string                         `json:"worker_start"`
	Worker             intrusionBackendProgram        `json:"worker"`
	NetNS              uint64                         `json:"netns"`
	IssuedBoottimeNS   int64                          `json:"issued_boottime_ns"`
	DeadlineBoottimeNS int64                          `json:"deadline_boottime_ns"`
}

func intrusionCurrentGateAddress(g intrusionBackendGuard, control string) string {
	return "panel-current-" + core.Hash(g.ID + ":" + g.Attempt + ":" + control)[:48]
}

// Pure renderer. The publisher must separately bind the actual original EX,
// independent records, real manager/worker process and active monotonic time.
// No normal handler or native orphan dispatch is enabled by this component.
func renderIntrusionCurrentGate(g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, v intrusionCurrentGateSpec) ([]byte, []byte, error) {
	if e := validateIntrusionCurrentGateSpec(g, raw, current, v); e != nil {
		return nil, nil, e
	}
	data, e := json.Marshal(v)
	if e != nil || len(data) > 32<<10 {
		return nil, nil, errors.New("当前协调器图像超限")
	}
	literal, _ := json.Marshal(string(data))
	module := []byte("import json\n_LEASE_SPEC_RAW = " + string(literal) + "\n_LEASE = json.loads(_LEASE_SPEC_RAW)\n" + intrusionCurrentGateBody)
	binding, e := json.MarshalIndent(struct {
		Format       int    `json:"format"`
		ID           string `json:"id"`
		Attempt      string `json:"attempt"`
		Control      string `json:"control"`
		GuardSHA256  string `json:"guard_sha256"`
		SpecSHA256   string `json:"spec_sha256"`
		ModuleSHA256 string `json:"module_sha256"`
	}{1, g.ID, g.Attempt, v.Control, v.GuardSHA256, core.Hash(string(data)), core.Hash(string(module))}, "", "  ")
	if e != nil {
		return nil, nil, e
	}
	return module, append(binding, '\n'), nil
}

func validateIntrusionCurrentGateSpec(g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, v intrusionCurrentGateSpec) error {
	stored, e := intrusionBackendGuardDecode(raw)
	if e != nil || !reflect.DeepEqual(stored, g) {
		return errors.New("当前协调器缺原完整守卫")
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		return e
	}
	if v.Format != 2 || v.ID != g.ID || v.Attempt != g.Attempt || !core.ValidID(v.Control) || v.Control == g.ID || v.Control == g.Attempt || v.GuardSHA256 != hardeningJournalDigest(raw) || v.Boot != p.BootID || !intrusionRejoinedStaticEqual(p.Observation, current) || !intrusionRejoinManagerValid(v.Manager, current) || current.Legacy.PID == g.Kernel.CurrentTiming.PID && current.Legacy.ProcessStart == g.Kernel.CurrentTiming.ProcessStart || v.Version != current.Legacy.Version || !reflect.DeepEqual(v.Legacy, current.Legacy.Recipe) {
		return errors.New("当前协调器身份或新生命期未闭合")
	}
	if _, e = intrusionRejoinBans(current); e != nil {
		return e
	}
	if _, e = intrusionFail2banProcess("MainPID=" + v.WorkerPID + "\nActiveState=active\n"); e != nil || !intrusionProcessTicksValid(v.WorkerStart) || v.WorkerPID == current.Legacy.PID || !intrusionBackendDigestValid(v.Worker.SHA256) || !filepath.IsAbs(v.Worker.Path) || filepath.Clean(v.Worker.Path) != v.Worker.Path || strings.ContainsAny(v.Worker.Path, "\x00\r\n") || len(v.Worker.Path) > 1024 || !filepath.IsAbs(v.SecurityDir) || filepath.Clean(v.SecurityDir) != v.SecurityDir || v.SecurityDir == "/" || strings.ContainsAny(v.SecurityDir, "\x00\r\n") || len(v.SecurityDir) > 1024 || v.NetNS == 0 || v.IssuedBoottimeNS <= 0 || v.IssuedBoottimeNS > 1<<63-1-intrusionCurrentGateLifetimeNS || v.DeadlineBoottimeNS-v.IssuedBoottimeNS != intrusionCurrentGateLifetimeNS {
		return errors.New("当前协调器缺固定工作进程、命名空间或30秒期限")
	}
	return nil
}

// Upstream SourceFileLoader caches by basename, not full path. Never share
// module globals with an earlier (possibly still finishing) control lifetime.
func intrusionCurrentGateModuleName(control string) (string, error) {
	if !core.ValidID(control) {
		return "", errors.New("当前协调器模块缺控制身份")
	}
	return "current_" + control + ".py", nil
}
