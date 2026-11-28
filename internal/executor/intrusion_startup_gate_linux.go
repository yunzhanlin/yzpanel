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

const intrusionStartupGateDirectory = "intrusion-startup-current"

//go:embed intrusion_startup_stop_fence.py
var intrusionStartupStopFenceBody string

// Preserve the old format-2 embedded module and its historical hashes. These
// exact, closed substitutions only separate the original-process protocol.
// A source change which loses an anchor refuses generation, not a fallback.
func intrusionStartupGateSource() (string, string, error) {
	type change struct {
		from, to string
		count    int
	}
	derive := func(source string, pairs []change) (string, error) {
		for _, p := range pairs {
			if strings.Count(source, p.from) != p.count {
				return "", errors.New("启动协调源码固定锚点改变")
			}
			source = strings.ReplaceAll(source, p.from, p.to)
		}
		return source, nil
	}
	body, err := derive(intrusionCurrentGateBody, []change{
		{"_LEASE['format'] != 2", "_LEASE['format'] != 3", 1},
		{"'format': 2, 'id': _LEASE", "'format': 3, 'id': _LEASE", 1},
		{"intrusion-legacy-current", intrusionStartupGateDirectory, 1},
		{"address = 'panel-current-'", "address = 'panel-startup-'", 1},
	})
	if err != nil {
		return "", "", err
	}
	rpc, err := derive(intrusionCurrentRPCBody, []change{
		{"intrusion-legacy-current", intrusionStartupGateDirectory, 1},
		{"intrusion-legacy-rejoin", intrusionStartupGateDirectory, 1},
		{"spec['format']!=2", "spec['format']!=3", 1},
		{"intent['format']!=2", "intent['format']!=3", 1},
		{"'format':2", "'format':3", 2},
	})
	return body, intrusionProcessIdentityScript + "\n" + rpc, err
}

func validateIntrusionStartupGateSpec(g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, v intrusionCurrentGateSpec) error {
	stored, err := intrusionBackendGuardDecode(raw)
	if err != nil || !reflect.DeepEqual(stored, g) || g.Startup == nil {
		return errors.New("启动协调缺原完整Startup守卫")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return err
	}
	if g.Protection != nil && (v.Control != g.Protection.Control || v.NetNS != g.Protection.NetNS) {
		return errors.New("受保护Startup协调器未绑定原预声明control/命名空间")
	}
	if v.Format != 3 || v.ID != g.ID || v.Attempt != g.Attempt || !core.ValidID(v.Control) || v.Control == g.ID || v.Control == g.Attempt || v.GuardSHA256 != hardeningJournalDigest(raw) || v.Boot != p.BootID || !intrusionStartupSourceStaticEqual(g, current) || !intrusionRejoinManagerValid(v.Manager, current) || v.Manager != g.Startup.Manager || current.Legacy.PID != g.Kernel.CurrentTiming.PID || current.Legacy.ProcessStart != g.Kernel.CurrentTiming.ProcessStart || v.Version != current.Legacy.Version || !reflect.DeepEqual(v.Legacy, current.Legacy.Recipe) {
		return errors.New("启动协调仅允许原服务生命期，不能改作死亡后接管")
	}
	if _, err = intrusionRejoinBans(current); err != nil {
		return err
	}
	if _, err = intrusionFail2banProcess("MainPID=" + v.WorkerPID + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(v.WorkerStart) || v.WorkerPID == current.Legacy.PID || !intrusionBackendDigestValid(v.Worker.SHA256) || !filepath.IsAbs(v.Worker.Path) || filepath.Clean(v.Worker.Path) != v.Worker.Path || strings.ContainsAny(v.Worker.Path, "\x00\r\n") || len(v.Worker.Path) > 1024 || !filepath.IsAbs(v.SecurityDir) || filepath.Clean(v.SecurityDir) != v.SecurityDir || v.SecurityDir == "/" || strings.ContainsAny(v.SecurityDir, "\x00\r\n") || len(v.SecurityDir) > 1024 || v.NetNS == 0 || v.IssuedBoottimeNS <= 0 || v.IssuedBoottimeNS > 1<<63-1-intrusionCurrentGateLifetimeNS || v.DeadlineBoottimeNS-v.IssuedBoottimeNS != intrusionCurrentGateLifetimeNS {
		return errors.New("启动协调工作进程、范围或固定30秒期限无效")
	}
	return nil
}

func renderIntrusionStartupGate(g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, spec intrusionCurrentGateSpec) ([]byte, []byte, string, error) {
	if err := validateIntrusionStartupGateSpec(g, raw, current, spec); err != nil {
		return nil, nil, "", err
	}
	body, rpc, err := intrusionStartupGateSource()
	if err != nil {
		return nil, nil, "", err
	}
	if g.Startup.Format == 3 || g.Startup.Format == 4 {
		body, err = intrusionStartupStopGate(body)
		if err != nil {
			return nil, nil, "", err
		}
	}
	data, err := json.Marshal(spec)
	if err != nil || len(data) > 32<<10 {
		return nil, nil, "", errors.New("启动协调图像超过容量")
	}
	literal, _ := json.Marshal(string(data))
	module := []byte("import json\n_LEASE_SPEC_RAW = " + string(literal) + "\n_LEASE = json.loads(_LEASE_SPEC_RAW)\n" + body)
	binding, err := intrusionBackendGuardEncode(struct {
		Format       int    `json:"format"`
		ID           string `json:"id"`
		Attempt      string `json:"attempt"`
		Control      string `json:"control"`
		GuardSHA256  string `json:"guard_sha256"`
		SpecSHA256   string `json:"spec_sha256"`
		ModuleSHA256 string `json:"module_sha256"`
	}{1, g.ID, g.Attempt, spec.Control, hardeningJournalDigest(raw), core.Hash(string(data)), core.Hash(string(module))})
	return module, binding, rpc, err
}

// Only the replacement-capable startup guard needs the old Actions thread
// fenced. Keep the earlier current and files-only coordinator images intact.
func intrusionStartupStopGate(body string) (string, error) {
	const lease = "_CurrentMembershipLease(self._jail.actions.banManager,channel,"
	const dispatch = "                if type(request) is not dict or set(request)"
	if strings.Count(body, lease) != 1 || strings.Count(body, dispatch) != 1 {
		return "", errors.New("启动停止协调源码固定锚点改变")
	}
	body = strings.Replace(body, lease, "_StartupStopLease(self._jail,channel,", 1)
	body = strings.Replace(body, dispatch, "                if request == {'operation': 'arm_stop'} and isinstance(self, _StartupStopLease):\n"+
		"                    self._arm_stop()\n                    self._send('checked')\n                    return\n"+dispatch, 1)
	return body + "\n\n" + intrusionStartupStopFenceBody, nil
}
