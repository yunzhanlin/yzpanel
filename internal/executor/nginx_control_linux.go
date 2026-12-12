//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/nginxcontrol"
)

const nginxControlUnit = "nginx.service"
const nginxControlProperties = "LoadState,ActiveState,SubState,MainPID,Job,Result,StateChangeTimestampMonotonic"

type nginxControlState struct {
	active, sub, job, result string
	pid                      int
	changed                  uint64
}

func (s *Service) readNginxControlState(ctx context.Context) (nginxControlState, error) {
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", nginxControlUnit, "--property="+nginxControlProperties)
	if err != nil {
		return nginxControlState{}, err
	}
	fields := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, duplicate := fields[key]; !ok || duplicate {
			return nginxControlState{}, errors.New("Nginx 服务状态不完整")
		}
		fields[key] = value
	}
	if len(fields) != 7 {
		return nginxControlState{}, errors.New("Nginx 服务状态不完整")
	}
	for _, key := range strings.Split(nginxControlProperties, ",") {
		if _, ok := fields[key]; !ok {
			return nginxControlState{}, errors.New("Nginx 服务状态不完整")
		}
	}
	pid, pidErr := strconv.Atoi(fields["MainPID"])
	changed, timeErr := strconv.ParseUint(fields["StateChangeTimestampMonotonic"], 10, 64)
	if fields["LoadState"] != "loaded" || fields["ActiveState"] == "" || fields["SubState"] == "" ||
		fields["Result"] == "" || pidErr != nil || pid < 0 || timeErr != nil {
		return nginxControlState{}, errors.New("无法核对受管 Nginx 服务的状态")
	}
	return nginxControlState{active: fields["ActiveState"], sub: fields["SubState"], job: fields["Job"], result: fields["Result"], pid: pid, changed: changed}, ctx.Err()
}

func (state nginxControlState) running() bool {
	return state.job == "" && state.active == "active" && state.sub == "running" && state.pid > 1
}

func (state nginxControlState) stopped() bool {
	return state.job == "" && state.pid == 0 && (state.active == "inactive" && state.sub == "dead" || state.active == "failed" && state.sub == "failed")
}

type nginxControlSnapshot struct {
	state      nginxControlState
	generation *wafReloadGeneration
	revision   string
}

func (s *Service) nginxControlSnapshot(ctx context.Context, binary string, config []byte, state nginxControlState) (nginxControlSnapshot, error) {
	out := nginxControlSnapshot{state: state}
	bootBytes, err := readWAFReloadProcFile(s.systemPath("/proc/sys/kernel/random/boot_id"), 128)
	boot := strings.TrimSpace(string(bootBytes))
	if err != nil || !core.ValidID(strings.ReplaceAll(boot, "-", "")) {
		return out, errors.New("本次系统启动身份无法核对")
	}
	if state.running() {
		generation, err := captureWAFReloadGeneration(ctx, s.systemPath("/proc"), binary, state.pid)
		if err != nil {
			return out, err
		}
		out.generation = generation
	} else if !state.stopped() {
		return out, errors.New("Nginx 服务正在切换状态")
	}
	configDigest := fmt.Sprintf("%x", sha256.Sum256(config))
	if out.generation != nil {
		configDigest = nginxReloadRevision(out.generation, config)
	}
	out.revision = core.Hash(fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%d\n%d\n%s", boot, binary, state.active, state.sub, state.result, state.changed, state.pid, configDigest))
	return out, ctx.Err()
}

func (s *Service) addNginxServiceActions(ctx context.Context, out map[string]any, binary string, config []byte, checked bool) {
	state, err := s.readNginxControlState(ctx)
	if err != nil || state.pid != out["main_pid"] || state.active != out["service_state"] {
		return
	}
	snapshot, err := s.nginxControlSnapshot(ctx, binary, config, state)
	if err != nil {
		return
	}
	var actions []string
	if state.running() {
		if checked {
			actions = append(actions, "restart")
		}
		if independent, err := s.panelGatewayIndependent(); err == nil && independent {
			actions = append(actions, "stop")
		}
	} else if checked {
		actions = append(actions, "start")
	}
	if len(actions) != 0 {
		out["service_revision"], out["service_actions"] = snapshot.revision, actions
	}
}

func (s *Service) readNginxControlSnapshot(ctx context.Context) (nginxControlSnapshot, string, []byte, error) {
	var out nginxControlSnapshot
	if err := s.nginxServiceNoPendingConfiguration(); err != nil {
		return out, "", nil, err
	}
	state, err := s.readNginxControlState(ctx)
	if err != nil {
		return out, "", nil, err
	}
	binary, err := s.nginxBinary()
	if err != nil {
		return out, "", nil, err
	}
	config, err := readNginxMainConfig(s.Config.NginxConf)
	if err != nil {
		return out, "", nil, err
	}
	out, err = s.nginxControlSnapshot(ctx, binary, config, state)
	return out, binary, config, err
}

func (s *Service) controlNginxService(w http.ResponseWriter, r *http.Request) {
	var in core.NginxControlRequest
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Valid() || r.URL.RawQuery != "" {
		respond(w, http.StatusBadRequest, map[string]string{"error": "无效的 Nginx 服务操作"})
		return
	}
	refuse := func(err error) {
		respond(w, http.StatusConflict, map[string]string{"code": "nginx_control_not_started", "error": err.Error(), "operation_id": in.ExpectedRevision})
	}
	unverified := func() {
		respond(w, http.StatusServiceUnavailable, map[string]string{"error": "Nginx 服务操作未确认，请核对当前状态"})
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(nginxcontrol.ServiceResponse)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		refuse(err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), nginxcontrol.ServicePreflight)
	defer cancel()
	unlock, err := s.lockWebMutationContext(ctx, true)
	if err != nil {
		refuse(err)
		return
	}
	defer unlock()
	configuration, err := s.lockWAFConfiguration()
	if err != nil {
		refuse(err)
		return
	}
	defer configuration.Close()
	before, binary, config, err := s.readNginxControlSnapshot(ctx)
	if err != nil {
		refuse(err)
		return
	}
	if before.revision != in.ExpectedRevision || (in.Action == "start") != before.state.stopped() {
		refuse(errors.New("Nginx 已变化或当前状态不支持此操作，请刷新"))
		return
	}
	if in.Action == "stop" {
		if independent, err := s.panelGatewayIndependent(); err != nil || !independent || s.gatewayProcessCheck(ctx) != nil {
			refuse(errors.New("停止网站入口前必须确认独立面板网关运行正常"))
			return
		}
	} else if _, err := s.checkNginxConfig(ctx); err != nil {
		refuse(fmt.Errorf("Nginx 配置校验失败：%w", err))
		return
	}
	latest, _, _, err := s.readNginxControlSnapshot(ctx)
	if err != nil || ctx.Err() != nil || latest.revision != in.ExpectedRevision {
		refuse(errors.New("Nginx 服务在操作前发生变化，请刷新"))
		return
	}
	handoff, done := context.WithTimeout(context.WithoutCancel(r.Context()), nginxcontrol.Restart)
	defer done()
	if _, err := s.Config.Run(handoff, "/usr/bin/systemctl", "--no-block", "--job-mode=fail", in.Action, nginxControlUnit); err != nil {
		unverified()
		return
	}
	after, err := s.awaitNginxControl(handoff, in.Action, binary, config, before)
	if err != nil {
		unverified()
		return
	}
	out := core.NginxControlResult{
		Action: in.Action, PreviousRevision: before.revision, Revision: after.revision,
		State: after.state.active, MainPID: after.state.pid,
	}
	if !out.ValidFor(in) {
		unverified()
		return
	}
	respond(w, http.StatusOK, out)
}

func (s *Service) awaitNginxControl(ctx context.Context, action, binary string, config []byte, before nginxControlSnapshot) (nginxControlSnapshot, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := s.readNginxControlState(ctx)
		if err != nil {
			return nginxControlSnapshot{}, err
		}
		if state.job == "" && state.changed != before.state.changed {
			if state.active == "failed" {
				return nginxControlSnapshot{}, errors.New("Nginx 服务操作失败")
			}
			wantStopped := action == "stop"
			if wantStopped && state.stopped() || !wantStopped && state.running() {
				currentBinary, binaryErr := s.nginxBinary()
				actual, readErr := readNginxMainConfig(s.Config.NginxConf)
				if binaryErr != nil || readErr != nil || currentBinary != binary || sha256.Sum256(config) != sha256.Sum256(actual) {
					return nginxControlSnapshot{}, errors.New("Nginx 服务操作期间程序或配置发生变化")
				}
				snapshot, err := s.nginxControlSnapshot(ctx, binary, actual, state)
				if err == nil && state.result == "success" && nginxControlWorkersVerified(ctx, wantStopped, before.generation, snapshot.generation) {
					return snapshot, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return nginxControlSnapshot{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func nginxControlWorkersVerified(ctx context.Context, stopping bool, before, after *wafReloadGeneration) bool {
	if !stopping {
		if before == nil {
			before = &wafReloadGeneration{}
		} else if before.Master.PID == after.Master.PID && before.Master.Start == after.Master.Start {
			return false
		}
		return nginxHasNewListeningWorker(ctx, before, after)
	}
	for _, old := range append([]wafReloadProcess{before.Master}, before.Workers...) {
		actual, err := readWAFReloadProcess(before.ProcRoot, old.PID)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || actual.Start == old.Start && actual.State != "Z" && actual.State != "X" {
			return false
		}
	}
	return ctx.Err() == nil
}
