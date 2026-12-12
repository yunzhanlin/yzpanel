//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"time"

	"local/panel/internal/core"
)

func nginxReloadRevision(g *wafReloadGeneration, mainConfig []byte) string {
	workers := make([]string, 0, len(g.Workers))
	for _, worker := range g.Workers {
		workers = append(workers, fmt.Sprintf("%d:%d", worker.PID, worker.Start))
	}
	sort.Strings(workers)
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%d:%d\n%x\n", g.Binary, g.Master.PID, g.Master.Start, sha256.Sum256(mainConfig))
	for _, worker := range workers {
		fmt.Fprintln(h, worker)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func nginxHasNewListeningWorker(ctx context.Context, before, after *wafReloadGeneration) bool {
	prior := make(map[int]uint64, len(before.Workers))
	for _, worker := range before.Workers {
		prior[worker.PID] = worker.Start
	}
	for _, worker := range after.Workers {
		if prior[worker.PID] == worker.Start {
			continue
		}
		open, err := wafReloadWorkerSockets(ctx, after.ProcRoot, after.Binary, worker)
		if err != nil {
			continue
		}
		current, err := readWAFReloadProcess(after.ProcRoot, worker.PID)
		if err != nil || current.Parent != worker.Parent || current.Start != worker.Start || current.State == "Z" || current.State == "X" {
			continue
		}
		for inode := range open {
			if after.Listeners[inode] {
				return ctx.Err() == nil
			}
		}
	}
	return false
}

func (s *Service) nginxServiceNoPendingConfiguration() error {
	for _, path := range []string{s.wafPendingPath(), s.loadBalancePendingPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("有待恢复的 Web 配置，请先核对原任务")
		}
	}
	return nil
}

func (s *Service) prepareNginxServiceReload(ctx context.Context) (string, []byte, *wafReloadGeneration, error) {
	if err := s.nginxServiceNoPendingConfiguration(); err != nil {
		return "", nil, nil, err
	}
	state, err := readNginxRestartState(ctx, s.Config.Run)
	if err != nil {
		return "", nil, nil, err
	}
	if state.active != "active" || state.sub != "running" || state.job != "" || state.pid < 2 {
		return "", nil, nil, errors.New("Nginx 正在执行其他操作或尚未运行")
	}
	binary, err := s.nginxBinary()
	if err != nil {
		return "", nil, nil, err
	}
	config, err := readNginxMainConfig(s.Config.NginxConf)
	if err != nil {
		return "", nil, nil, err
	}
	generation, err := captureWAFReloadGeneration(ctx, s.systemPath("/proc"), binary, state.pid)
	return binary, config, generation, err
}

func (s *Service) reloadNginxService(w http.ResponseWriter, r *http.Request) {
	var in core.NginxReloadRequest
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Valid() || r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "重载请求缺少有效的配置与工作进程修订"})
		return
	}
	respondRefused := func(err error) {
		respond(w, 409, map[string]string{"code": "nginx_reload_not_started", "error": err.Error(), "operation_id": in.ExpectedRevision})
	}

	// Leave time to observe a submitted reload even if the client disconnects.
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	unlock, err := s.lockWebMutationContext(ctx, true)
	if err != nil {
		respondRefused(err)
		return
	}
	defer unlock()
	configuration, err := s.lockWAFConfiguration()
	if err != nil {
		respondRefused(err)
		return
	}
	defer configuration.Close()
	binary, config, before, err := s.prepareNginxServiceReload(ctx)
	if err != nil {
		respondRefused(err)
		return
	}
	if nginxReloadRevision(before, config) != in.ExpectedRevision {
		respondRefused(errors.New("Nginx 配置或工作进程已变化，请刷新后核对"))
		return
	}
	if _, err := s.checkNginxConfig(ctx); err != nil {
		respondRefused(fmt.Errorf("Nginx 配置校验失败：%w", err))
		return
	}
	currentBinary, currentConfig, current, err := s.prepareNginxServiceReload(ctx)
	if err != nil || ctx.Err() != nil || currentBinary != binary || nginxReloadRevision(current, currentConfig) != in.ExpectedRevision {
		respondRefused(errors.New("Nginx 状态在校验期间变化，请刷新后核对"))
		return
	}

	handoff, done := context.WithTimeout(context.WithoutCancel(r.Context()), 33*time.Second)
	defer done()
	_, dispatchErr := s.Config.Run(handoff, "/usr/bin/systemctl", "reload", "nginx")
	if err := waitWAFReloadGeneration(handoff, before); err != nil || dispatchErr != nil {
		respond(w, 503, map[string]string{"error": "Nginx 重载结果未确认"})
		return
	}
	afterBinary, updated, after, err := s.prepareNginxServiceReload(handoff)
	if err != nil || afterBinary != binary || after.Master.Start != before.Master.Start || after.Master.PID != before.Master.PID {
		respond(w, 503, map[string]string{"error": "Nginx 重载后的主进程未确认"})
		return
	}
	result := core.NginxReloadResult{
		PreviousRevision: in.ExpectedRevision,
		Revision:         nginxReloadRevision(after, updated),
		MainPID:          after.Master.PID,
	}
	if !result.ValidFor(in) || sha256.Sum256(updated) != sha256.Sum256(config) || !nginxHasNewListeningWorker(handoff, before, after) {
		respond(w, 503, map[string]string{"error": "Nginx 未确认新工作进程加载已校验的配置"})
		return
	}
	respond(w, 200, result)
}
