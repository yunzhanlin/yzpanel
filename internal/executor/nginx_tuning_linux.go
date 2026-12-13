//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/nginxcontrol"
)

var errNginxTuningPending = errors.New("Nginx 性能配置有待恢复，暂不修改共享 Web 配置")

func (s *Service) nginxTuningTransactionService() *Service {
	return &Service{Config: s.Config, fileTransactionApplication: "nginx-tuning"}
}

func (s *Service) nginxTuningPendingGuard() error {
	if _, err := os.Lstat(s.nginxTuningTransactionService().wafPendingPath()); !errors.Is(err, os.ErrNotExist) {
		return errNginxTuningPending
	}
	return nil
}

func (s *Service) nginxTuningTransactionContract(tx wafTransaction) error {
	if tx.Format != 2 || len(tx.Changes) != 1 {
		return errors.New("Nginx 性能配置恢复记录不完整")
	}
	change := tx.Changes[0]
	if change.Path != s.Config.NginxConf || !change.OldExists || !change.NextExists ||
		change.OldOwner == nil || change.NextOwner == nil || *change.OldOwner != *change.NextOwner ||
		change.OldMode != change.NextMode || len(change.OldData) > 256<<10 || len(change.NextData) > 256<<10 {
		return errors.New("Nginx 性能配置恢复记录文件不符")
	}
	old, e1 := nginxWorkerSettingsFromConfig(change.OldData)
	next, e2 := nginxWorkerSettingsFromConfig(change.NextData)
	if e1 != nil || e2 != nil || old.NginxWorkerSettings == next.NginxWorkerSettings {
		return errors.New("Nginx 性能配置恢复记录参数不符")
	}
	generated, err := old.render(change.OldData, next.NginxWorkerSettings)
	if err != nil || !bytes.Equal(generated, change.NextData) {
		return errors.New("Nginx 性能配置恢复记录包含无关改动")
	}
	return nil
}

func nginxTuningStatus(ctx context.Context, data []byte, generation *wafReloadGeneration) (core.NginxTuningStatus, error) {
	settings, err := nginxWorkerSettingsFromConfig(data)
	if err != nil {
		return core.NginxTuningStatus{}, err
	}
	listening := 0
	for _, worker := range generation.Workers {
		open, err := wafReloadWorkerSockets(ctx, generation.ProcRoot, generation.Binary, worker)
		if err != nil {
			if retired, observed := generation.workerSocketReadError(worker, err); retired && observed == nil {
				continue
			}
			return core.NginxTuningStatus{}, err
		}
		for inode := range open {
			if generation.Listeners[inode] {
				listening++
				break
			}
		}
	}
	if listening == 0 {
		return core.NginxTuningStatus{}, errors.New("Nginx 未确认有可用的监听工作进程")
	}
	locked, removable := settings.limits()
	return core.NginxTuningStatus{Locked: locked, Removable: removable,
		Revision: nginxReloadRevision(generation, data), Settings: settings.NginxWorkerSettings,
		ListeningWorkers: listening,
	}, nil
}

func (s *Service) readNginxTuning(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "Nginx 性能配置选项无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	lock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		respond(w, 409, map[string]string{"error": "Nginx 正忙，请刷新后核对"})
		return
	}
	defer lock.Close()
	if s.nginxTuningPendingGuard() != nil {
		respond(w, 200, core.NginxTuningStatus{RecoveryPending: true})
		return
	}
	_, data, generation, err := s.prepareNginxServiceReload(ctx)
	if err != nil {
		respond(w, 409, map[string]string{"error": "Nginx 当前运行状态无法核对"})
		return
	}
	out, err := nginxTuningStatus(ctx, data, generation)
	if err != nil {
		respond(w, 409, map[string]string{"error": err.Error()})
		return
	}
	respond(w, 200, out)
}

func (s *Service) validateNginxTuningCandidate(ctx context.Context, binary string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(s.Config.NginxConf), ".panel-nginx-performance-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	output, err := s.validateNginxFile(ctx, binary, file.Name())
	if err != nil || strings.Contains(output, "exceed open file resource limit") {
		return errors.New("Nginx 候选配置未通过原生校验，或超过可用文件描述符限制")
	}
	return nil
}

func (s *Service) applyNginxTuning(w http.ResponseWriter, r *http.Request) {
	var in core.NginxTuningRequest
	if !readJSON(w, r, &in) {
		return
	}
	if r.URL.RawQuery != "" || !in.Valid() {
		respond(w, 400, map[string]string{"error": "Nginx 工作进程或连接数无效"})
		return
	}
	refuse := func(detail string) {
		respond(w, 409, map[string]string{"code": "nginx_tuning_not_started", "error": detail})
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
	ctx, cancel := context.WithTimeout(r.Context(), nginxcontrol.ServicePreflight)
	defer cancel()
	unlock, err := s.lockWebMutationContext(ctx, true)
	if err != nil {
		refuse(err.Error())
		return
	}
	defer unlock()
	transaction := s.nginxTuningTransactionService()
	lock, err := transaction.lockWAFConfiguration()
	if err != nil {
		refuse(err.Error())
		return
	}
	defer lock.Close()
	binary, config, before, err := s.prepareNginxServiceReload(ctx)
	if err != nil || nginxReloadRevision(before, config) != in.ExpectedRevision {
		refuse("Nginx 配置或工作进程已变化，请刷新后核对")
		return
	}
	settings, err := nginxWorkerSettingsFromConfig(config)
	if !in.EditStatus && settings.StatusSocket != in.Settings.StatusSocket {
		refuse("请刷新页面后再修改连接采集设置")
		return
	}
	if !in.EditHTTP && settings.HTTP != in.Settings.HTTP {
		refuse("旧版页面不能覆盖 HTTP 参数，请刷新后再保存")
		return
	}
	if err != nil || settings.NginxWorkerSettings == in.Settings {
		refuse("没有可确认的 Nginx 参数变更")
		return
	}
	original, err := transaction.stableNginxConfigurationBackup(s.Config.NginxConf)
	if err != nil || !original.existed || !bytes.Equal(original.data, config) {
		refuse("无法备份原 Nginx 主配置")
		return
	}
	data, err := settings.render(config, in.Settings)
	if err == nil && in.Settings.StatusSocket && !settings.StatusSocket && !s.prepareStatusSocket() {
		refuse("连接采集目录不可用或套接字已占用")
		return
	}
	if err != nil || s.validateNginxTuningCandidate(ctx, binary, data) != nil {
		refuse("Nginx 候选配置未通过原生校验或超过可用文件描述符限制")
		return
	}
	observedBinary, observedConfig, observed, err := s.prepareNginxServiceReload(ctx)
	if err != nil || ctx.Err() != nil || observedBinary != binary || nginxReloadRevision(observed, observedConfig) != in.ExpectedRevision {
		refuse("Nginx 状态在校验期间变化，请刷新后核对")
		return
	}
	change := wafConfigChange{Path: original.path, OldExists: true, OldMode: original.mode, OldData: config, OldOwner: original.owner,
		NextExists: true, NextMode: original.mode, NextData: data, NextOwner: original.owner}
	tx, err := transaction.startWAFTransaction([]wafConfigChange{change})
	if err != nil {
		respond(w, 503, map[string]string{"error": "Nginx 性能配置备份结果待核对"})
		return
	}
	handoff, stop := context.WithTimeout(context.WithoutCancel(r.Context()), 35*time.Second)
	defer stop()
	fail := func() {
		recovery, done := context.WithTimeout(context.WithoutCancel(r.Context()), 65*time.Second)
		defer done()
		if err := transaction.reconcileNginxTuning(recovery, true); err != nil {
			respond(w, 503, map[string]string{"error": "Nginx 性能配置结果待恢复，原配置已备份"})
			return
		}
		respond(w, 409, map[string]string{"code": "nginx_tuning_rolled_back", "error": "Nginx 性能配置应用失败，已恢复原配置"})
	}
	if match, err := transaction.wafCurrentMatches(change, false); err != nil || !match {
		fail()
		return
	}
	if wafApplyChange(change, true) != nil {
		fail()
		return
	}
	after, err := s.reloadNginxTuningGeneration(handoff, before)
	if err != nil {
		fail()
		return
	}
	if in.Settings.StatusSocket && s.nginxConnections(handoff) == nil {
		fail()
		return
	}
	out, err := nginxTuningStatus(handoff, data, after)
	requestedWorkers, countWasExplicit := strconv.Atoi(in.Settings.Processes)
	if err != nil || out.Settings != in.Settings || countWasExplicit == nil && out.ListeningWorkers != requestedWorkers {
		fail()
		return
	}
	if match, err := transaction.wafCurrentMatches(change, true); err != nil || !match {
		fail()
		return
	}
	tx.State = "committed"
	if err = transaction.finishWAFTransaction(tx); err != nil {
		respond(w, 503, map[string]string{"error": "Nginx 新工作进程已观察到，备份归档待核对"})
		return
	}
	respond(w, 200, core.NginxTuningResult{PreviousRevision: in.ExpectedRevision, BackupID: tx.ID, Status: out})
}

func (s *Service) reloadNginxTuningGeneration(ctx context.Context, before *wafReloadGeneration) (*wafReloadGeneration, error) {
	_, dispatch := s.Config.Run(ctx, "/usr/bin/systemctl", "reload", "nginx")
	if err := waitWAFReloadGeneration(ctx, before); err != nil || dispatch != nil {
		return nil, errors.New("Nginx 重载结果无法核对")
	}
	after, err := captureWAFReloadGeneration(ctx, before.ProcRoot, before.Binary, before.Master.PID)
	if err != nil || before.Master.Start != after.Master.Start || !nginxHasNewListeningWorker(ctx, before, after) {
		return nil, errors.New("Nginx 新监听工作进程未确认")
	}
	return after, nil
}

func (s *Service) reconcileNginxTuning(ctx context.Context, activeAllowed bool) error {
	if _, err := s.recoverWAFTransaction(); err != nil {
		return err
	}
	tx, err := s.readWAFTransaction()
	if err != nil {
		return err
	}
	binary, err := s.nginxBinary()
	if err != nil {
		return err
	}
	if _, err = s.validateNginxFile(ctx, binary, s.Config.NginxConf); err != nil {
		return err
	}
	if activeAllowed {
		state, err := readNginxRestartState(ctx, s.Config.Run)
		if err != nil {
			return err
		}
		switch {
		case state.active == "active" && state.pid > 1 && state.sub == "running" && state.job == "":
			generation, err := captureWAFReloadGeneration(ctx, s.systemPath("/proc"), binary, state.pid)
			if err != nil {
				return err
			}
			if _, err = s.reloadNginxTuningGeneration(ctx, generation); err != nil {
				return err
			}
		case state.active == "inactive" || state.active == "failed":
			if state.job != "" || state.pid != 0 {
				return errors.New("Nginx 停止状态尚未核对")
			}
		default:
			return errors.New("Nginx 服务正在变更，保留原恢复证据")
		}
	}
	return s.finishWAFTransaction(tx)
}

func (s *Service) recoverNginxTuningAtStartup() error {
	if s.nginxTuningPendingGuard() == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), nginxcontrol.BootRecovery)
	defer cancel()
	shared, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		return err
	}
	defer shared.Close()
	return s.recoverNginxTuning(ctx, false)
}

func (s *Service) recoverNginxTuning(ctx context.Context, live bool) error {
	transaction := s.nginxTuningTransactionService()
	configuration, err := transaction.lockWAFConfiguration()
	if err != nil {
		return err
	}
	defer configuration.Close()
	if err = s.nginxServiceNoPendingConfiguration(); err != nil {
		return err
	}
	if s.nginxTuningPendingGuard() == nil {
		return nil
	}
	return transaction.reconcileNginxTuning(ctx, live)
}

func (s *Service) recoverNginxTuningRequest(w http.ResponseWriter, r *http.Request) {
	var in core.NginxTuningRecovery
	if !readJSON(w, r, &in) {
		return
	}
	if r.URL.RawQuery != "" || !in.Confirm {
		respond(w, 400, map[string]string{"error": "需要确认恢复原性能配置"})
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(100 * time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	unlock, err := s.lockWebMutationAdmission(ctx, true, true)
	if err != nil {
		respond(w, 409, map[string]string{"error": err.Error()})
		return
	}
	defer unlock()
	if err = s.nginxSwitchPendingGuard(); err != nil {
		respond(w, 409, map[string]string{"error": err.Error()})
		return
	}
	recovery, stop := context.WithTimeout(context.WithoutCancel(r.Context()), 80*time.Second)
	defer stop()
	if err = s.recoverNginxTuning(recovery, true); err != nil {
		respond(w, 409, map[string]string{"error": "Nginx 原性能配置恢复待核对，备份和证据保留"})
		return
	}
	respond(w, 200, map[string]bool{"recovered": true})
}
