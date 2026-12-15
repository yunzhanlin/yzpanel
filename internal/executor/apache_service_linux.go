package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

func (s *Service) apacheServiceSnapshot(ctx context.Context) (core.ApacheServiceReceipt, error) {
	var out core.ApacheServiceReceipt
	release, err := apacheRelease()
	if err != nil {
		return out, err
	}
	config, err := apacheWAFReadStableFile(s.Config.ApacheSiteConfig, 2<<20)
	if err != nil {
		return out, err
	}
	if _, _, err = apacheMonitorConfig(config); err != nil {
		return out, err
	}
	state, running, err := s.apacheRunningRelease(ctx)
	if err != nil || state == "active" && running != release.ID {
		return out, errors.New("Apache 配置与主进程身份不一致")
	}
	identity, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "panel-apache", "--property=MainPID,ActiveState,StateChangeTimestampMonotonic")
	if err != nil {
		return out, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(identity, "\n") {
		k, v, _ := strings.Cut(line, "=")
		fields[k] = v
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || fields["ActiveState"] != state || fields["StateChangeTimestampMonotonic"] == "" || state == "active" && pid <= 1 || state != "active" && pid != 0 {
		return out, errors.New("Apache 服务状态正在变化")
	}
	out.Tuning, out.Customized, _, err = apacheTuningRead(string(config))
	if err != nil {
		return out, err
	}
	out.PID = pid
	out.State = state
	out.Release = release.ID
	out.Revision = core.Hash(identity + "\n" + release.ID + "\n" + core.Hash(string(config)))
	return out, nil
}

func apacheServiceAllowed(state, action string) bool {
	switch action {
	case "check":
		return state == "active" || state == "inactive" || state == "failed"
	case "start":
		return state == "inactive" || state == "failed"
	case "tune", "reset-tuning", "stop", "reload", "restart":
		return state == "active"
	}
	return false
}

func (s *Service) changeApacheService(ctx context.Context, req core.ApacheServiceRequest) (core.ApacheServiceReceipt, error) {
	var out core.ApacheServiceReceipt
	if !req.Valid() || os.Geteuid() != 0 || s.Config.SystemRoot != "/" || s.Config.ApacheSiteConfig != "/etc/panel/apache/httpd.conf" || s.Config.SitesDir != "/srv/panel/sites" {
		return out, errors.New("Apache 服务操作要求受管主机")
	}
	if !s.mu.TryLock() {
		return out, errors.New("服务任务进行中，请稍后刷新")
	}
	defer s.mu.Unlock()
	unlock, e := s.lockRuntimeUse()
	if e != nil {
		return out, e
	}
	defer unlock()
	txs := s.apacheWAFTransactionService()
	lock, e := txs.lockWAFConfiguration()
	if e != nil {
		return out, e
	}
	defer func() {
		if lock != nil {
			_ = lock.Close()
		}
	}()
	if e = s.apacheNativeBodyNoPending(); e != nil {
		return out, e
	}
	if e = txs.recoverApacheWAFBeforeMutation(ctx); e != nil {
		return out, e
	}
	before, e := s.apacheServiceSnapshot(ctx)
	if e != nil {
		return out, e
	}
	if req.Revision != before.Revision || !apacheServiceAllowed(before.State, req.Action) {
		return out, errors.New("服务或配置已变化，请刷新核对")
	}
	release, e := apacheRelease()
	if e != nil || release.ID != before.Release {
		return out, errors.New("Apache 版本发生变化")
	}
	if _, e = LoadRuntime(release.ID); e != nil {
		return out, errors.New("Apache 运行程序完整性未通过")
	}
	if _, e = s.Config.Run(ctx, release.CLI(), "-t", "-f", s.Config.ApacheSiteConfig); e != nil {
		return out, errors.New("Apache 配置校验未通过，未执行服务操作")
	}
	verified, e := s.apacheServiceSnapshot(ctx)
	if e != nil || verified != before {
		return out, errors.New("校验期间 Apache 状态发生变化")
	}
	if req.Action == "check" {
		verified.Action = "check"
		return verified, nil
	}
	source, e := apacheWAFReadStableFile(s.Config.ApacheSiteConfig, 2<<20)
	if e != nil {
		return out, e
	}
	if req.Action == "tune" || req.Action == "reset-tuning" {
		return s.applyApacheTuning(ctx, req, before, string(source), release.CLI())
	}
	var workers map[string]bool
	if req.Action == "reload" {
		workers = apacheServiceChildren(before.PID, release.CLI())
		if len(workers) == 0 {
			return out, errors.New("未取得重载前 Apache 工作进程")
		}
	}
	// ExecStartPre verifies committed policy under the same WAF lock. Hold
	// the runtime lease and service mutex, then recheck configuration after start.
	start := req.Action == "start" || req.Action == "restart"
	if start {
		if e = lock.Close(); e != nil {
			return out, e
		}
		lock = nil
	}
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", req.Action, "panel-apache"); e != nil {
		return out, errors.New("Apache 服务操作未确认，请刷新核对")
	}
	if req.Action != "stop" {
		if _, _, e = waitApacheRuntimeExecutable(ctx, release.ID, s.apacheRunningRelease); e != nil {
			return out, e
		}
		deadline, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		for {
			changed := workers == nil
			if !changed {
				for child := range apacheServiceChildren(before.PID, release.CLI()) {
					if !workers[child] {
						changed = true
						break
					}
				}
			}
			probe := probeComposeHTTPListener(deadline, 19080, false)
			if changed && probe.HTTPStatus > 0 && probe.HTTPStatus < 500 {
				break
			}
			select {
			case <-deadline.Done():
				return out, errors.New("Apache 已执行操作，回环 HTTP 响应未确认")
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	if start {
		lock, e = txs.lockWAFConfiguration()
		if e != nil {
			return out, e
		}
		if e = s.apacheNativeBodyNoPending(); e != nil {
			return out, e
		}
	}
	current, e := apacheWAFReadStableFile(s.Config.ApacheSiteConfig, 2<<20)
	if e != nil || string(current) != string(source) {
		return out, errors.New("服务操作期间配置已变化，请重新核对")
	}
	out, e = s.apacheServiceSnapshot(ctx)
	if e != nil || out.Release != before.Release || req.Action == "stop" && out.State != "inactive" || req.Action != "stop" && out.State != "active" || req.Action == "restart" && out.PID == before.PID {
		return out, errors.New("未能核对 Apache 服务操作结果，请刷新")
	}
	out.Action = req.Action
	return out, nil
}

func (s *Service) apacheServiceControl(w http.ResponseWriter, r *http.Request) {
	var result core.ApacheServiceReceipt
	var err error
	if r.Method == http.MethodGet {
		result, err = s.apacheServiceSnapshot(r.Context())
	} else {
		var in core.ApacheServiceRequest
		if !readJSON(w, r, &in) {
			return
		}
		result, err = s.changeApacheService(r.Context(), in)
	}
	if err != nil {
		respond(w, 409, map[string]string{"error": err.Error()})
		return
	}
	respond(w, 200, result)
}

func apacheServiceChildren(pid int, binary string) map[string]bool {
	parent := strconv.Itoa(pid)
	children := map[string]bool{}
	data, e := os.ReadFile("/proc/" + parent + "/task/" + parent + "/children")
	if e != nil {
		return children
	}
	for _, id := range strings.Fields(string(data)) {
		if n, err := strconv.Atoi(id); err != nil || n <= 1 {
			continue
		}
		path, err := os.Readlink("/proc/" + id + "/exe")
		if err == nil && path == binary {
			children[id] = true
		}
	}
	return children
}
