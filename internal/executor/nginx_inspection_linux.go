//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/nginxcontrol"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Read only the configured main file, never caller-supplied paths or nginx -T
// (which would expose every included site's configuration).
func readNginxMainConfig(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("Nginx 主配置文件类型、归属或权限异常")
	}
	const limit = 256 * 1024
	if st.Size() > limit {
		return nil, errors.New("Nginx 主配置文件超过查看限制")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(b) > limit {
		return nil, errors.New("Nginx 主配置文件超过查看限制")
	}
	return b, err
}

func (s *Service) nginxRunningBinary(ctx context.Context, expected string) error {
	status, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "nginx", "--property=ActiveState,MainPID")
	if err != nil {
		return fmt.Errorf("无法核实 Nginx 服务状态: %w", err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(status), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || pid < 0 || fields["ActiveState"] == "" {
		return errors.New("Nginx 服务状态不完整")
	}
	if fields["ActiveState"] != "active" || pid < 2 {
		return fmt.Errorf("Nginx 服务未运行（%s）", fields["ActiveState"])
	}
	binary, err := os.Readlink(s.systemPath(fmt.Sprintf("/proc/%d/exe", pid)))
	if err != nil {
		return fmt.Errorf("无法核实 Nginx 主进程: %w", err)
	}
	if binary != expected {
		return errors.New("正在运行的 Nginx 与面板选择的版本不一致")
	}
	return ctx.Err()
}

// A full -t loads every site's native WAF rules. Keep the complete inspection
// bounded while allowing the same native validation budget as configuration
// writers; a shorter caller deadline still takes precedence.
const nginxInspectionTimeout = nginxcontrol.Inspection

func (s *Service) inspectNginx(ctx context.Context) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, nginxInspectionTimeout)
	defer cancel()
	unlock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		return nil, err
	}
	defer unlock.Close()
	pending, err := s.nginxInventorySelectionPending()
	if err != nil {
		return nil, err
	}
	if err = lockWebMutex(ctx, &s.mu); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	content, err := readNginxMainConfig(s.Config.NginxConf)
	if err != nil {
		return nil, err
	}
	binary, err := s.nginxBinary()
	if err != nil {
		return nil, err
	}
	selected, err := activeNginx()
	if err != nil {
		return nil, err
	}
	version, err := s.Config.Run(ctx, binary, "-v")
	if err != nil {
		return nil, fmt.Errorf("读取 Nginx 版本失败: %w", err)
	}
	status, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "nginx", "--property=ActiveState,MainPID")
	if err != nil {
		return nil, fmt.Errorf("读取 Nginx 服务状态失败: %w", err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(status), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			fields[key] = value
		}
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || pid < 0 || fields["ActiveState"] == "" {
		return nil, errors.New("Nginx 服务状态不完整")
	}
	runningBinary := ""
	if pid > 0 {
		runningBinary, err = os.Readlink(s.systemPath(fmt.Sprintf("/proc/%d/exe", pid)))
		if err != nil {
			return nil, fmt.Errorf("核对 Nginx 主进程失败，请刷新重试: %w", err)
		}
	}
	check, checkErr := s.validateNginxFile(ctx, binary, s.Config.NginxConf)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if checkErr != nil && strings.TrimSpace(check) == "" {
		check = checkErr.Error()
	}
	selectionState := "committed"
	if pending {
		selectionState = "pending"
	}
	out := map[string]any{
		"selection_state": selectionState,
		"selected_id":     selected, "binary": binary, "version": strings.TrimSpace(version),
		"service_state": fields["ActiveState"], "main_pid": pid, "running_binary": runningBinary,
		"selection_matches_process": pid > 0 && runningBinary == binary,
		"config_path":               s.Config.NginxConf, "config_content": string(content), "config_sha256": fmt.Sprintf("%x", sha256.Sum256(content)),
		"config_check_ok": checkErr == nil, "config_check_output": strings.TrimSpace(check), "checked_at": time.Now().UTC().Format(time.RFC3339),
	}
	if !pending && checkErr == nil && fields["ActiveState"] == "active" && runningBinary == binary {
		if generation, err := captureWAFReloadGeneration(ctx, s.systemPath("/proc"), binary, pid); err == nil {
			out["reload_revision"] = nginxReloadRevision(generation, content)
		}
	}
	if !pending {
		s.addNginxServiceActions(ctx, out, binary, content, checkErr == nil)
	}
	return out, nil
}

func (s *Service) nginxInspectionRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/runtimes/nginx/diagnostics", s.nginxDiagnostics)
	m.HandleFunc("POST /v1/runtimes/nginx/reload", s.reloadNginxService)
	m.HandleFunc("GET /v1/runtimes/nginx/tuning", s.readNginxTuning)
	m.HandleFunc("POST /v1/runtimes/nginx/tuning", s.applyNginxTuning)
	m.HandleFunc("POST /v1/runtimes/nginx/tuning/recover", s.recoverNginxTuningRequest)
	m.HandleFunc("POST /v1/runtimes/nginx/service", s.controlNginxService)

	m.HandleFunc("GET /v1/runtimes/nginx/inspection", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.inspectNginx(r.Context())
		if err != nil {
			respond(w, 503, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, out)
	})
}
