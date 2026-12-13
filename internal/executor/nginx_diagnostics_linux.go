//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"
)

func (s *Service) nginxDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" && r.URL.RawQuery != "metrics=1" {
		respond(w, 400, map[string]string{"error": "无效的 Nginx 诊断选项"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	metrics := map[string]uint64{}
	out := map[string]any{"metrics": metrics, "checked_at": time.Now().UTC().Format(time.RFC3339Nano)}
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "nginx.service", "--property=TasksCurrent,MemoryCurrent,CPUUsageNSec,InvocationID")
	if err != nil {
		out["metrics_error"] = "无法读取 Nginx 服务的 systemd 资源计数"
	} else {
		names := map[string]string{"TasksCurrent": "tasks", "MemoryCurrent": "memory_bytes", "CPUUsageNSec": "cpu_nanoseconds"}
		for _, line := range strings.Split(raw, "\n") {
			name, value, found := strings.Cut(line, "=")
			if found && name == "InvocationID" && core.ValidID(value) && value != strings.Repeat("0", 32) {
				out["sample_generation"] = value
			}
			if key := names[name]; found && key != "" {
				if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64); err == nil && n != ^uint64(0) {
					metrics[key] = n
				}
			}
		}
	}
	if r.URL.RawQuery == "metrics=1" {
		if counters := s.nginxConnections(ctx); counters != nil {
			out["connections"] = counters
		}
		out["log_restricted"] = true
		respond(w, 200, out)
		return
	}
	log, err := s.Config.Run(ctx, "/usr/bin/journalctl", "--unit=nginx.service", "--priority=warning", "--lines=200", "--no-pager", "--quiet", "--output=short-iso")
	if err != nil {
		out["log_error"] = "无法读取 Nginx 服务的系统日志"
	} else {
		const maxLogBytes = 32 * 1024 // Matches RunCommand's bounded capture.
		if len(log) >= maxLogBytes {
			log = log[:maxLogBytes]
			if last := strings.LastIndexByte(log, '\n'); last >= 0 {
				log = log[:last]
			}
			out["log_truncated"] = true
		}
		out["journal"] = strings.TrimSpace(log)
	}
	const errorLogPath = "/var/log/nginx/error.log"
	out["error_log_path"] = errorLogPath
	logText, truncated, err := readNginxErrorLog(s.systemPath("/var/log/nginx"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		out["error_log_missing"] = true
	case err != nil:
		out["error_log_error"] = "无法读取标准 Nginx 错误日志，文件类型或权限可能已变化"
	default:
		out["error_log"] = logText
		out["error_log_truncated"] = truncated
	}
	respond(w, 200, out)
}

func readNginxErrorLog(directory string) (string, bool, error) {
	dir, err := syscall.Open(directory, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", false, err
	}
	defer syscall.Close(dir)
	var dirInfo syscall.Stat_t
	if err := syscall.Fstat(dir, &dirInfo); err != nil {
		return "", false, err
	}
	if dirInfo.Uid != uint32(os.Geteuid()) || dirInfo.Mode&0022 != 0 {
		return "", false, errors.New("untrusted nginx log directory")
	}
	fd, err := syscall.Openat(dir, "error.log", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", false, err
	}
	file := os.NewFile(uintptr(fd), "nginx error log")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || stat.Nlink != 1 {
		return "", false, errors.New("untrusted nginx error log")
	}
	if stat.Uid != uint32(os.Geteuid()) {
		worker, err := user.Lookup("www-data")
		if err != nil || worker.Uid != strconv.FormatUint(uint64(stat.Uid), 10) {
			return "", false, errors.New("unexpected nginx error log owner")
		}
	}
	const maxBytes = 32 * 1024
	offset := max(0, info.Size()-maxBytes)
	raw := make([]byte, info.Size()-offset)
	n, err := file.ReadAt(raw, offset)
	if err != nil && err != io.EOF {
		return "", false, err
	}
	text := string(raw[:n])
	if offset > 0 {
		_, text, _ = strings.Cut(text, "\n")
	}
	return strings.TrimSpace(text), offset > 0, nil
}
