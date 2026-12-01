//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func runtimeRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/runtimes/jobs/{id}/log", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		content, path, err := runtimeInstallLog(r.Context(), id, r.URL.Query().Get("attempt"))
		if err != nil {
			respond(w, 503, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, map[string]string{"content": content, "path": path})
	})

	m.HandleFunc("GET /v1/runtimes/jobs/{id}/attempts", func(w http.ResponseWriter, r *http.Request) {
		rows, err := runtimeInstallHistory(r.Context(), r.PathValue("id"))
		if err != nil {
			respond(w, 503, map[string]string{"error": err.Error()})
			return
		}
		actual, err := readRuntimeInstallStatus(r.Context(), r.PathValue("id"), RunCommand)
		if err != nil {
			respond(w, 503, map[string]string{"error": err.Error()})
			return
		}
		if len(rows) == 0 || actual.AttemptID != rows[0].AttemptID {
			respond(w, 409, map[string]string{"error": "当前尝试正在交接，请重新读取原回执"})
			return
		}
		rows[0].State, rows[0].Error = actual.State, actual.Error
		respond(w, 200, rows)
	})

	m.HandleFunc("POST /v1/runtimes/install", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			JobID     string `json:"job_id"`
			AttemptID string `json:"attempt_id"`
			ReleaseID string `json:"release_id"`
			Retry     bool   `json:"retry"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		st, e := startInstallAttemptOperation(r.Context(), in.JobID, in.ReleaseID, "", in.AttemptID, in.Retry)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 202, st)
	})
	m.HandleFunc("GET /v1/runtimes/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !core.ValidID(id) {
			respond(w, 400, map[string]string{"error": "无效任务"})
			return
		}
		st, e := readRuntimeInstallStatus(r.Context(), id, RunCommand)
		if e != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(e, os.ErrNotExist) {
				status = http.StatusNotFound
			}
			respond(w, status, map[string]string{"error": "安装状态不可核实，未修改原记录: " + e.Error()})
			return
		}
		out := map[string]any{"job_id": st.JobID, "release_id": st.ReleaseID, "attempt_id": st.AttemptID, "state": st.State, "error": st.Error, "steps": st.Steps, "architecture": runtime.GOARCH}
		if attempt := r.URL.Query().Get("verify_php_attempt"); attempt != "" {
			release, known := runtimecatalog.Find(st.ReleaseID)
			if !core.ValidID(attempt) || attempt != st.AttemptID || !known ||
				release.Family != "php" || st.ExtensionID != "" || st.State != "succeeded" || st.Error != "" {
				respond(w, 409, map[string]string{"error": "原 PHP 安装尚无匹配的成功回执"})
				return
			}
			if _, err := verifyExistingNativeRuntime(r.Context(), release, ""); err != nil {
				respond(w, 503, map[string]string{"error": "原 PHP 安装二进制复核未通过"})
				return
			}
			latest, err := readRuntimeInstallStatus(r.Context(), id, RunCommand)
			if err != nil || latest.AttemptID != st.AttemptID || latest.ReleaseID != st.ReleaseID || latest.State != "succeeded" || latest.ExtensionID != "" || latest.Error != "" {
				respond(w, 409, map[string]string{"error": "PHP 安装回执在复核期间发生变化"})
				return
			}
			out["verified_installation"] = true
		}
		respond(w, 200, out)
	})
}

func runtimeInventory(ctx context.Context) ([]map[string]any, []string) {
	out := []map[string]any{}
	var unverifiedPHP []string
	for _, r := range runtimecatalog.All() {
		m, e := LoadRuntime(r.ID)
		if e != nil {
			if r.Family == "php" {
				// Check the fixed target without reading or executing an unverified program.
				if _, err := os.Lstat(r.Prefix()); err == nil {
					unverifiedPHP = append(unverifiedPHP, r.ID)
				}
			}
			continue
		}
		status := "installed"
		if e := verifyRuntimeVersion(ctx, r); e != nil {
			status = "needs_attention"
		}
		item := map[string]any{"id": r.ID, "family": r.Family, "version": r.Version, "source": r.Source, "source_url": r.URL, "sha256": r.SHA256, "binary": r.CLI(), "status": status, "architecture": m.Architecture, "extensions": m.Extensions, "installed_at": m.InstalledAt}
		if r.Family == "php" {
			item["fpm_binary"] = r.FPM()
		}
		out = append(out, item)
	}
	return out, unverifiedPHP
}

func verifyRuntimeVersion(ctx context.Context, r runtimecatalog.Release) error {
	if _, e := LoadRuntime(r.ID); e != nil {
		return e
	}
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	args := []string{"-r", "echo PHP_VERSION;"}
	if r.Family == "nginx" {
		args = []string{"-V"}
	}
	if r.Family == "apache" {
		args = []string{"-v"}
	}
	if r.Family == "mysql" {
		args = []string{"--no-defaults", "--version"}
	}
	if r.Family == "mariadb" {
		args = []string{"--no-defaults", "--version"}
	}
	if r.Family == "docker" {
		args = []string{"version", "--format", "{{.Server.Version}}"}
	}
	if r.Family == "redis" {
		args = []string{"--version"}
	}
	if r.Family == "node" {
		args = []string{"--version"}
	}
	cmd := exec.CommandContext(c, r.CLI(), args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	if r.Family == "mysql" {
		cmd.Env = mysqlEnv(r)
	}
	out := &boundedBuffer{max: 32768}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = time.Second
	if e := cmd.Run(); e != nil {
		return e
	}
	version := strings.TrimSpace(out.String())
	if (r.Family == "php" && version != r.Version) || (r.Family == "nginx" && !nginxVersionAndFlagsMatch(version, r.Version, nginxConfigureFlags(r))) || (r.Family == "apache" && !strings.Contains(version, "Apache/"+r.Version)) || (r.Family == "mysql" && !runtimeVersionOutputMatches(r, version)) || (r.Family == "mariadb" && !strings.Contains(version, r.Version)) || (r.Family == "docker" && !runtimeVersionOutputMatches(r, version)) || (r.Family == "redis" && !strings.Contains(version, "v="+r.Version)) || (r.Family == "node" && version != "v"+r.Version) {
		return errors.New("实际程序版本与精确版本目录不匹配")
	}
	return nil
}

func verifyRuntimeProgramVersion(ctx context.Context, r runtimecatalog.Release, binary string) error {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Preserve the original default-configuration probe: bypassing php.ini
	// would hide configuration/extension errors from inventory health status.
	args := []string{"-r", "echo PHP_VERSION;"}
	if r.Family == "nginx" {
		args = []string{"-v"}
	}
	if r.Family == "apache" {
		args = []string{"-v"}
	}
	if r.Family == "mysql" {
		args = []string{"--no-defaults", "--version"}
	}
	if r.Family == "mariadb" {
		args = []string{"--no-defaults", "--version"}
	}
	if r.Family == "docker" {
		args = []string{"version", "--format", "{{.Server.Version}}"}
	}
	if r.Family == "redis" {
		args = []string{"--version"}
	}
	if r.Family == "node" {
		args = []string{"--version"}
	}
	cmd := exec.CommandContext(c, binary, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	if r.Family == "mysql" {
		cmd.Env = mysqlEnv(r)
	}
	out := &boundedBuffer{max: 32768}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = time.Second
	if e := cmd.Run(); e != nil {
		return e
	}
	if out.truncated || !runtimeVersionOutputMatches(r, out.String()) {
		return errors.New("实际程序版本与精确版本目录不匹配")
	}
	return nil
}
