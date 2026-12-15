//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

const openLiteSpeedPendingRewrite = "openlitespeed-rewrite-pending.json"

type openLiteSpeedRewritePlan struct {
	operation string
	project   composeMetadata
	instance  composeHTTPContainer
	path      string
	server    string
	original  string
	candidate string
	report    core.OpenLiteSpeedRewriteResult
}

type openLiteSpeedRewriteJournal struct {
	ID           string `json:"id"`
	Project      string `json:"project"`
	Site         string `json:"site"`
	Path         string `json:"path"`
	ServerSHA256 string `json:"server_sha256"`
	Original     []byte `json:"original"`
	Candidate    []byte `json:"candidate"`
}

func prepareOpenLiteSpeedRewrite(ctx context.Context, id string, req core.OpenLiteSpeedRewriteRequest) (openLiteSpeedRewritePlan, error) {
	var plan openLiteSpeedRewritePlan
	err := withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, instance composeHTTPContainer) error {
		plan.project, plan.instance = project, instance
		var err error
		plan.server, err = readOpenLiteSpeedConfigFile(ctx, instance.ID, openLiteSpeedConfigRoot+"httpd_config.conf")
		if err != nil {
			return err
		}
		plan.path, err = openLiteSpeedIndependentRewritePath(ctx, instance.ID, plan.server, req.Site)
		if err != nil {
			return err
		}
		plan.original, err = readOpenLiteSpeedConfigFile(ctx, instance.ID, plan.path)
		if err != nil {
			return err
		}
		plan.report = core.OpenLiteSpeedRewriteResult{ProjectID: id, Site: req.Site, State: "preview"}
		if req.Parameter != nil {
			if plan.original != plan.server || plan.path != openLiteSpeedMainFile {
				return errors.New("主配置已变更，请重新读取")
			}
			plan.candidate, plan.report.PreviousValue, err = renderOpenLiteSpeedParameter(plan.original, *req.Parameter)
			plan.report.Parameter = req.Parameter
		} else if req.LogRolling != nil {
			root, err := openLiteSpeedLogRollingRoot(ctx, instance.ID, plan.server, req.Site, plan.path)
			if err != nil {
				return err
			}
			candidate, before, after, err := renderOpenLiteSpeedLogRolling(plan.original, root, *req.LogRolling)
			if err != nil {
				return err
			}
			plan.candidate = candidate
			plan.report.BeforeLogRolling, plan.report.AfterLogRolling = &before, &after
		} else if req.PHP != nil {
			if project.TemplateID != core.OpenLiteSpeed194PHP8337Template {
				return errors.New("当前项目没有符合条件的受管 LSAPI 运行环境")
			}
			var before, after core.OpenLiteSpeedPHPOverrides
			plan.candidate, before, after, err = renderOpenLiteSpeedPHPOverrides(plan.original, *req.PHP)
			plan.report.BeforePHP, plan.report.AfterPHP = &before, &after
		} else {
			plan.candidate, plan.report.Before, plan.report.After, err = renderOpenLiteSpeedRewrite(plan.original, req)
		}
		if err != nil {
			return err
		}
		plan.report.CurrentSHA256, plan.report.NextSHA256 = core.Hash(plan.original), core.Hash(plan.candidate)
		return nil
	})
	return plan, err
}

func writeOpenLiteSpeedRewriteJournal(root *os.Root, plan openLiteSpeedRewritePlan) error {
	staged := ".openlitespeed-rewrite-" + plan.operation + ".json"
	file, err := root.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(staged)
	journal := openLiteSpeedRewriteJournal{ID: plan.operation, Project: plan.project.ID, Site: plan.report.Site,
		Path: plan.path, ServerSHA256: core.Hash(plan.server), Original: []byte(plan.original), Candidate: []byte(plan.candidate)}
	err = json.NewEncoder(file).Encode(journal)
	err = errors.Join(err, file.Sync(), file.Close())
	if err != nil {
		return err
	}
	if _, err := root.Lstat(openLiteSpeedPendingRewrite); !errors.Is(err, os.ErrNotExist) {
		return errors.New("OpenLiteSpeed 有未结束的重写事务，请先核对保留记录")
	}
	if err := root.Rename(staged, openLiteSpeedPendingRewrite); err != nil {
		return err
	}
	return syncOpenLiteSpeedRoot(root)
}

func syncOpenLiteSpeedRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func closeOpenLiteSpeedRewriteJournal(root *os.Root, operation string, state string) error {
	name := "openlitespeed-rewrite-" + operation + "-" + state + ".json"
	if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.New("OpenLiteSpeed 原事务存在另一份终态记录")
	}
	if err := root.Rename(openLiteSpeedPendingRewrite, name); err != nil {
		return err
	}
	return syncOpenLiteSpeedRoot(root)
}

func openLiteSpeedCheckedRunning(ctx context.Context, id string) error {
	check, err := checkOpenLiteSpeedConfig(ctx, id)
	if err != nil {
		return err
	}
	if check.ExitCode == nil || *check.ExitCode > 1 || check.Errors != 0 {
		return errors.New("OpenLiteSpeed 原生配置检查发现错误")
	}
	return nil
}

func openLiteSpeedExec(ctx context.Context, id string, args ...string) (string, error) {
	command := append([]string{"--host", "unix:///run/docker.sock", "exec", id}, args...)
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", command...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	out := &boundedBuffer{max: 16 << 10}
	cmd.Stdout, cmd.WaitDelay = out, time.Second
	if err := cmd.Run(); err != nil || out.truncated {
		return "", errors.New("OpenLiteSpeed 容器原生命令未完成")
	}
	return out.String(), nil
}

const openLiteSpeedReadGeneration = `
set -eu
p=$(cat /tmp/lshttpd/lshttpd.pid 2>/dev/null || cat /run/openlitespeed.pid)
case "$p" in ''|*[!0-9]*) exit 1;; esac
test -r "/proc/$p/stat"
cat "/proc/$p/stat"
`

func openLiteSpeedGeneration(ctx context.Context, id string) (string, error) {
	line, err := openLiteSpeedExec(ctx, id, "/bin/sh", "-c", openLiteSpeedReadGeneration)
	end, start := strings.LastIndexByte(line, ')'), strings.IndexByte(line, '(')
	if err != nil || start < 2 || end <= start {
		return "", errors.New("无法读取 OpenLiteSpeed 主进程代次")
	}
	pid := strings.TrimSpace(line[:start])
	fields := strings.Fields(line[end+1:])
	if n, err := strconv.ParseUint(pid, 10, 31); err != nil || n == 0 || len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return "", errors.New("无法核对 OpenLiteSpeed 主进程代次")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", errors.New("无法核对 OpenLiteSpeed 主进程启动时间")
	}
	return pid + ":" + fields[19], nil
}

// A graceful restart can briefly leave a stale PID file. Retry only the
// observation, never the reload command itself.
func stableOpenLiteSpeedGeneration(ctx context.Context, previous string, interval time.Duration, read func(context.Context) (string, error)) (string, error) {
	var last string
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		if ctx.Err() != nil {
			return "", errors.New("未确认稳定的 OpenLiteSpeed 主进程代次")
		}
		current, err := read(ctx)
		if err != nil || current == previous {
			last = ""
		} else if current != "" && current == last {
			return current, nil
		} else {
			last = current
		}
		select {
		case <-ctx.Done():
			return "", errors.New("未确认稳定的 OpenLiteSpeed 主进程代次")
		case <-timer.C:
		}
	}
}
func reloadOpenLiteSpeedRewrite(ctx context.Context, plan openLiteSpeedRewritePlan) error {
	read := func(c context.Context) (string, error) { return openLiteSpeedGeneration(c, plan.instance.ID) }
	before, stop := context.WithTimeout(ctx, 4*time.Second)
	original, err := stableOpenLiteSpeedGeneration(before, "", 300*time.Millisecond, read)
	stop()
	if err != nil {
		return err
	}
	if _, err := openLiteSpeedExec(ctx, plan.instance.ID, "/usr/local/lsws/bin/lswsctrl", "reload"); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()
	for {
		after, err := stableOpenLiteSpeedGeneration(wait, original, 350*time.Millisecond, read)
		if err != nil {
			return err
		}
		if after != original {
			current, identityErr := inspectOpenLiteSpeedListeners(wait, plan.project)
			status := probeComposeHTTPListener(wait, plan.project.HostPort, false)
			if identityErr == nil && current.ID == plan.instance.ID && status.HTTPStatus != 0 && status.HTTPStatus < 500 {
				if check, err := read(wait); err == nil && check == after {
					return openLiteSpeedCheckPHPRefresh(wait, plan, "refresh")
				}
			}
		}
		select {
		case <-wait.Done():
			return errors.New("OpenLiteSpeed 未确认新进程代次和网站响应")
		case <-ticker.C:
		}
	}
}

func rollbackOpenLiteSpeedRewrite(volume *openLiteSpeedRewriteVolume, plan openLiteSpeedRewritePlan) error {
	ctx, cancel := context.WithTimeout(context.Background(), 23*time.Second)
	defer cancel()
	current, _, err := volume.read(volume.name)
	if err != nil {
		return err
	}
	if bytes.Equal(current, []byte(plan.candidate)) {
		if err := volume.replace([]byte(plan.candidate), []byte(plan.original)); err != nil {
			return err
		}
	} else if !bytes.Equal(current, []byte(plan.original)) {
		return errors.New("配置已由其他操作修改，已保留原备份")
	}
	if err := openLiteSpeedCheckedRunning(ctx, plan.project.ID); err != nil {
		return err
	}
	return reloadOpenLiteSpeedRewrite(ctx, plan)
}

func applyOpenLiteSpeedRewrite(ctx context.Context, id string, req core.OpenLiteSpeedRewriteRequest) (core.OpenLiteSpeedRewriteResult, error) {
	admission, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	locked, unlock, err := composeLockWithAdmission(ctx, admission)
	if err != nil {
		return core.OpenLiteSpeedRewriteResult{}, err
	}
	defer unlock()
	plan, err := prepareOpenLiteSpeedRewrite(locked, id, req)
	if err != nil {
		return plan.report, err
	}
	if plan.report.CurrentSHA256 != req.ExpectedSHA256 || plan.report.NextSHA256 != req.ExpectedCandidate {
		return plan.report, errors.New("OpenLiteSpeed 预览已过期，请重新读取并预览")
	}
	if plan.original == plan.candidate {
		plan.report.State = "unchanged"
		return plan.report, nil
	}
	if err = openLiteSpeedCheckedRunning(locked, id); err != nil {
		return plan.report, err
	}
	if err := openLiteSpeedCheckPHPRefresh(locked, plan, "check"); err != nil {
		return plan.report, err
	}
	d, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return plan.report, err
	}
	defer d.Close()
	if _, err := d.root.Lstat(openLiteSpeedPendingRewrite); !errors.Is(err, os.ErrNotExist) {
		return plan.report, errors.New("OpenLiteSpeed 有未结束的重写事务，请先恢复")
	}
	volume, err := openOpenLiteSpeedRewriteVolume(locked, plan.project, plan.instance, plan.path)
	if err != nil {
		return plan.report, err
	}
	defer volume.close()
	server, err := readOpenLiteSpeedConfigFile(locked, plan.instance.ID, openLiteSpeedConfigRoot+"httpd_config.conf")
	if err != nil || server != plan.server || !d.current() {
		return plan.report, errors.New("OpenLiteSpeed 主配置或项目目录已变化")
	}
	if path, err := openLiteSpeedIndependentRewritePath(locked, plan.instance.ID, server, req.Site); err != nil || path != plan.path {
		return plan.report, errors.New("OpenLiteSpeed 网站配置归属已变化")
	}
	plan.operation = core.ID()
	if err := writeOpenLiteSpeedRewriteJournal(d.root, plan); err != nil {
		return plan.report, err
	}
	// Once the durable intent is recorded, finish independently of browser
	// cancellation while still holding the original Docker mutation lease.
	finish, stop := context.WithTimeout(context.WithoutCancel(locked), 31*time.Second)
	defer stop()
	err = volume.replace([]byte(plan.original), []byte(plan.candidate))
	if err == nil {
		err = openLiteSpeedCheckedRunning(finish, id)
	}
	if err == nil {
		err = reloadOpenLiteSpeedRewrite(finish, plan)
	}
	if err != nil {
		if recovery := rollbackOpenLiteSpeedRewrite(volume, plan); recovery != nil {
			return plan.report, errors.Join(err, errors.New("原配置备份保留，自动回退无法核对"), recovery)
		}
		if closeErr := closeOpenLiteSpeedRewriteJournal(d.root, plan.operation, "restored"); closeErr != nil {
			return plan.report, errors.Join(err, closeErr)
		}
		return plan.report, errors.Join(errors.New("应用配置失败，已恢复并重载原配置"), err)
	}
	if err := closeOpenLiteSpeedRewriteJournal(d.root, plan.operation, "applied"); err != nil {
		return plan.report, err
	}
	plan.report.State = "applied"
	return plan.report, nil
}

func openLiteSpeedRewriteRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, action := r.PathValue("id"), r.PathValue("action")
	var req core.OpenLiteSpeedRewriteRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if !core.ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || !core.ValidOpenLiteSpeedRewriteRequest(action, req) {
		respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 重写请求无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 87*time.Second)
	defer cancel()
	var result core.OpenLiteSpeedRewriteResult
	var err error
	if action == "preview" {
		var plan openLiteSpeedRewritePlan
		plan, err = prepareOpenLiteSpeedRewrite(ctx, id, req)
		result = plan.report
	} else {
		result, err = dispatchOpenLiteSpeedRewriteWorker(ctx, openLiteSpeedRewriteWork{
			Project: id, Action: action, Request: req,
		})
	}
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, result)
}
