//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"local/panel/internal/core"
)

type openLiteSpeedRewriteWork struct {
	Project string                           `json:"project"`
	Action  string                           `json:"action"`
	Request core.OpenLiteSpeedRewriteRequest `json:"request"`
	Target  *openLiteSpeedDirectoryAuthority `json:"target,omitempty"`
}

type openLiteSpeedRewriteWorkReply struct {
	Report core.OpenLiteSpeedRewriteResult `json:"report"`
	Error  string                          `json:"error,omitempty"`
}

var openLiteSpeedSandboxPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

func (w openLiteSpeedRewriteWork) valid() bool {
	return core.ValidID(w.Project) && (w.Action == "apply" || w.Action == "recover") &&
		core.ValidOpenLiteSpeedRewriteRequest(w.Action, w.Request)
}

// The worker accepts the same typed command as the local RPC and resolves
// the project, current configuration and runtime independently.
func RunOpenLiteSpeedRewriteWorker(in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("OpenLiteSpeed 重写工作器需要本地 root")
	}
	decoder := json.NewDecoder(io.LimitReader(in, 4097))
	decoder.DisallowUnknownFields()
	var work openLiteSpeedRewriteWork
	if decoder.Decode(&work) != nil || decoder.Decode(new(any)) != io.EOF || !work.valid() || work.Target == nil || !work.Target.valid() {
		return errors.New("OpenLiteSpeed 重写工作请求无效")
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), openLiteSpeedDirectoryAuthorityKey{}, *work.Target), 72*time.Second)
	defer cancel()
	var reply openLiteSpeedRewriteWorkReply
	var err error
	if work.Action == "apply" {
		reply.Report, err = applyOpenLiteSpeedRewrite(ctx, work.Project, work.Request)
	} else {
		reply.Report, err = recoverOpenLiteSpeedRewrite(ctx, work.Project, work.Request.Site)
	}
	if err != nil {
		reply.Error = err.Error()
	}
	return json.NewEncoder(out).Encode(reply)
}

func openLiteSpeedRewriteSandboxDirectory(ctx context.Context, id, site string) (openLiteSpeedDirectoryAuthority, error) {
	var target openLiteSpeedDirectoryAuthority
	err := withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, instance composeHTTPContainer) error {
		server, err := readOpenLiteSpeedConfigFile(ctx, instance.ID, openLiteSpeedConfigRoot+"httpd_config.conf")
		if err != nil {
			return err
		}
		path, err := openLiteSpeedIndependentRewritePath(ctx, instance.ID, server, site)
		if err != nil {
			return err
		}
		volume, err := openOpenLiteSpeedRewriteVolume(ctx, project, instance, path)
		if err != nil {
			return err
		}
		defer volume.close()
		target = openLiteSpeedDirectoryIdentity(volume.hostDir, volume.st)
		return nil
	})
	return target, err
}

func openLiteSpeedRewriteWorkerArgs(project, operation, directory string) ([]string, error) {
	return openLiteSpeedScopedArgs(project, operation, directory, false)
}
func openLiteSpeedScopedArgs(project, operation, directory string, main bool) ([]string, error) {
	if !core.ValidID(project) {
		return nil, errors.New("项目标识无效")
	}
	suffix := "/volumes/panel_" + project[:12] + "_server-conf/_data"
	scope := strings.Contains(directory, suffix+"/vhosts/")
	if main {
		scope = strings.HasSuffix(directory, suffix)
	}
	if !core.ValidID(operation) || !openLiteSpeedSandboxPath.MatchString(directory) ||
		filepath.Clean(directory) != directory || !scope {
		return nil, errors.New("OpenLiteSpeed 站点目录无法加入工作器沙箱")
	}
	writable := filepath.Join(dockerProjects, project) + " " + directory +
		" /var/lib/panel-executor/docker-jobs /var/lib/panel-executor/runtime-lifecycle.lock"
	return []string{"--quiet", "--wait", "--pipe", "--collect", "--no-ask-password",
		"--unit=panel-openlitespeed-rewrite-" + operation, "--service-type=exec",
		"--property=User=root", "--property=Group=root", "--property=UMask=0077",
		"--property=ProtectSystem=strict", "--property=ProtectHome=true", "--property=PrivateTmp=true",
		"--property=ProtectKernelTunables=true", "--property=ProtectKernelModules=true", "--property=ProtectControlGroups=true",
		// RestrictSUIDSGID also blocks openat2 on supported systemd versions.
		// Keep the kernel path checks and prevent execution from writable trees.
		"--property=NoNewPrivileges=true", "--property=RestrictSUIDSGID=false", "--property=RestrictNamespaces=true",
		"--property=NoExecPaths=" + filepath.Join(dockerProjects, project) + " " + directory + " /var/lib/panel-executor/docker-jobs",
		"--property=CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER",
		"--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"--property=ReadWritePaths=" + writable, "--property=RuntimeMaxSec=80s",
		"--property=TimeoutStopSec=5s", "--property=KillMode=control-group",
		"--", "/opt/panel/current/bin/panel-executor", "--openlitespeed-rewrite-worker"}, nil
}

func dispatchOpenLiteSpeedRewriteWorker(ctx context.Context, work openLiteSpeedRewriteWork) (core.OpenLiteSpeedRewriteResult, error) {
	var report core.OpenLiteSpeedRewriteResult
	if !work.valid() {
		return report, errors.New("OpenLiteSpeed 重写工作请求无效")
	}
	lease, err := installedExecutorLease()
	if err != nil {
		return report, errors.New("OpenLiteSpeed 修改要求核对当前安装版本")
	}
	defer lease.Close()
	target, err := openLiteSpeedRewriteSandboxDirectory(ctx, work.Project, work.Request.Site)
	if err != nil {
		return report, err
	}
	work.Target = &target
	args, err := openLiteSpeedScopedArgs(work.Project, core.ID(), target.Path, work.Request.Site == core.OpenLiteSpeedMain)
	if err != nil {
		return report, err
	}
	body, err := json.Marshal(work)
	if err != nil {
		return report, err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SYSTEMD_COLORS=0"}
	cmd.Stdin = bytes.NewReader(body)
	stdout := &boundedBuffer{max: 8 << 10}
	stderr := &boundedBuffer{max: 4 << 10}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = stdout, stderr, time.Second
	if err := cmd.Run(); err != nil || stdout.truncated || stderr.truncated {
		return report, errors.New("OpenLiteSpeed 重写工作器结果未确认，请刷新网站状态")
	}
	decoder := json.NewDecoder(strings.NewReader(stdout.String()))
	decoder.DisallowUnknownFields()
	var reply openLiteSpeedRewriteWorkReply
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF {
		return report, errors.New("OpenLiteSpeed 重写工作器回执无法核对")
	}
	if reply.Error != "" {
		return report, errors.New(reply.Error)
	}
	if reply.Report.ProjectID != work.Project || reply.Report.Site != work.Request.Site {
		return report, errors.New("OpenLiteSpeed 重写工作器回执身份不匹配")
	}
	return reply.Report, nil
}
