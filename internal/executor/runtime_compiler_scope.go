package executor

import (
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"regexp"
	"strconv"
	"strings"
)

const nativeCompilerCollectionContract = "dedicated_cgroup_v2_pidfd_task_reaped_v2"

// This is a kernel fdinfo witness for a retained pidfd. Exit readiness alone
// does not prove reaping; Pid=-1 records that the original task was detached.
func runtimeCompilerPIDFDTask(data []byte) (int, error) {
	if len(data) == 0 || len(data) > 4096 || !strings.HasSuffix(string(data), "\n") || strings.ContainsAny(string(data), "\r\x00") {
		return 0, errors.New("稳定进程引用的内核身份记录异常")
	}
	seen, pid := false, 0
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		value, ok := strings.CutPrefix(line, "Pid:\t")
		if !ok {
			continue
		}
		parsed, err := strconv.Atoi(value)
		if seen || err != nil || (parsed != -1 && parsed < 1) || strconv.Itoa(parsed) != value {
			return 0, errors.New("稳定进程引用缺少唯一、规范的进程身份")
		}
		seen, pid = true, parsed
	}
	if !seen {
		return 0, errors.New("内核未提供稳定进程引用的回收状态，未判定编译完成")
	}
	return pid, nil
}

var ownRuntimeCompilerUnit = regexp.MustCompile(`^panel-own-runtime-[a-z0-9_-]{1,110}\.service$`)

func validateRuntimeCompilerCollection(r runtimecatalog.Release, value string) error {
	compiled := r.Family == "php" || r.Family == "nginx" || r.Family == "apache" || r.Family == "redis"
	if value != "" && (value != nativeCompilerCollectionContract || !compiled) {
		return errors.New("运行时编译回收记录不是已审核协议或编译类型")
	}
	// These new security-package identities must not inherit an old or missing
	// completion witness. Historical versions remain readable without promotion.
	switch r.ID {
	case "php-8.2.35", "php-8.3.36", "php-8.4.27", "php-8.5.12":
		if r.Family != "php" || r.ID != "php-"+r.Version || value != nativeCompilerCollectionContract {
			return errors.New("此 PHP 固定版本缺少完整原生编译子进程回收记录")
		}
	}
	return nil
}

// systemd template instances normally live in their escaped template slice.
// Accept that exact parent as well as an explicit system.slice assignment;
// never accept arbitrary descendants, another template, daemon or user scope.
func decodeRuntimeCompilerCgroup(text string) (string, error) {
	if len(text) > 4096 || !strings.HasSuffix(text, "\n") || strings.Count(text, "\n") != 1 || strings.ContainsAny(text, "\r\x00") {
		return "", errors.New("不能核实运行时构建服务的唯一 cgroup v2 身份")
	}
	path, ok := strings.CutPrefix(strings.TrimSuffix(text, "\n"), "0::/system.slice/")
	if !ok || len(path) > 240 {
		return "", errors.New("运行时编译不属于固定独立 systemd 服务")
	}
	unit := path
	// The one fixed FTP source compiler is distinct from the broad APT
	// dependency template. It is never accepted in an install-template slice.
	if unit == "panel-ftp-runtime-build.service" {
		return "/system.slice/" + path, nil
	}
	if parent, leaf, nested := strings.Cut(path, "/"); nested {
		if parent != `system-panel\x2dinstall.slice` || strings.Contains(leaf, "/") {
			return "", errors.New("编译服务父级不是固定运行时安装切片")
		}
		unit = leaf
	}
	allowed := ownRuntimeCompilerUnit.MatchString(unit)
	if id, instance := strings.CutPrefix(unit, "panel-install@"); instance {
		id, suffix := strings.CutSuffix(id, ".service")
		allowed = suffix && core.ValidID(id)
	}
	if !allowed {
		return "", errors.New("当前服务不是固定运行时构建服务，未执行或回收其他服务进程")
	}
	return "/system.slice/" + path, nil
}

var ownApacheBodyCompilerUnit = regexp.MustCompile(`^panel-own-apache-body-worker[a-z0-9_-]{1,95}\.service$`)
var ownNginxWAFCompilerUnit = regexp.MustCompile(`^panel-own-waf-engine-build[a-z0-9_-]{1,95}\.service$`)
var ownAnalyticsHTMLCompilerUnit = regexp.MustCompile(`^panel-own-analytics-html-(build|worker)[a-z0-9_-]{1,85}\.service$`)

func decodeApacheBodyCompilerCgroup(text string) (string, error) {
	path, err := nativeCompilerCgroupUnit(text)
	if err != nil {
		return "", err
	}
	allowed := ownApacheBodyCompilerUnit.MatchString(path)
	if id, ok := strings.CutPrefix(path, "panel-apache-body-build@"); ok {
		id, service := strings.CutSuffix(id, ".service")
		allowed = service && core.ValidID(id)
	}
	if !allowed {
		return "", errors.New("当前服务不是固定 Apache 请求体编译服务，未执行或回收其他服务进程")
	}
	return "/system.slice/" + path, nil
}
func decodeNginxWAFCompilerCgroup(text string) (string, error) {
	path, err := nativeCompilerCgroupUnit(text)
	if err != nil {
		return "", err
	}
	allowed := ownNginxWAFCompilerUnit.MatchString(path)
	if id, ok := strings.CutPrefix(path, "panel-waf-engine-build@"); ok {
		id, service := strings.CutSuffix(id, ".service")
		allowed = service && core.ValidID(id)
	}
	if !allowed {
		return "", errors.New("当前服务不是固定 Nginx 请求体编译服务，未执行或回收其他服务进程")
	}
	return "/system.slice/" + path, nil
}
func decodeAnalyticsHTMLCompilerCgroup(text string) (string, error) {
	path, err := nativeCompilerCgroupUnit(text)
	if err != nil {
		return "", err
	}
	allowed := ownAnalyticsHTMLCompilerUnit.MatchString(path)
	if id, ok := strings.CutPrefix(path, "panel-analytics-html-build@"); ok {
		id, service := strings.CutSuffix(id, ".service")
		allowed = service && core.ValidID(id)
	}
	if !allowed {
		return "", errors.New("当前服务不是固定网站分析 HTML 编译服务，未执行或回收其他服务进程")
	}
	return "/system.slice/" + path, nil
}
func nativeCompilerCgroupUnit(text string) (string, error) {
	if len(text) > 4096 || !strings.HasSuffix(text, "\n") || strings.Count(text, "\n") != 1 || strings.ContainsAny(text, "\r\x00") {
		return "", errors.New("不能核实运行时构建服务的唯一 cgroup v2 身份")
	}
	path, ok := strings.CutPrefix(strings.TrimSuffix(text, "\n"), "0::/system.slice/")
	if !ok || strings.Contains(path, "/") || len(path) > 160 {
		return "", errors.New("运行时编译不属于独立 systemd 服务，未执行或回收")
	}
	return path, nil
}
