package diskjob

import (
	"errors"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var ErrLaunch = errors.New("全盘固定工作入口或任务身份无效；未启动任何命令")
var systemdVersion = regexp.MustCompile(`^([0-9]{3})(?:[.+_~-][A-Za-z0-9.+_~-]{1,80})?$`)
var releasedExecutor = regexp.MustCompile(`^/opt/panel/releases/[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*/bin/panel-executor$`)

func UnitName(id string, inventory bool) (string, error) {
	if !ValidID(id) {
		return "", ErrLaunch
	}
	prefix := "panel-disk-host-"
	if inventory {
		prefix = "panel-disk-host-inventory-"
	}
	return prefix + id + ".scope", nil
}

// A scope retains the launcher's environment; nsenter replaces only the fixed
// PID1 mount/root/cwd view BEFORE the Go program creates runtime threads.
// setpriv drops bounding/ambient/inheritable capabilities before exec, so ALL
// Go threads inherit the same read/search-only capability, not just one thread.
// No shell, caller command, namespace, property, root path or budget is accepted.
// The caller must independently verify the approved running program's bytes.
func LaunchArguments(id, executor string, inventory bool, scopeOOMPolicy bool) ([]string, error) {
	unit, err := UnitName(id, inventory)
	if err != nil || path.Clean(executor) != executor || executor != "/opt/panel/bin/panel-executor" && executor != "/opt/panel/current/bin/panel-executor" && !releasedExecutor.MatchString(executor) {
		return nil, ErrLaunch
	}
	runtime := "1800s"
	mode := "--disk-host-job=" + id
	if inventory {
		runtime = "10s"
		mode = "--disk-host-inventory=" + id
	}
	args := []string{"--scope", "--quiet", "--unit=" + unit, "--property=CPUQuota=20%", "--property=CPUQuotaPeriodSec=100ms", "--property=MemoryMax=512M", "--property=MemoryHigh=384M", "--property=MemorySwapMax=0", "--property=TasksMax=32", "--property=IOWeight=10", "--property=RuntimeMaxSec=" + runtime, "--property=TimeoutStopSec=10s", "--property=KillMode=control-group", "--property=SendSIGKILL=yes"}
	if scopeOOMPolicy {
		args = append(args, "--property=OOMPolicy=kill")
	}
	// Pin both directory descriptors to the same fixed PID 1 root. Older
	// util-linux supports --wd but cannot open a path with --wdns.
	return append(args, "/usr/bin/nsenter", "--mount=/proc/1/ns/mnt", "--root=/proc/1/root", "--wd=/proc/1/root", "--", "/usr/bin/setpriv",
		"--bounding-set=-all,+dac_read_search", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "--", executor, mode), nil
}

// OOMPolicy is supported on scopes from systemd 253. Earlier supported
// managers still enforce the same hard memory cap on the single worker.
func ScopeOOMPolicySupported(managerVersion string) (bool, error) {
	version := systemdVersion.FindStringSubmatch(strings.TrimSpace(managerVersion))
	if len(version) != 2 {
		return false, ErrLaunch
	}
	major, err := strconv.Atoi(version[1])
	if err != nil || major < 249 {
		return false, ErrLaunch
	}
	return major >= 253, nil
}
