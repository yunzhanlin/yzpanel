//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"local/panel/internal/core"
)

// systemd may expose DynamicUser state through an idmapped mount. Cleanup must
// keep the host inode and ownership, not the service's translated credentials.
func captureRunningRehearsalState(p mysqlRehearsalPlan, pid int, started uint64, uid uint32) (mysqlRehearsalStateIdentity, error) {
	fs := mysqlRehearsalNativeFS()
	var empty mysqlRehearsalStateIdentity
	bad := errors.New("演练状态目录与实际无特权进程或挂载映射不符")
	const prefix = "panel-mysql-rehearsal-"
	if !strings.HasPrefix(p.Name, prefix) || !core.ValidID(strings.TrimPrefix(p.Name, prefix)) || uid == 0 || pid <= 1 || started == 0 {
		return empty, bad
	}
	hostPath := filepath.Join(fs.private, p.Name)
	info, err := os.Lstat(hostPath)
	if err != nil || !info.IsDir() {
		return empty, bad
	}
	host, err := rehearsalNode(info)
	if err != nil {
		return empty, bad
	}
	if host.UID == uid {
		return captureMySQLRehearsalState(fs, p, uid)
	}
	if host.UID != 65534 || host.GID != 65534 || uid < 61184 || uid > 65519 {
		return empty, bad
	}
	proc := "/proc/" + strconv.Itoa(pid)
	mounts, err := readModuleProcFile(proc+"/mountinfo", 1<<20)
	if err != nil {
		return empty, bad
	}
	mapped, err := os.Lstat(proc + "/root" + hostPath)
	if err != nil || !mapped.IsDir() {
		return empty, bad
	}
	view, err := rehearsalNode(mapped)
	if err != nil || !rehearsalMountMatches(string(mounts), hostPath, host, view, uid) {
		return empty, bad
	}
	pin, err := captureMySQLRehearsalState(fs, p, host.UID)
	if err != nil || pin.State != host {
		return empty, bad
	}
	after, err := moduleProcessStart("/proc", pid)
	if err != nil || after != started {
		return empty, bad
	}
	return pin, nil
}

func rehearsalMountMatches(text, path string, host, view mysqlRehearsalNode, uid uint32) bool {
	if view.UID != uid || view.GID != uid || host.Device != view.Device || host.Inode != view.Inode || host.Mode != view.Mode {
		return false
	}
	seen := false
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[4] != path {
			continue
		}
		if seen || len(fields) < 10 || fields[3] != path || !strings.Contains(","+fields[5]+",", ",idmapped,") {
			return false
		}
		seen = true
	}
	return seen
}
