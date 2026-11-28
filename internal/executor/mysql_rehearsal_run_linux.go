//go:build linux

package executor

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// /run is a new readonly tmpfs, with only systemd's own RuntimeDirectory bound
// back in. An absent/offline managed socket cannot break namespace setup, and
// future host sockets do not become visible via an optional missing-path rule.
func validateMySQLRehearsalRunMounts(raw, own string) error {
	bad := errors.New("原隔离演练/run挂载未保持只读私有根和唯一通信目录")
	if len(raw) > 256<<10 || raw == "" {
		return bad
	}
	roots, bindings := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		split := -1
		for i, v := range f {
			if v == "-" {
				split = i
				break
			}
		}
		if len(f) < 10 || split < 6 || len(f) < split+4 {
			return bad
		}
		path := f[4]
		if path == "/run" {
			roots++
			if f[split+1] != "tmpfs" || !strings.Contains(","+f[5]+",", ",ro,") {
				return bad
			}
		}
		if path == own {
			bindings++
		}
		if strings.HasPrefix(path, "/run/") && path != own && !strings.HasPrefix(path, own+"/") {
			// ProtectHome's existing readonly inaccessible /run/user is permitted.
			readOnly := strings.Contains(","+f[5]+",", ",ro,")
			ownPropagation := path == "/run/systemd/incoming" && f[3] == "/systemd/propagate/"+strings.TrimPrefix(own, "/run/")+".service" && f[split+1] == "tmpfs" && strings.Contains(","+f[5]+",", ",noexec,")
			if !readOnly || path != "/run/user" && !ownPropagation {
				return bad
			}
		}
	}
	if roots != 1 || bindings != 1 {
		return bad
	}
	return nil
}

func verifyMySQLRehearsalRunNamespace(pid int, p mysqlRehearsalPlan) error {
	root := fmt.Sprintf("/proc/%d/root", pid)
	own := "/run/" + p.Name
	raw, e := readModuleProcFile(fmt.Sprintf("/proc/%d/mountinfo", pid), 256<<10)
	if e != nil {
		return e
	}
	if e = validateMySQLRehearsalRunMounts(string(raw), own); e != nil {
		return e
	}
	host, e := os.Stat(own)
	if e != nil {
		return e
	}
	inside, e := os.Stat(root + own)
	if e != nil {
		return e
	}
	a, ok := host.Sys().(*syscall.Stat_t)
	b, bok := inside.Sys().(*syscall.Stat_t)
	if !ok || !bok || !host.IsDir() || !inside.IsDir() || host.Mode().Perm() != 0700 || inside.Mode().Perm() != 0700 || a.Dev != b.Dev || a.Ino != b.Ino {
		return errors.New("演练通信目录不再是原受控RuntimeDirectory")
	}
	if user, e := os.Stat(root + "/run/user"); e == nil && (!user.IsDir() || user.Mode().Perm() != 0) {
		return errors.New("私有/run暴露了用户会话目录")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if entries, err := os.ReadDir(root + "/run/systemd/incoming"); err == nil {
		if len(entries) != 0 {
			return errors.New("原单元只读挂载接收目录并非空目录")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
