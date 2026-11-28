//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionRejoinManagerProperties = "--property=Id,MainPID,ControlPID,ActiveState,SubState,InvocationID,ControlGroup"

type intrusionRejoinManagerIdentity struct {
	Unit         string `json:"unit"`
	PID          string `json:"pid"`
	Start        string `json:"start"`
	InvocationID string `json:"invocation_id"`
	ControlGroup string `json:"control_group"`
}

func intrusionRejoinManagerValid(v intrusionRejoinManagerIdentity, current intrusionBackendObservation) bool {
	if v.Unit != "fail2ban.service" || v.PID != current.Legacy.PID || v.Start != current.Legacy.ProcessStart || !intrusionProcessTicksValid(v.Start) || !core.ValidID(v.InvocationID) || v.InvocationID == strings.Repeat("0", 32) || len(v.ControlGroup) > 256 || !strings.HasPrefix(v.ControlGroup, "/") || path.Clean(v.ControlGroup) != v.ControlGroup {
		return false
	}
	if _, e := intrusionFail2banProcess("MainPID=" + v.PID + "\nActiveState=active\n"); e != nil {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(v.ControlGroup, "/"), "/")
	if len(parts) < 2 || len(parts) > 6 || parts[len(parts)-1] != v.Unit {
		return false
	}
	for _, part := range parts[:len(parts)-1] {
		if !strings.HasSuffix(part, ".slice") || !intrusionSaveIdentifier(part) {
			return false
		}
	}
	return true
}

func intrusionRejoinManagerDecode(raw string, current intrusionBackendObservation) (v intrusionRejoinManagerIdentity, err error) {
	bad := errors.New("新Fail2ban管理器身份不是完整当前systemd运行实例")
	if len(raw) == 0 || len(raw) > 4096 || !strings.HasSuffix(raw, "\n") || strings.ContainsAny(raw, "\x00\r") {
		return v, bad
	}
	values := map[string]string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || seen[key] || !slicesContainsIntrusionManagerKey(key) {
			return v, bad
		}
		values[key] = value
		seen[key] = true
	}
	if len(values) != 7 || values["ControlPID"] != "0" || values["ActiveState"] != "active" || values["SubState"] != "running" {
		return v, bad
	}
	v = intrusionRejoinManagerIdentity{values["Id"], values["MainPID"], current.Legacy.ProcessStart, values["InvocationID"], values["ControlGroup"]}
	if !intrusionRejoinManagerValid(v, current) {
		return v, bad
	}
	return v, nil
}

func slicesContainsIntrusionManagerKey(key string) bool {
	switch key {
	case "Id", "MainPID", "ControlPID", "ActiveState", "SubState", "InvocationID", "ControlGroup":
		return true
	}
	return false
}

// Fixed real systemd query plus actual proc/PIDFD containment. Neither a new
// numeric PID nor an RPC saying "active" alone is a service incarnation.
func (s *Service) readIntrusionRejoinManager(ctx context.Context, current intrusionBackendObservation) (v intrusionRejoinManagerIdentity, err error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	read := func() (string, error) {
		if s.Config.Inspect == nil {
			return "", errors.New("缺新服务固定只读管理器执行器")
		}
		return s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", intrusionRejoinManagerProperties)
	}
	raw, err := read()
	if err != nil {
		return v, err
	}
	v, err = intrusionRejoinManagerDecode(raw, current)
	if err != nil {
		return v, err
	}
	n, _ := strconv.Atoi(v.PID)
	fd, err := unix.PidfdOpen(n, 0)
	if err != nil {
		return v, err
	}
	defer unix.Close(fd)
	alive := func() error {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, e := unix.Poll(poll, 0); e != nil || poll[0].Revents != 0 {
			return errors.New("新服务原pidfd生命期已结束或未知")
		}
		return nil
	}
	if err = alive(); err != nil {
		return v, err
	}
	proc, err := os.OpenRoot(s.systemPath("/proc"))
	if err != nil {
		return v, err
	}
	defer proc.Close()
	readFile := func(leaf string) ([]byte, error) {
		f, e := openRootPathNoLinks(proc, v.PID+"/"+leaf, unix.O_RDONLY, 0)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, 4097))
		if e != nil || len(b) == 0 || len(b) > 4096 {
			return nil, errors.New("新服务proc观察不完整")
		}
		return b, nil
	}
	stat, e := readFile("stat")
	if e != nil || strings.Count(string(stat), "\n") != 1 || !bytes.HasSuffix(stat, []byte("\n")) || !bytes.HasPrefix(stat, []byte(v.PID+" (")) || bytes.ContainsAny(stat, "\x00\r") {
		return v, errors.New("新服务实际proc状态不完整")
	}
	parsed, e := parseProcStat(n, string(stat), uint64(os.Getpagesize()))
	if e != nil || strconv.FormatUint(parsed.StartTime, 10) != v.Start {
		return v, errors.New("新服务实际proc生命期与完整运行观察不符")
	}
	cgroup, e := readFile("cgroup")
	if e != nil || !bytes.Equal(cgroup, []byte("0::"+v.ControlGroup+"\n")) {
		return v, errors.New("新服务实际cgroup不属于原管理器实例")
	}
	ns, e := proc.Readlink(v.PID + "/ns/net")
	if e != nil {
		return v, errors.Join(errors.New("新服务网络命名空间元数据无法读取，未把权限或读取失败误报为命名空间不同"), e)
	}
	if ns != "net:["+strconv.FormatUint(intrusionTargetNetNS(), 10)+"]" {
		return v, errors.New("新服务实际网络命名空间与原生控制不同")
	}
	again, e := read()
	if e != nil || again != raw || alive() != nil || ctx.Err() != nil {
		return v, errors.New("新管理器身份读取期间改变，未重试")
	}
	return v, nil
}
