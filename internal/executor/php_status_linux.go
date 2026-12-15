package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// PHP copies the business socket's owner and mode to the status listener.
// Only the master and executor should be able to traverse its parent.
func prepareFPMStatus(dir string) error {
	parent, err := openMariaDBCredentialRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err = unix.Mkdirat(int(parent.Fd()), filepath.Base(dir), 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	private, err := openMariaDBCredentialChild(parent, filepath.Base(dir), true)
	if err != nil {
		return err
	}
	return private.Close()
}

func readFPMStatus(ctx context.Context, dir, master string) *core.FPMStatus {
	pid, err := strconv.ParseInt(master, 10, 32)
	if err != nil || pid < 2 {
		return nil
	}
	parent, err := openMariaDBCredentialRoot(filepath.Dir(dir))
	if err != nil {
		return nil
	}
	defer parent.Close()
	private, err := openMariaDBCredentialChild(parent, filepath.Base(dir), true)
	if err != nil {
		return nil
	}
	defer private.Close()
	if _, err = phpWakeSocketAt(private); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d/fpm.sock", private.Fd()))
	if err != nil {
		return nil
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return nil
	}
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil
	}
	var peer *unix.Ucred
	if raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || peer == nil || peer.Uid != 0 || int64(peer.Pid) != pid {
		return nil
	}

	params := [][2]string{{"REQUEST_METHOD", "GET"}, {"SCRIPT_FILENAME", fpmStatusURI}, {"SCRIPT_NAME", fpmStatusURI}, {"REQUEST_URI", fpmStatusURI}, {"QUERY_STRING", "json"}, {"SERVER_PROTOCOL", "HTTP/1.1"}}
	var result *core.FPMStatus
	err = fastCGIExchange(conn, params, func(headers, body string) error {
		if strings.Contains(strings.ToLower(headers), "status:") || len(body) > 4096 {
			return errors.New("invalid FPM status response")
		}
		result = parseFPMStatus(body)
		return nil
	})
	if err != nil {
		return nil
	}
	return result
}

func parseFPMStatus(body string) *core.FPMStatus {
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &fields) != nil || string(fields["pool"]) != "\"site\"" {
		return nil
	}
	var out core.FPMStatus
	for key, dst := range map[string]*uint64{
		"idle processes": &out.Idle, "active processes": &out.Active, "total processes": &out.Total,
		"accepted conn": &out.Accepted, "slow requests": &out.Slow, "max active processes": &out.PeakActive,
		"max children reached": &out.MaxChildrenReached, "start time": &out.StartedAt,
	} {
		n, err := strconv.ParseUint(string(fields[key]), 10, 53)
		if err != nil {
			return nil
		}
		*dst = n
	}
	if raw, ok := fields["max listen queue"]; ok {
		peak, err := strconv.ParseUint(string(raw), 10, 32)
		if err != nil {
			return nil
		}
		out.PeakQueue = &peak
	}
	if out.Idle+out.Active != out.Total || out.StartedAt == 0 || out.StartedAt > 253402300799 {
		return nil
	}
	return &out
}
