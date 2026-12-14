package executor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const balanceSocket = "/var/cache/panel-nginx/yz-lb.sock"

func (s *Service) collectBalance(ctx context.Context) {
	if s.Config.StateDir != "/var/lib/panel-executor" || s.wafOwnedDirectory(filepath.Dir(balanceSocket), false) != nil {
		return
	}
	s.listenBalance(ctx, balanceSocket)
}
func (s *Service) listenBalance(ctx context.Context, path string) {
	if st, e := os.Lstat(path); e == nil {
		if st.Mode()&os.ModeSocket == 0 || os.Remove(path) != nil {
			return
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return
	}
	conn, e := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if e != nil {
		return
	}
	defer conn.Close()
	defer os.Remove(path)
	raw, e := conn.SyscallConn()
	if e != nil {
		return
	}
	var opt error
	if raw.Control(func(fd uintptr) { opt = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) }) != nil || opt != nil || os.Chmod(path, 0622) != nil {
		return
	}
	s.balanceStats.start(time.Now().Unix())
	defer s.balanceStats.start(0)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	buf, oob := make([]byte, 4096), make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	for {
		n, o, flags, _, err := conn.ReadMsgUnix(buf, oob)
		if err != nil {
			return
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			continue
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:o])
		if err != nil || len(msgs) != 1 {
			continue
		}
		cred, err := unix.ParseUnixCredentials(&msgs[0])
		if err != nil {
			continue
		}
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", cred.Pid))
		if err != nil || !(exe == "/usr/sbin/nginx" || strings.HasPrefix(exe, "/opt/panel/runtimes/nginx/") && filepath.Base(exe) == "nginx") {
			continue
		}
		s.balanceStats.ingest(string(buf[:n]))
	}
}

func balanceConnections() map[int]int {
	file, e := os.Open("/proc/net/tcp")
	if e != nil {
		return nil
	}
	defer file.Close()
	counts := map[int]int{}
	scanner := bufio.NewScanner(file)
	for i := 0; scanner.Scan(); i++ {
		if i >= 100000 {
			return nil
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || fields[3] != "01" || !strings.HasPrefix(fields[1], "0100007F:") {
			continue
		}
		port, err := strconv.ParseUint(fields[1][9:], 16, 16)
		if err == nil {
			counts[int(port)]++
		}
	}
	if scanner.Err() != nil {
		return nil
	}
	return counts
}
func (s *Service) readBalanceMonitor(w http.ResponseWriter, r *http.Request) {
	guard, installed, e := s.beginModuleAlertRead("load-balance")
	if e != nil || !installed {
		respond(w, 409, map[string]string{"error": "负载均衡安装状态待核对"})
		return
	}
	defer guard.dir.Close()
	lock, e := s.lockWAFObservation()
	if e != nil {
		respond(w, 409, map[string]string{"error": "配置繁忙"})
		return
	}
	defer lock.Close()
	_, pending := os.Lstat(s.loadBalancePendingPath())
	entries, e := s.loadBalanceEntries()
	if !errors.Is(pending, os.ErrNotExist) || e != nil {
		respond(w, 409, map[string]string{"error": "入口待核对"})
		return
	}
	out := core.BalanceMonitor{Since: s.balanceStats.started(), Rows: []core.BalanceMetric{}}
	counts := balanceConnections()
	for _, v := range entries {
		key := loadBalanceID(v.Domain) + ":" + strconv.FormatInt(v.Revision, 10) + ":"
		row := core.BalanceMetric{Domain: v.Domain, Port: v.Port, Revision: v.Revision, Check: v.HealthCheck != nil, Enabled: v.Metrics && out.Since > 0, BalanceCounters: s.balanceStats.snapshot(key)}
		if counts != nil {
			n := counts[v.Port]
			row.Live = &n
		}
		out.Rows = append(out.Rows, row)
		for _, node := range v.Nodes {
			row.Live = nil
			row.Address = node.Address
			row.NodeID = core.BalanceNodeID(v.Domain, node.Address)
			row.BalanceCounters = s.balanceStats.snapshot(key + node.Address)
			out.Rows = append(out.Rows, row)
		}
	}
	attachActive(out.Rows)
	if guard.check(r.Context()) != nil {
		respond(w, 409, map[string]string{"error": "安装记录变更"})
		return
	}
	respond(w, 200, out)
}
