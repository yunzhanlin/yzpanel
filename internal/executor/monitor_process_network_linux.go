//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// Linux UAPI inet_diag_msg (72 bytes) and tcp_info. Later kernels append fields;
// never reinterpret a short TCP_INFO as a valid zero. No addresses leave here.
const (
	diagMessageSize      = 72
	tcpAckOffset         = 120
	tcpReceivedOffset    = 128
	processNetworkBudget = 500 * time.Millisecond
	maxDiagSockets       = 16384
	maxDiagBytes         = 8 << 20
	maxProcessFDs        = 4096
	maxNetworkFDs        = 65536
)

type tcpIdentity struct {
	Inode  uint32
	Cookie uint64
}
type tcpByteCounter struct {
	ID     tcpIdentity
	RX, TX uint64
	Valid  bool
}
type processTCPObservation struct {
	State   string
	Sockets map[tcpIdentity]tcpByteCounter
}
type processNetworkSnapshot struct {
	At        time.Time
	State     string
	Processes map[int]processTCPObservation
}

func readProcessNetwork(ctx context.Context, base string, processes map[int]procSample) processNetworkSnapshot {
	ctx, cancel := context.WithTimeout(ctx, processNetworkBudget)
	defer cancel()
	result := processNetworkSnapshot{At: time.Now(), State: "unavailable", Processes: map[int]processTCPObservation{}}
	if len(processes) >= 2000 {
		result.State = "limited"
		return result
	}
	sockets := map[uint32]tcpByteCounter{}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET6 {
			if _, err := os.Stat(filepath.Join(base, "net/tcp6")); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		rows, err := dumpTCPBytes(ctx, family)
		if err != nil {
			return result
		}
		for inode, counter := range rows {
			if _, duplicate := sockets[inode]; duplicate {
				return result
			}
			sockets[inode] = counter
		}
		if len(sockets) > maxDiagSockets {
			result.State = "limited"
			return result
		}
	}
	return attributeProcessTCP(ctx, base, processes, sockets, result.At)
}

// The directory walk is bounded, process start times are checked again after
// reading FDs, and any shared socket is withheld from every owner.
func attributeProcessTCP(ctx context.Context, base string, processes map[int]procSample, sockets map[uint32]tcpByteCounter, at time.Time) processNetworkSnapshot {
	out := processNetworkSnapshot{At: at, State: "measured", Processes: map[int]processTCPObservation{}}
	hostNS, err := os.Readlink(filepath.Join(base, "self/ns/net"))
	if err != nil {
		out.State = "unavailable"
		return out
	}
	owners := map[uint32]map[int]bool{}
	visited := 0
	for pid, sample := range processes {
		if ctx.Err() != nil {
			out.State = "unavailable"
			return out
		}
		observation := processTCPObservation{State: "unavailable", Sockets: map[tcpIdentity]tcpByteCounter{}}
		dir := filepath.Join(base, strconv.Itoa(pid))
		namespace, nsErr := os.Readlink(filepath.Join(dir, "ns/net"))
		fd, openErr := os.Open(filepath.Join(dir, "fd"))
		if openErr != nil {
			out.Processes[pid] = observation
			if errors.Is(openErr, os.ErrPermission) {
				out.State = "unavailable"
				return out
			}
			continue
		}
		entries, readErr := fd.ReadDir(maxProcessFDs + 1)
		visited += len(entries)
		if len(entries) > maxProcessFDs || visited > maxNetworkFDs {
			_ = fd.Close()
			out.State = "limited"
			return out
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			_ = fd.Close()
			out.State = "unavailable"
			return out
		}
		observation.State = "measured"
		for _, entry := range entries {
			if ctx.Err() != nil {
				_ = fd.Close()
				out.State = "unavailable"
				return out
			}
			target, linkErr := os.Readlink(filepath.Join(dir, "fd", entry.Name()))
			if linkErr != nil {
				observation.State = "unavailable"
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode, parseErr := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 32)
			if parseErr != nil {
				observation.State = "unavailable"
				continue
			}
			counter, ok := sockets[uint32(inode)]
			if !ok {
				continue
			}
			observation.Sockets[counter.ID] = counter // dup() FDs do not count twice.
			if owners[uint32(inode)] == nil {
				owners[uint32(inode)] = map[int]bool{}
			}
			owners[uint32(inode)][pid] = true
			if !counter.Valid {
				observation.State = "unavailable"
			}
		}
		// Keep our own /proc/self/fd directory descriptor alive throughout the
		// walk; otherwise the walk creates its own disappearing entry.
		_ = fd.Close()
		stat, statErr := os.ReadFile(filepath.Join(dir, "stat"))
		current, parseErr := parseProcStat(pid, string(stat), uint64(os.Getpagesize()))
		if statErr != nil || parseErr != nil || current.StartTime != sample.StartTime {
			observation.State = "changed"
		}
		if nsErr != nil {
			observation.State = "unavailable"
		} else if namespace != hostNS {
			observation.State = "namespace"
		}
		out.Processes[pid] = observation
	}
	for _, pids := range owners {
		if len(pids) < 2 {
			continue
		}
		for pid := range pids {
			observation := out.Processes[pid]
			observation.State = "shared"
			out.Processes[pid] = observation
		}
	}
	return out
}

func applyProcessNetwork(rows []core.MonitorProcess, before, after processNetworkSnapshot, first, last map[int]procSample) {
	elapsed := after.At.Sub(before.At).Seconds()
	for i := range rows {
		row := &rows[i]
		row.NetworkState = "unavailable"
		if before.State != "measured" || after.State != "measured" {
			if before.State == "limited" || after.State == "limited" {
				row.NetworkState = "limited"
			}
			continue
		}
		a, exists := first[row.PID]
		b := last[row.PID]
		if !exists || a.StartTime != b.StartTime || elapsed <= 0 {
			row.NetworkState = "changed"
			continue
		}
		old, oldOK := before.Processes[row.PID]
		next, nextOK := after.Processes[row.PID]
		if !oldOK || !nextOK {
			continue
		}
		if old.State != "measured" {
			row.NetworkState = old.State
			continue
		}
		if next.State != "measured" {
			row.NetworkState = next.State
			continue
		}
		if len(old.Sockets) == 0 && len(next.Sockets) == 0 {
			row.NetworkState = "no_tcp"
			continue
		}
		if len(old.Sockets) != len(next.Sockets) {
			row.NetworkState = "changed"
			continue
		}
		var rx, tx uint64
		valid := true
		for key, current := range next.Sockets {
			previous, found := old.Sockets[key]
			if !found || !current.Valid || !previous.Valid || current.RX < previous.RX || current.TX < previous.TX {
				valid = false
				break
			}
			r, w := current.RX-previous.RX, current.TX-previous.TX
			if math.MaxUint64-r < rx || math.MaxUint64-w < tx {
				valid = false
				break
			}
			rx += r
			tx += w
		}
		if !valid {
			row.NetworkState = "changed"
			continue
		}
		r, w := float64(rx)/elapsed, float64(tx)/elapsed
		row.NetworkRXRate = &r
		row.NetworkTXRate = &w
		row.NetworkState = "measured"
	}
}

func dumpTCPBytes(ctx context.Context, family int) (map[uint32]tcpByteCounter, error) {
	// A new socket per family/attempt avoids mixing an interrupted dump with a retry.
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		rows, err := dumpTCPBytesOnce(ctx, family)
		if !errors.Is(err, errTCPDumpInterrupted) {
			return rows, err
		}
		last = err
	}
	return nil, last
}

var errTCPDumpInterrupted = errors.New("TCP diagnostic dump interrupted")

func dumpTCPBytesOnce(ctx context.Context, family int) (map[uint32]tcpByteCounter, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	port := local.(*unix.SockaddrNetlink).Pid
	const seq = uint32(1)
	req := make([]byte, 72)
	binary.NativeEndian.PutUint32(req, 72)
	binary.NativeEndian.PutUint16(req[4:], unix.SOCK_DIAG_BY_FAMILY)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], seq)
	binary.NativeEndian.PutUint32(req[12:], port)
	req[16], req[17], req[18] = byte(family), unix.IPPROTO_TCP, 2 // INET_DIAG_INFO extension bit.
	binary.NativeEndian.PutUint32(req[20:], 1<<1)                 // Established connections only.
	for i := 64; i < 72; i++ {
		req[i] = 255
	} // INET_DIAG_NOCOOKIE, ignored for dumps.
	if err = unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	rows := map[uint32]tcpByteCounter{}
	buffer := make([]byte, 65536)
	received := 0
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		n, _, flags, from, readErr := unix.Recvmsg(fd, buffer, nil, unix.MSG_DONTWAIT)
		if errors.Is(readErr, unix.EAGAIN) || errors.Is(readErr, unix.EWOULDBLOCK) || errors.Is(readErr, unix.EINTR) {
			_, pollErr := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 20)
			if pollErr != nil && !errors.Is(pollErr, unix.EINTR) {
				return nil, pollErr
			}
			continue
		}
		if readErr != nil {
			return nil, readErr
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if !ok || sender.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return nil, errors.New("invalid TCP diagnostic sender or truncated datagram")
		}
		received += n
		if received > maxDiagBytes {
			return nil, errors.New("TCP diagnostic byte limit exceeded")
		}
		done, parseErr := parseTCPDumpDatagram(buffer[:n], seq, port, byte(family), rows)
		if parseErr != nil {
			return nil, parseErr
		}
		if done {
			return rows, nil
		}
	}
}

func parseTCPDumpDatagram(data []byte, seq, port uint32, family byte, rows map[uint32]tcpByteCounter) (bool, error) {
	for len(data) > 0 {
		if len(data) < 16 {
			return false, errors.New("short netlink header")
		}
		length := int(binary.NativeEndian.Uint32(data))
		if length < 16 || length > len(data) {
			return false, errors.New("invalid netlink length")
		}
		flags := binary.NativeEndian.Uint16(data[6:])
		if flags&unix.NLM_F_DUMP_INTR != 0 {
			return false, errTCPDumpInterrupted
		}
		if binary.NativeEndian.Uint32(data[8:]) != seq || binary.NativeEndian.Uint32(data[12:]) != port {
			return false, errors.New("unexpected netlink identity")
		}
		payload := data[16:length]
		kind := binary.NativeEndian.Uint16(data[4:])
		switch kind {
		case unix.NLMSG_DONE:
			if len(payload) > 0 && (len(payload) < 4 || int32(binary.NativeEndian.Uint32(payload)) != 0) {
				return false, errors.New("TCP dump did not complete successfully")
			}
			if alignNetlink(length) != len(data) {
				return false, errors.New("data after TCP dump completion")
			}
			return true, nil
		case unix.NLMSG_ERROR:
			return false, errors.New("TCP diagnostic request rejected")
		case unix.SOCK_DIAG_BY_FAMILY:
			counter, err := parseTCPDiag(payload, family)
			if err != nil {
				return false, err
			}
			if counter.ID.Inode != 0 {
				if _, duplicate := rows[counter.ID.Inode]; duplicate {
					return false, errors.New("duplicate TCP socket inode")
				}
				rows[counter.ID.Inode] = counter
			}
			if len(rows) > maxDiagSockets {
				return false, errors.New("TCP socket limit exceeded")
			}
		default:
			return false, fmt.Errorf("unexpected TCP diagnostic message %d", kind)
		}
		size := alignNetlink(length)
		if size > len(data) {
			return false, errors.New("missing netlink padding")
		}
		data = data[size:]
	}
	return false, nil
}
func alignNetlink(n int) int { return (n + 3) &^ 3 }
func parseTCPDiag(data []byte, family byte) (tcpByteCounter, error) {
	var out tcpByteCounter
	if len(data) < diagMessageSize || data[0] != family || data[1] != 1 {
		return out, errors.New("unexpected TCP diagnostic record")
	}
	out.ID = tcpIdentity{Inode: binary.NativeEndian.Uint32(data[68:]), Cookie: binary.NativeEndian.Uint64(data[44:])}
	if out.ID.Cookie == math.MaxUint64 {
		return out, errors.New("TCP socket identity unavailable")
	}
	attrs := data[diagMessageSize:]
	seen := false
	for len(attrs) > 0 {
		if len(attrs) < 4 {
			return out, errors.New("short TCP diagnostic attribute")
		}
		length := int(binary.NativeEndian.Uint16(attrs))
		kind := binary.NativeEndian.Uint16(attrs[2:])
		if length < 4 || length > len(attrs) {
			return out, errors.New("invalid TCP diagnostic attribute length")
		}
		if kind&0x3fff == 2 {
			if seen || kind != 2 {
				return out, errors.New("duplicate or encoded TCP_INFO")
			}
			seen = true
			info := attrs[4:length]
			if len(info) >= tcpReceivedOffset+8 {
				out.TX = binary.NativeEndian.Uint64(info[tcpAckOffset:])
				out.RX = binary.NativeEndian.Uint64(info[tcpReceivedOffset:])
				out.Valid = true
			}
		}
		size := alignNetlink(length)
		if size > len(attrs) {
			return out, errors.New("missing TCP attribute padding")
		}
		attrs = attrs[size:]
	}
	return out, nil
}
