//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func diagFixture(inode uint32, cookie uint64, rx, tx uint64, infoSize int) []byte {
	d := make([]byte, 72)
	d[0], d[1] = unix.AF_INET, 1
	binary.NativeEndian.PutUint32(d[68:], inode)
	binary.NativeEndian.PutUint64(d[44:], cookie)
	if infoSize < 0 {
		return d
	}
	a := make([]byte, alignNetlink(4+infoSize))
	binary.NativeEndian.PutUint16(a, uint16(4+infoSize))
	binary.NativeEndian.PutUint16(a[2:], 2)
	if infoSize >= 136 {
		binary.NativeEndian.PutUint64(a[4+120:], tx)
		binary.NativeEndian.PutUint64(a[4+128:], rx)
	}
	return append(d, a...)
}
func netlinkFixture(kind uint16, payload []byte) []byte {
	d := make([]byte, alignNetlink(16+len(payload)))
	binary.NativeEndian.PutUint32(d, uint32(16+len(payload)))
	binary.NativeEndian.PutUint16(d[4:], kind)
	binary.NativeEndian.PutUint32(d[8:], 1)
	binary.NativeEndian.PutUint32(d[12:], 42)
	copy(d[16:], payload)
	return d
}
func TestProcessNetworkTCPInfoCompatibility(t *testing.T) {
	for _, size := range []int{-1, 100, 135, 136, 232, 300} {
		t.Run(string(rune(size+1000)), func(t *testing.T) {
			c, e := parseTCPDiag(diagFixture(7, 99, 123, 456, size), unix.AF_INET)
			if e != nil || c.Valid != (size >= 136) {
				t.Fatalf("size %d: %+v %v", size, c, e)
			}
			if c.Valid && (c.RX != 123 || c.TX != 456) {
				t.Fatal(c)
			}
		})
	}
}
func TestProcessNetworkRejectsMalformedDump(t *testing.T) {
	record := diagFixture(7, 99, 123, 456, 232)
	cases := map[string][]byte{"short header": {1}, "short record": netlinkFixture(20, record[:71]), "unknown family": netlinkFixture(20, append([]byte{10}, record[1:]...)), "wrong state": netlinkFixture(20, append([]byte{2, 10}, record[2:]...)), "kernel error": netlinkFixture(unix.NLMSG_ERROR, []byte{1, 0, 0, 0}), "done error": netlinkFixture(unix.NLMSG_DONE, []byte{1, 0, 0, 0}), "duplicate inode": append(netlinkFixture(20, record), netlinkFixture(20, record)...), "duplicate info": netlinkFixture(20, append(append([]byte{}, record...), record[72:]...)), "no padding": netlinkFixture(20, append(record, 5, 0, 3, 0, 1)), "bad attr length": netlinkFixture(20, append(append([]byte{}, record[:72]...), 3, 0, 2, 0))}
	changed := func(offset int, value uint32) []byte {
		d := netlinkFixture(20, record)
		binary.NativeEndian.PutUint32(d[offset:], value)
		return d
	}
	cases["oversized length"] = changed(0, 1<<20)
	cases["wrong sequence"] = changed(8, 2)
	cases["wrong port"] = changed(12, 0)
	interrupted := netlinkFixture(unix.NLMSG_DONE, nil)
	binary.NativeEndian.PutUint16(interrupted[6:], unix.NLM_F_DUMP_INTR)
	cases["interrupted done"] = interrupted
	cookie := diagFixture(7, math.MaxUint64, 0, 0, 136)
	cases["unknown cookie"] = netlinkFixture(20, cookie)
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := parseTCPDumpDatagram(data, 1, 42, 2, map[uint32]tcpByteCounter{}); e == nil {
				t.Fatal("accepted malformed or incomplete dump")
			}
		})
	}
	rows := map[uint32]tcpByteCounter{}
	ok, e := parseTCPDumpDatagram(append(netlinkFixture(20, record), netlinkFixture(unix.NLMSG_DONE, make([]byte, 4))...), 1, 42, 2, rows)
	if e != nil || !ok || len(rows) != 1 {
		t.Fatalf("valid multipart: %v %v %+v", ok, e, rows)
	}
}
func testTCPObservation(rx, tx uint64) processTCPObservation {
	key := tcpIdentity{Inode: 7, Cookie: 99}
	return processTCPObservation{State: "measured", Sockets: map[tcpIdentity]tcpByteCounter{key: {ID: key, RX: rx, TX: tx, Valid: true}}}
}
func TestProcessNetworkUnknownsNeverBecomeZero(t *testing.T) {
	now := time.Now()
	procs := map[int]procSample{42: {PID: 42, StartTime: 100}}
	run := func(a, b processTCPObservation, oldProcs map[int]procSample, beforeState string) core.MonitorProcess {
		rows := []core.MonitorProcess{{PID: 42}}
		applyProcessNetwork(rows, processNetworkSnapshot{At: now, State: beforeState, Processes: map[int]processTCPObservation{42: a}}, processNetworkSnapshot{At: now.Add(time.Second), State: "measured", Processes: map[int]processTCPObservation{42: b}}, oldProcs, procs)
		return rows[0]
	}
	row := run(testTCPObservation(10, 20), testTCPObservation(110, 220), procs, "measured")
	if row.NetworkState != "measured" || *row.NetworkRXRate != 100 || *row.NetworkTXRate != 200 {
		t.Fatal(row)
	}
	row = run(testTCPObservation(10, 20), testTCPObservation(10, 20), procs, "measured")
	if row.NetworkState != "measured" || *row.NetworkRXRate != 0 || *row.NetworkTXRate != 0 {
		t.Fatal("real idle socket lost", row)
	}
	for _, state := range []string{"unavailable", "limited", "namespace", "shared", "changed"} {
		t.Run(state, func(t *testing.T) {
			b := testTCPObservation(10, 20)
			b.State = state
			r := run(testTCPObservation(10, 20), b, procs, "measured")
			if r.NetworkRXRate != nil || r.NetworkTXRate != nil || r.NetworkState != state {
				t.Fatal(r)
			}
		})
	}
	empty := processTCPObservation{State: "measured", Sockets: map[tcpIdentity]tcpByteCounter{}}
	for _, r := range []core.MonitorProcess{run(empty, empty, procs, "measured"), run(testTCPObservation(10, 20), empty, procs, "measured"), run(testTCPObservation(10, 20), testTCPObservation(1, 20), procs, "measured"), run(testTCPObservation(10, 20), testTCPObservation(30, 40), map[int]procSample{42: {StartTime: 99}}, "measured"), run(testTCPObservation(10, 20), testTCPObservation(30, 40), procs, "limited")} {
		if r.NetworkRXRate != nil || r.NetworkTXRate != nil {
			t.Fatal("unknown became numeric", r)
		}
	}
	// Reused inode with a new cookie is a new connection, never inherited traffic.
	next := testTCPObservation(110, 220)
	for key, c := range next.Sockets {
		delete(next.Sockets, key)
		key.Cookie++
		c.ID = key
		next.Sockets[key] = c
	}
	r := run(testTCPObservation(10, 20), next, procs, "measured")
	if r.NetworkRXRate != nil {
		t.Fatal("reused inode inherited traffic")
	}
}
func procNetworkFixture(t *testing.T, pid int, namespace string, startTime string, links ...string) string {
	t.Helper()
	base := t.TempDir()
	self := filepath.Join(base, "self/ns")
	if e := os.MkdirAll(self, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("net:[1]", filepath.Join(self, "net")); e != nil {
		t.Fatal(e)
	}
	addNetworkProc(t, base, pid, namespace, startTime, links...)
	return base
}
func addNetworkProc(t *testing.T, base string, pid int, namespace, startTime string, links ...string) {
	t.Helper()
	dir := filepath.Join(base, strconvPID(pid))
	for _, n := range []string{"fd", "ns"} {
		if e := os.MkdirAll(filepath.Join(dir, n), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Symlink(namespace, filepath.Join(dir, "ns/net")); e != nil {
		t.Fatal(e)
	}
	f := make([]string, 22)
	for i := range f {
		f[i] = "0"
	}
	f[0], f[19] = "S", startTime
	if e := os.WriteFile(filepath.Join(dir, "stat"), []byte(strconvPID(pid)+" (test) "+strings.Join(f, " ")), 0600); e != nil {
		t.Fatal(e)
	}
	for n, target := range links {
		if e := os.Symlink(target, filepath.Join(dir, "fd", strconvPID(n))); e != nil {
			t.Fatal(e)
		}
	}
}
func strconvPID(n int) string { return fmt.Sprint(n) }
func TestProcessNetworkFDAttribution(t *testing.T) {
	t.Run("duplicate FDs counted once", func(t *testing.T) {
		base := procNetworkFixture(t, 42, "net:[1]", "100", "socket:[7]", "socket:[7]")
		c := tcpByteCounter{ID: tcpIdentity{7, 99}, Valid: true}
		s := attributeProcessTCP(context.Background(), base, map[int]procSample{42: {StartTime: 100}}, map[uint32]tcpByteCounter{7: c}, time.Now())
		if s.State != "measured" || len(s.Processes[42].Sockets) != 1 || s.Processes[42].State != "measured" {
			t.Fatal(s)
		}
	})
	t.Run("shared across processes withheld", func(t *testing.T) {
		base := procNetworkFixture(t, 42, "net:[1]", "100", "socket:[7]")
		addNetworkProc(t, base, 43, "net:[1]", "101", "socket:[7]")
		s := attributeProcessTCP(context.Background(), base, map[int]procSample{42: {StartTime: 100}, 43: {StartTime: 101}}, map[uint32]tcpByteCounter{7: {ID: tcpIdentity{7, 99}, Valid: true}}, time.Now())
		if s.Processes[42].State != "shared" || s.Processes[43].State != "shared" {
			t.Fatal(s)
		}
	})
	for _, tc := range []struct{ name, ns, start, want string }{{"other namespace", "net:[2]", "100", "namespace"}, {"PID changed during walk", "net:[1]", "101", "changed"}} {
		t.Run(tc.name, func(t *testing.T) {
			base := procNetworkFixture(t, 42, tc.ns, tc.start)
			s := attributeProcessTCP(context.Background(), base, map[int]procSample{42: {StartTime: 100}}, nil, time.Now())
			if s.Processes[42].State != tc.want {
				t.Fatal(s)
			}
		})
	}
	t.Run("FD limit degrades globally", func(t *testing.T) {
		base := procNetworkFixture(t, 42, "net:[1]", "100")
		for n := 0; n < maxProcessFDs+1; n++ {
			if e := os.Symlink("/dev/null", filepath.Join(base, "42/fd", strconvPID(n))); e != nil {
				t.Fatal(e)
			}
		}
		s := attributeProcessTCP(context.Background(), base, map[int]procSample{42: {StartTime: 100}}, nil, time.Now())
		if s.State != "limited" {
			t.Fatal(s.State)
		}
	})
	t.Run("cancelled scan", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		base := procNetworkFixture(t, 42, "net:[1]", "100")
		s := attributeProcessTCP(ctx, base, map[int]procSample{42: {StartTime: 100}}, nil, time.Now())
		if s.State == "measured" {
			t.Fatal("cancel ignored")
		}
	})
}
func TestProcessNetworkSortBeforeResponseLimit(t *testing.T) {
	rows := make([]core.MonitorProcess, 601)
	for i := range rows {
		rows[i] = core.MonitorProcess{PID: i + 1, CPUPercent: float64(1000 - i)}
	}
	value := float64(9000)
	zero := float64(0)
	rows[600].NetworkState = "measured"
	rows[600].NetworkRXRate = &value
	rows[600].NetworkTXRate = &zero
	rankMonitorProcesses(rows, "network")
	if rows[0].PID != 601 {
		t.Fatal("network user hidden by CPU's first 500")
	}
}
func TestProcessNetworkRouteRejectsInvalidSort(t *testing.T) {
	service := &Service{}
	mux := http.NewServeMux()
	service.monitorProcessRoutes(mux)
	bad := httptest.NewRecorder()
	mux.ServeHTTP(bad, httptest.NewRequest("GET", "/v1/monitor/processes?sort=unsafe", nil))
	if bad.Code != 400 {
		t.Fatal(bad.Code)
	}
}

func TestProcessNetworkNativeTCPTransfer(t *testing.T) {
	if os.Getenv("PANEL_QA_REAL_PROCESS_NETWORK") != "1" {
		t.Skip("explicit real Linux kernel TCP test not enabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, e := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	var server net.Conn
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer server.Close()
	first, _, e := readProcessSample("/proc")
	if e != nil {
		t.Fatal(e)
	}
	before := readProcessNetwork(ctx, "/proc", first)
	const bytes = 512 << 10
	received := make(chan error, 1)
	go func() { _, err := io.CopyN(io.Discard, server, bytes); received <- err }()
	tcp := client.(*net.TCPConn)
	raw, e := tcp.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var startAck uint64
	_ = raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			startAck = info.Bytes_acked
		}
	})
	if _, e = client.Write(make([]byte, bytes)); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-received:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	acknowledged := false
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var ack uint64
		_ = raw.Control(func(fd uintptr) {
			info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if err == nil {
				ack = info.Bytes_acked
			}
		})
		if ack >= startAck+bytes {
			acknowledged = true
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("ACK deadline", ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	if !acknowledged {
		t.Fatal("test transfer not acknowledged")
	}
	last, _, e := readProcessSample("/proc")
	if e != nil {
		t.Fatal(e)
	}
	after := readProcessNetwork(ctx, "/proc", last)
	rows := []core.MonitorProcess{{PID: os.Getpid()}}
	applyProcessNetwork(rows, before, after, first, last)
	if rows[0].NetworkState != "measured" || rows[0].NetworkRXRate == nil || rows[0].NetworkTXRate == nil {
		t.Fatalf("network unavailable: row=%+v before=%s/%+v after=%s/%+v", rows[0], before.State, before.Processes[os.Getpid()], after.State, after.Processes[os.Getpid()])
	}
	elapsed := after.At.Sub(before.At).Seconds()
	rx, tx := *rows[0].NetworkRXRate*elapsed, *rows[0].NetworkTXRate*elapsed
	if math.Abs(rx-bytes) > 0.5 || math.Abs(tx-bytes) > 0.5 {
		t.Fatalf("kernel attribution differs from actual loopback payload: RX %.0f TX %.0f expected %d", rx, tx, bytes)
	}
	t.Logf("real loopback payload=%d, kernel RX=%.0f TX=%.0f, window=%s", bytes, rx, tx, after.At.Sub(before.At))
}

func TestProcessNetworkNativeHTTPRanking(t *testing.T) {
	if os.Getenv("PANEL_QA_REAL_PROCESS_NETWORK") != "1" {
		t.Skip("explicit real Linux HTTP network test not enabled")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	incoming := make(chan net.Conn, 1)
	go func() {
		conn, e := listener.Accept()
		if e == nil {
			incoming <- conn
		}
	}()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var receiver net.Conn
	select {
	case receiver = <-incoming:
	case <-time.After(time.Second):
		client.Close()
		t.Fatal("accept timeout")
	}
	traffic, cancelTraffic := context.WithCancel(context.Background())
	writeDone, readDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(readDone); _, _ = io.Copy(io.Discard, receiver) }()
	go func() {
		defer close(writeDone)
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		payload := make([]byte, 16384)
		for {
			select {
			case <-traffic.Done():
				return
			case <-tick.C:
				if _, e := client.Write(payload); e != nil {
					return
				}
			}
		}
	}()
	defer func() { cancelTraffic(); _ = client.Close(); _ = receiver.Close(); <-writeDone; <-readDone }()
	service := &Service{}
	mux := http.NewServeMux()
	service.monitorProcessRoutes(mux)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	request := httptest.NewRequest("GET", "/v1/monitor/processes?sort=network", nil).WithContext(ctx)
	reply := httptest.NewRecorder()
	started := time.Now()
	mux.ServeHTTP(reply, request)
	var body struct {
		Processes []core.MonitorProcess `json:"processes"`
		Scope     string                `json:"network_scope"`
	}
	if reply.Code != 200 || json.Unmarshal(reply.Body.Bytes(), &body) != nil || body.Scope != "persistent_established_tcp" || len(body.Processes) > 500 {
		t.Fatal("invalid native HTTP response", reply.Code, reply.Body.String())
	}
	found := false
	previous := math.Inf(1)
	for _, p := range body.Processes {
		score := float64(-1)
		if p.NetworkState == "measured" && p.NetworkRXRate != nil && p.NetworkTXRate != nil {
			score = *p.NetworkRXRate + *p.NetworkTXRate
		}
		if score > previous {
			t.Fatal("HTTP network order inconsistent")
		}
		previous = score
		if p.PID == os.Getpid() {
			found = true
			if p.NetworkState != "measured" || score <= 0 {
				t.Fatal("actual HTTP request lost ongoing TCP traffic", p)
			}
		}
	}
	if !found {
		t.Fatal("active TCP process missing from HTTP ranking")
	}
	t.Logf("native HTTP ranking contains actual TCP traffic; rows=%d elapsed=%s", len(body.Processes), time.Since(started))
}
