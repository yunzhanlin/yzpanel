package executor

import (
	"context"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/loadbalancestream"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSystemCleanupBoundaries(t *testing.T) {
	d := t.TempDir()
	scope := []cleanupScope{{d, rotatedWebLog}}
	for _, name := range []string{"access.log.2.gz", "error.log.1.gz", "access.log", "error.log.1", "keep.gz"} {
		if e := os.WriteFile(d+"/"+name, []byte("test"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if os.Symlink("access.log", d+"/access.log.4.gz") != nil || os.Link(d+"/error.log.1.gz", d+"/error.log.2.gz") != nil {
		t.Fatal("link")
	}
	ctx := context.Background()
	now := time.Now().AddDate(0, 0, 40)
	req := core.SystemCleanupRequest{Days: 30, Category: "web"}
	if r, e := cleanupSystem(ctx, req, scope, time.Now()); e != nil || len(r.Files) != 0 {
		t.Fatal("recent", r, e)
	}
	r, e := cleanupSystem(ctx, req, scope, now)
	if e != nil || len(r.Files) != 1 || r.Files[0].Path != d+"/access.log.2.gz" {
		t.Fatal(r, e)
	}
	req.IDs = []string{r.Files[0].ID}
	req.Confirm = "DELETE"
	if !req.Valid(true) {
		t.Fatal("invalid")
	}
	os.WriteFile(d+"/access.log.2.gz", []byte("changed"), 0600)
	if _, e = cleanupSystem(ctx, req, scope, now); e == nil {
		t.Fatal("stale")
	}
	req.IDs = nil
	r, _ = cleanupSystem(ctx, req, scope, now)
	req.IDs = []string{r.Files[0].ID}
	r, e = cleanupSystem(ctx, req, scope, now)
	if e != nil || r.Removed != 1 || r.Bytes != 7 {
		t.Fatal(r, e)
	}
	if _, e = os.Stat(d + "/access.log"); e != nil {
		t.Fatal("active log lost")
	}
}

func TestRealStreamMetrics(t *testing.T) {
	if os.Getenv("YZ_PRIVATE_LB_TEST") != "1" {
		t.Skip("isolated network only")
	}
	d, e := os.MkdirTemp("/var/tmp", "yzl4-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(d)
	os.Chmod(d, 0755)
	svc := &Service{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go svc.listenBalance(ctx, d+"/traffic.sock")
	for i := 0; i < 100 && svc.balanceStats.started() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if svc.balanceStats.started() == 0 {
		t.Fatal("socket")
	}
	var body string
	var rows []core.BalanceMetric
	for i, proto := range []string{"tcp", "udp"} {
		v := loadbalancestream.Entry{Format: 1, Name: proto + ".example.test", Revision: 1, Protocol: proto, Port: 42771 + i, ProbePort: 42881 + i, Method: "round-robin", ConnectMilliseconds: 1500, SessionSeconds: 5, MaxSessions: 16, Metrics: true, Nodes: []loadbalancestream.Node{{Address: "127.0.0.1:41001", Weight: 1}, {Address: "127.0.0.1:41002", Weight: 1, Backup: true}}}
		if proto == "udp" {
			v.UDPRequests = 1
			v.UDPResponses = 1
		}
		cfg, e := loadbalancestream.Render(v)
		if e != nil {
			t.Fatal(e)
		}
		body += string(cfg.Stream)
		for _, addr := range []string{"", v.Nodes[0].Address, v.Nodes[1].Address} {
			rows = append(rows, core.BalanceMetric{Port: v.Port, Address: addr, Protocol: proto, Domain: v.Name})
		}
	}
	conf := "daemon off; master_process off; error_log stderr; pid " + d + "/pid; events {} stream {" + strings.ReplaceAll(body, balanceSocket, d+"/traffic.sock") + "}"
	if e = os.WriteFile(d+"/nginx.conf", []byte(conf), 0600); e != nil {
		t.Fatal(e)
	}
	server, e := net.Listen("tcp4", "127.0.0.1:41001")
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	udp, e := net.ListenPacket("udp4", "127.0.0.1:41001")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	cmd := exec.Command("/opt/panel/runtimes/nginx/1.30.6/sbin/nginx", "-p", d, "-c", d+"/nginx.conf", "-e", "stderr")
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(300 * time.Millisecond)
	deadline := time.Now().Add(4 * time.Second)
	server.(*net.TCPListener).SetDeadline(deadline)
	udp.SetDeadline(deadline)
	tcpClient, e := net.Dial("tcp4", "127.0.0.1:42771")
	if e != nil {
		t.Fatal(e)
	}
	defer tcpClient.Close()
	tcpClient.SetDeadline(deadline)
	udpClient, e := net.Dial("udp4", "127.0.0.1:42772")
	if e != nil {
		t.Fatal(e)
	}
	defer udpClient.Close()
	udpClient.SetDeadline(deadline)
	fmt.Fprint(tcpClient, "ping")
	fmt.Fprint(udpClient, "ping")
	peer, e := server.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	buf := make([]byte, 32)
	if n, e := peer.Read(buf); n != 4 || e != nil {
		t.Fatal(e)
	}
	_, addr, e := udp.ReadFrom(buf)
	if e != nil {
		t.Fatal(e)
	}
	attachActive(rows)
	for _, i := range []int{0, 1, 3, 4} {
		if rows[i].Active == nil || *rows[i].Active != 1 {
			t.Errorf("live %d: %+v", i, rows[i])
		}
	}
	fmt.Fprint(peer, "pong")
	peer.Close()
	udp.WriteTo([]byte("pong"), addr)
	for _, c := range []net.Conn{tcpClient, udpClient} {
		if n, e := c.Read(buf); e != nil || string(buf[:n]) != "pong" {
			t.Fatal("echo", e)
		}
		c.Close()
	}
	time.Sleep(250 * time.Millisecond)
	for _, proto := range []string{"tcp", "udp"} {
		k := streamMetricKey(proto, loadbalancestream.ID(proto+".example.test"), "1")
		for _, addr := range []string{"", "127.0.0.1:41001"} {
			c := svc.balanceStats.snapshot(k + addr)
			t.Log(proto, addr, c)
			if c.Requests != 1 || c.Errors != 0 || c.Received != 4 || c.Sent != 4 || c.Samples != 1 {
				t.Error("counters", proto, c)
			}
		}
	}
}

func TestSystemCleanupCacheAndTemporary(t *testing.T) {
	for _, tt := range []struct{ category, name, other string }{
		{"apt", "sample_1.0_amd64.deb", "partial.deb"},
		{"temp", "0000001234", "keep.tmp"},
	} {
		t.Run(tt.category, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{tt.name, tt.other, "lock"} {
				if err := os.WriteFile(dir+"/"+name, []byte("test"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			scope := []cleanupScope{{dir, cleanupScopes[tt.category][0].pattern}}
			now := time.Now().AddDate(0, 0, 31)
			req := core.SystemCleanupRequest{Category: tt.category, Days: 30}
			result, err := cleanupSystem(context.Background(), req, scope, now)
			if err != nil || len(result.Files) != 1 || result.Files[0].Path != dir+"/"+tt.name {
				t.Fatal(result, err)
			}
			req.Confirm = "DELETE"
			req.IDs = []string{result.Files[0].ID}
			result, err = cleanupSystem(context.Background(), req, scope, now)
			if err != nil || result.Removed != 1 || result.Bytes != 4 {
				t.Fatal(result, err)
			}
			if _, err = os.Stat(dir + "/" + tt.other); err != nil {
				t.Fatal(err)
			}
		})
	}
}
