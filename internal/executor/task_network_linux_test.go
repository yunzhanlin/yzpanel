package executor

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestTaskSocketOwnership(t *testing.T) {
	a := parseTaskSockets("users:((\"worker\",pid=12,fd=3)) sk:af bytes_sent:40 bytes_received:2\nusers:((\"worker\",pid=12,fd=4),(\"server\",pid=30,fd=2)) sk:bf bytes_sent:23")
	if len(a) != 1 {
		t.Fatal(a)
	}
	b := parseTaskSockets("users:((\"worker\",pid=12,fd=3)) sk:af bytes_sent:50 bytes_received:12")
	r := taskNetworkRates(a, b, 500*time.Millisecond)[12]
	if r.count != 1 || r.sent != 20 || r.received != 20 {
		t.Fatal(r)
	}
	if len(taskNetworkRates(b, a, time.Second)) != 0 {
		t.Fatal("counter reset")
	}
	b["af"] = taskSocket{owner: 9, sent: 60, received: 40}
	if len(taskNetworkRates(a, b, time.Second)) != 0 {
		t.Fatal("owner changed")
	}
}
func TestTaskNetworkLiveLoopback(t *testing.T) {
	if os.Getenv("YZ_TASK_QA") != "1" {
		t.Skip("isolated Linux test")
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.DialTimeout("tcp4", l.Addr().String(), 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	peer, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	ctx := context.Background()
	if _, e = c.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(peer, make([]byte, 1)); e != nil {
		t.Fatal(e)
	}
	first := taskSocketSample(ctx)
	data := make([]byte, 8192)
	if _, e = c.Write(data); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(peer, data); e != nil {
		t.Fatal(e)
	}
	second := taskSocketSample(ctx)
	r := taskNetworkRates(first, second, time.Second)[os.Getpid()]
	if r.count != 2 || r.sent != 8192 || r.received != 8192 {
		t.Fatal(fmt.Sprintf("readings %+v", r))
	}
	t.Logf("loopback sockets=%d sent=%.0f received=%.0f", r.count, r.sent, r.received)
}

func TestTaskConnectionCounts(t *testing.T) {
	const idle = "users:((\"a\",pid=7,fd=3)) sk:10\n"
	const active = "users:((\"a\",pid=7,fd=6)) sk:11 bytes_sent:30\n"
	const shared = "users:((\"a\",pid=7,fd=4),(\"b\",pid=8,fd=2)) sk:12\n"
	a := parseTaskSockets(idle)
	b := parseTaskSockets(idle + active + shared)
	if c := taskConnectionCounts(b); len(c) != 1 || c[7] != 2 {
		t.Fatal(c)
	}
	if len(taskNetworkRates(a, b, time.Second)) != 0 {
		t.Fatal("idle or unpaired socket produced a rate")
	}
	if taskConnectionCounts(parseTaskSockets(idle+idle)) != nil || taskConnectionCounts(nil) != nil {
		t.Fatal("unavailable sample reported as zero")
	}
}
