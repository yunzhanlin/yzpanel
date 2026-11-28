//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestTCPTablesDistinguishMeasuredZeroFromMalformedOrMissing(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wantError  bool
	}{
		{"real-zero", "sl local_address rem_address st\n0: a b 0A\n1: a b 06\n", false},
		{"future-non-established-state", "sl local_address rem_address st\n0: a b 0D\n", false},
		{"empty", "", true}, {"bad-header", "not a TCP table\n", true},
		{"short-row", "sl local_address rem_address st\n0: a\n", true},
		{"bad-state", "sl local_address rem_address st\n0: a b GG\n", true},
		{"bad-slot", "sl local_address rem_address st\n?: a b 01\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "net"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "net/tcp"), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			count, err := countEstablishedTCP(root)
			if (err != nil) != tc.wantError || !tc.wantError && count != 0 {
				t.Fatal("unknown must not appear as measured zero", count, err)
			}
		})
	}
}

func TestProcessSampleUsesSameCPUTotalWithoutDoubleGuest(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("cpu 100 20 30 400 50 6 7 8 90 15\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, total, err := readProcessSample(root)
	if err != nil || total != 621 {
		t.Fatal("process and system CPU denominators differ", total, err)
	}
}

func TestNativeSnapshotCPUAccountingAndEstablishedTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Both ends are ESTABLISHED in this network namespace. Other legitimate
	// connections may appear concurrently; never assume a global fixed count.
	count, err := countEstablishedTCP("/proc")
	if err != nil || count < 2 {
		t.Fatal("real established pair missing", count, err)
	}
	out := Snapshot()
	for _, key := range []string{"cpu_user_ticks", "cpu_system_ticks", "cpu_total", "cpu_idle", "tcp_connections"} {
		if _, present := out[key]; !present {
			t.Fatal("real kernel field missing", key)
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var v core.MonitorSnapshot
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal("executor/core JSON contract", err)
	}
	if v.CPUTotal == 0 || v.CPUIdle > v.CPUTotal || v.CPUUserTicks == nil || v.CPUSystemTicks == nil || v.TCPConnections == nil || *v.TCPConnections < 2 || *v.CPUUserTicks > v.CPUTotal-v.CPUIdle || *v.CPUSystemTicks > v.CPUTotal-v.CPUIdle-*v.CPUUserTicks {
		t.Fatal("native accounting inconsistent", v)
	}
}
