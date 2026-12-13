package executor

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestNginxConnectionSample(t *testing.T) {
	body := "Active connections: 3 \nserver accepts handled requests\n 51 50 90 \nReading: 0 Writing: 1 Waiting: 2 \n"
	m := parseNginxConnections(body)
	if len(m) != 7 || m["active"] != 3 || m["accepts"] != 51 || m["handled"] != 50 || m["requests"] != 90 || m["reading"] != 0 || m["writing"] != 1 || m["waiting"] != 2 {
		t.Fatal(m)
	}
	for _, bad := range []string{body + " extra", strings.Replace(body, "51", "-1", 1), strings.Replace(body, "90", "9007199254740992", 1), body[:64], strings.Replace(body, "Reading", "Other", 1)} {
		if parseNginxConnections(bad) != nil {
			t.Fatal(bad)
		}
	}
}

func TestPHPQueueSample(t *testing.T) {
	path := "/run/test/fpm.sock"
	row := "u_str LISTEN 0 4096 " + path + " 987 * 0"
	if d, l, i, ok := parsePHPQueue(row, path); !ok || d != 0 || l != 4096 || i != 987 {
		t.Fatal(d, l, i, ok)
	}
	for _, bad := range []string{row + "\n" + row, strings.Replace(row, path, path+"x", 1), strings.Replace(row, "0 ", "-1 ", 1), strings.Replace(row, "987", "0", 1), row[:13]} {
		if _, _, _, ok := parsePHPQueue(bad, path); ok {
			t.Fatal(bad)
		}
	}
}

func TestPHPQueueLive(t *testing.T) {
	binary := os.Getenv("PANEL_TEST_FPM_BINARY")
	if binary == "" {
		t.Skip("requires an isolated Linux PHP-FPM fixture")
	}
	dir := t.TempDir()
	sock := dir + "/fpm.sock"
	conf := fmt.Sprintf("[global]\nerror_log = %s/test.log\n[test]\nlisten = %s\nlisten.mode = 0600\nlisten.backlog = 16\nuser = nobody\npm = static\npm.max_children = 1\n", dir, sock)
	if err := os.WriteFile(dir+"/fpm.conf", []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-n", "-F", "-y", dir+"/fpm.conf")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() }()
	pid := strconv.Itoa(cmd.Process.Pid)
	raw, err := os.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	group := strings.TrimPrefix(strings.TrimSpace(string(raw)), "0::")
	svc := Service{Config: Config{Run: RunCommand}}
	check := func(want uint64) {
		t.Helper()
		for j := 0; j < 60; j++ {
			var m core.PHPPoolMetrics
			svc.samplePHPQueue(context.Background(), sock, pid, group, &m)
			if m.ListenQueue != nil && *m.ListenQueue == want && *m.ListenQueueLen == 16 && m.Workers != nil && *m.Workers == 1 {
				t.Logf("queue=%d backlog=16 workers=1", want)
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("queue did not reach %d", want)
	}
	check(0)
	a, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	check(1)
	b.Close()
	a.Close()
	check(0)
}
