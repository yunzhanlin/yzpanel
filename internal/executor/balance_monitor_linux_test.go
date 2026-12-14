package executor

import (
	"context"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBalanceBusinessTraffic(t *testing.T) {
	if os.Getenv("YZ_PRIVATE_LB_TEST") != "1" {
		t.Skip("requires isolated Nginx")
	}
	d, err := os.MkdirTemp("/var/tmp", "yzlb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	if err = os.Chmod(d, 0755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := &Service{}
	go svc.listenBalance(ctx, d+"/traffic.sock")
	for i := 0; i < 100 && svc.balanceStats.started() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if svc.balanceStats.started() == 0 {
		t.Fatal("socket unavailable")
	}
	backend := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(250 * time.Millisecond)
			if r.URL.Path == "/fail" {
				w.WriteHeader(500)
			}
			io.WriteString(w, "ok")
		}))
	}
	a, b := backend(), backend()
	defer a.Close()
	defer b.Close()
	in := lbFixtureInput()
	in.Nodes[0].Address = a.Listener.Addr().String()
	in.Nodes[1].Address = b.Listener.Addr().String()
	v := loadBalanceEntry{Metrics: true, Format: 1, Revision: 1, Domain: in.Domain, Port: in.Port, Nodes: in.Nodes}
	body, e := renderLoadBalanceEntry(v)
	if e != nil {
		t.Fatal(e)
	}
	conf := "daemon off; master_process off; pid " + d + "/pid; error_log stderr; events {} http { " + strings.ReplaceAll(body, balanceSocket, d+"/traffic.sock") + " }"
	if e = os.WriteFile(d+"/nginx.conf", []byte(conf), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/usr/sbin/nginx", "-p", d, "-c", d+"/nginx.conf")
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	url := fmt.Sprintf("http://127.0.0.1:%d", v.Port)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for i := 0; i < 60; i++ {
		resp, e := client.Get(url + loadBalanceProbePath(v.Domain))
		if e == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	var wg sync.WaitGroup
	for _, path := range []string{"/ok", "/ok", "/fail"} {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			r, e := client.Get(url + path)
			if e != nil {
				t.Error(e)
				return
			}
			defer r.Body.Close()
			io.Copy(io.Discard, r.Body)
		}(path)
	}
	time.Sleep(120 * time.Millisecond)
	live := balanceConnections()[v.Port]
	rows := []core.BalanceMetric{{Port: v.Port}, {Port: v.Port, Address: v.Nodes[0].Address}, {Port: v.Port, Address: v.Nodes[1].Address}}
	attachActive(rows)
	if rows[0].Active == nil || *rows[0].Active != 3 {
		t.Errorf("expected three live upstream sockets, got %+v", rows)
	}

	wg.Wait()
	time.Sleep(120 * time.Millisecond)
	key := loadBalanceID(v.Domain) + ":1:"
	c := svc.balanceStats.snapshot(key)
	t.Logf("active=%d business=%+v", live, c)
	if live != 3 || c.Requests != 3 || c.Errors != 1 || c.Samples != 3 || c.Peak != 3 || c.TotalMS < 600 {
		t.Fail()
	}
	if svc.balanceStats.snapshot(key+in.Nodes[0].Address).Requests+svc.balanceStats.snapshot(key+in.Nodes[1].Address).Requests != 3 {
		t.Fail()
	}
}

func TestDiskCleanupTrashRestorePurge(t *testing.T) {
	f, site := fileFixture(t)
	path := site + "/public/demo.tmp"
	if e := os.WriteFile(path, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	listing, e := f.List("", "")
	if e != nil || listing["entries"].([]core.FileEntry)[0].Path != "demo.tmp" {
		t.Fatal(e, listing)
	}
	for _, action := range []string{"restore", "purge"} {
		v, e := f.Action(core.FileAction{Action: "trash", Path: "demo.tmp"})
		if e != nil {
			t.Fatal(e)
		}
		item := v.(core.TrashEntry)
		if _, e = f.Action(core.FileAction{Action: action, TrashID: item.ID}); e != nil {
			t.Fatal(e)
		}
		if action == "restore" {
			if b, e := os.ReadFile(path); e != nil || string(b) != "fixture" {
				t.Fatal("restore failed")
			}
		}
	}
	rows, e := f.Trash()
	if e != nil || len(rows) != 0 {
		t.Fatal("trash not empty", e)
	}
}

func TestBalanceInstalledMonitorReadOnly(t *testing.T) {
	if os.Getenv("YZ_INSTALLED_MONITOR_CHECK") != "1" {
		t.Skip("requires separate signed installation")
	}
	s := New(Config{SitesDir: "/srv/panel/sites", ConfDir: "/etc/panel/sites-enabled", StateDir: "/var/lib/panel-executor", NginxBin: "/usr/sbin/nginx"})
	if s.loadBalanceHealthVersion() != "1.9.0" {
		t.Fatal("native signed identity unavailable")
	}
	req := httptest.NewRequest("GET", "/v1/balance-monitor", nil)
	w := httptest.NewRecorder()
	s.readBalanceMonitor(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if _, err := s.loadBalanceAlertFeed(req); err != nil {
		t.Fatal(err)
	}
}
