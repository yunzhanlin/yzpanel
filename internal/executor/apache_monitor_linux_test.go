package executor

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestApacheMonitorLogBounds(t *testing.T) {
	now := time.Date(2026, 12, 15, 1, 10, 0, 0, time.UTC)
	path := t.TempDir() + "/access"
	sample := func(minute, code string) string {
		return "127.0.0.1 - - [15/Dec/2026:01:" + minute + ":00 +0000] \"GET / HTTP/1.1\" " + code + " 15\n"
	}
	if e := os.WriteFile(path, []byte(sample("01", "500")+sample("06", "200")+sample("07", "404")+sample("08", "503")+"partial"), 0600); e != nil {
		t.Fatal(e)
	}
	row := apacheTrafficTail(path, "example.test", now)
	if !row.Available || !row.Partial || row.Requests != 3 || row.Errors != 1 || row.ServerErrors != 1 || row.Bytes != 45 {
		t.Fatal(row)
	}
	if e := os.Symlink(path, path+"-link"); e != nil {
		t.Fatal(e)
	}
	if apacheTrafficTail(path+"-link", "example.test", now).Available {
		t.Fatal("symlink")
	}
	cfg := "# managed by panel\nLoadModule rewrite_module path\n<VirtualHost 127.0.0.1:19080>\n  ServerName example.test\n  CustomLog /var/log/apache2/panel-" + strings.Repeat("a", 32) + ".access.log combined\n</VirtualHost>\n"
	mods, sites, err := apacheMonitorConfig([]byte(cfg))
	if err != nil || len(sites) != 1 || len(mods) != 1 {
		t.Fatal(err, sites, mods)
	}
}
func TestApacheMonitorInstalled(t *testing.T) {
	if os.Getenv("YZ_APACHE_READ") != "1" {
		t.Skip("only on installed host")
	}
	s := New(Config{StateDir: "/var/lib/panel-executor", SitesDir: "/srv/panel/sites", ConfDir: "/etc/panel/sites-enabled", NginxBin: "/usr/sbin/nginx"})
	w := httptest.NewRecorder()
	s.apacheMonitor(w, httptest.NewRequest("GET", "/v1/apache/monitor", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"MainPID"`) || !strings.Contains(w.Body.String(), `"mpm_event"`) {
		t.Fatal(w.Code)
	}
}

func TestApacheMonitorPrivateData(t *testing.T) {
	conf := apacheGlobalSettings([]byte("Listen 127.0.0.1:19080\nSetEnv PASS hidden\n<VirtualHost *>\nServerName private.example"))
	if conf != "Listen 127.0.0.1:19080" {
		t.Fatal(conf)
	}
	path := t.TempDir() + "/errors"
	line := "[Tue Dec 15 12:10:05.123456 2026] [core:error] [pid 34:tid 2] [client 127.0.0.1:9090] AH00123: private\n"
	if err := os.WriteFile(path, []byte(strings.Repeat(line, 120)+"partial"), 0600); err != nil {
		t.Fatal(err)
	}
	rows, ok := apacheRecentErrors(path)
	if !ok || len(rows) != 100 || len(rows[0]) != 4 || rows[0]["code"] != "AH00123" || rows[0]["level"] != "error" {
		t.Fatal("invalid error header")
	}
	if err := os.Symlink(path, path+"-link"); err != nil {
		t.Fatal(err)
	}
	if _, ok = apacheRecentErrors(path + "-link"); ok {
		t.Fatal("followed symlink")
	}
}
