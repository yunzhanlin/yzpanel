//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestMySQLDiagnosticSampleRequiresMatchingInstance(t *testing.T) {
	id := strings.Repeat("1", 32)
	server := core.DatabaseServer{ID: id, ReleaseID: "mysql-8.4.13.1", Port: 13306}
	data := "/srv/panel/mysql/" + id + "/data/"
	socket := "/run/panel-mysql-" + id + "/mysql.sock"
	slowName := data + "fixture-slow.log"
	rows := "\nmax_connections\t20\nlong_query_time\t10.000000\nlog_bin\tOFF\nlog_output\tFILE\nslow_query_log_file\t" + slowName + "\nUptime\t600\nThreads_connected\t2\nUnknown\tprivate\nSlow_queries\t-5\nrequire_secure_transport\tOFF\nCurrent_tls_version\tTLSv1.2,TLSv1.3\nSsl_server_not_before\tDec  5 14:00:00 2026 GMT\nSsl_server_not_after\tinvalid"
	for _, tc := range []struct {
		name, actualPort, state string
	}{{"matched", "13306", "ready"}, {"other instance", "13307", "identity_mismatch"}} {
		t.Run(tc.name, func(t *testing.T) {
			out := core.MySQLDiagnostics{Settings: map[string]string{}, Counters: map[string]string{}}
			path := parseMySQLDiagnosticSample(server, strings.Join([]string{"8.4.13", tc.actualPort, data, socket}, "\t")+rows, &out)
			if out.SampleState != tc.state {
				t.Fatalf("sample state %q, want %q", out.SampleState, tc.state)
			}
			if tc.state == "ready" {
				if len(out.Settings) != 4 || path != slowName || out.Settings["log_output"] != "FILE" || out.Settings["max_connections"] != "20" || len(out.Counters) != 2 || out.Counters["threads_connected"] != "2" {
					t.Fatalf("unexpected sample %+v", out)
				}
				if transport := out.Transport; transport == nil || transport.Required == nil || *transport.Required ||
					strings.Join(transport.Protocols, ",") != "TLSv1.2,TLSv1.3" || transport.NotBefore == nil || transport.NotAfter != nil {
					t.Fatalf("TLS context was lost or invalid certificate data accepted: %+v", transport)
				}
			} else if len(out.Settings)+len(out.Counters) != 0 || path != "" || out.Transport != nil {
				t.Fatal("unverified instance returned measurements")
			}
		})
	}
}

func TestMySQLDiagnosticErrorLogUsesBoundedRegularFile(t *testing.T) {
	id := strings.Repeat("1", 32)
	root := t.TempDir()
	logs := filepath.Join(root, id, "logs")
	if err := os.MkdirAll(logs, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	path := filepath.Join(logs, "error.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 40000)+"\nlatest entry\n"), 0600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	text, truncated, err := readMySQLErrorLogAt(dir, id, uid)
	if err != nil || !truncated || text != "latest entry" {
		t.Fatalf("unexpected error log %q, truncated=%v, err=%v", text, truncated, err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	for _, link := range []func(string, string) error{os.Link, os.Symlink} {
		if err := link(path+".old", path); err != nil {
			t.Fatal(err)
		}
		if text, _, err := readMySQLErrorLogAt(dir, id, uid); err == nil || text != "" {
			t.Fatal("linked log was accepted")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMySQLSlowLogConfinesFileToSelectedInstance(t *testing.T) {
	id := strings.Repeat("1", 32)
	for _, tc := range []struct {
		path, directory, file string
	}{
		{"node-1-slow.log", "data", "node-1-slow.log"},
		{mysqlDir(id) + "/logs/slow.log", "logs", "slow.log"},
		{mysqlDir(id) + "/data/node-1-slow.log", "data", "node-1-slow.log"},
		{mysqlDir(strings.Repeat("2", 32)) + "/data/node-1-slow.log", "", ""},
		{"/tmp/node-1-slow.log", "", ""},
		{mysqlDir(id) + "/data/../logs/node-1-slow.log", "", ""},
		{"../node-1-slow.log", "", ""},
		{mysqlDir(id) + "/logs/error.log", "", ""},
	} {
		directory, name, ok := mysqlSlowLogLocation(id, tc.path)
		if ok != (tc.file != "") || name != tc.file || directory != tc.directory {
			t.Fatalf("unexpected mapping for %s: %q %q %t", tc.path, directory, name, ok)
		}
	}

	root := t.TempDir()
	folder := filepath.Join(root, id, "data")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	leaf := filepath.Join(folder, "node-1-slow.log")
	if err := os.WriteFile(leaf, []byte("# Query_time: 0.5\nSELECT 1;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	if text, truncated, err := readMySQLDiagnosticLogAt(dir, id, "data", "node-1-slow.log", uid); err != nil || truncated || !strings.Contains(text, "SELECT 1;") {
		t.Fatalf("unable to read own slow log: %s %t %v", text, truncated, err)
	}
	if err := os.Rename(leaf, leaf+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(leaf+".saved", leaf); err != nil {
		t.Fatal(err)
	}
	if text, _, err := readMySQLDiagnosticLogAt(dir, id, "data", "node-1-slow.log", uid); err == nil || text != "" {
		t.Fatal("slow log symlink was accepted")
	}
}
