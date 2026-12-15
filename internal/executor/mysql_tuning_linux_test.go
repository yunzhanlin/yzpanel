//go:build linux

package executor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestMySQLTuningRequiresPhysicalInstanceAndPersistedReceipt(t *testing.T) {
	instance := strings.Repeat("a", 32)
	server := core.DatabaseServer{ID: instance, ReleaseID: "mysql-8.4.13.1", Port: 3307}
	on := uint64(1)
	max, threshold, slow := "152", "0.125000", "ON"
	observation := mysqlTuningObservation{
		Version: "8.4.13", Port: 3307, DataDir: mysqlDir(instance) + "/data/", Socket: mysqlSocket(instance),
		ServerUUID: "00000000-0000-0000-0000-000000000000", PersistedGlobalsLoad: 1,
		SlowLog: &on, LongTime: threshold, MaxConnections: 152, SavedSlowLog: &slow, SavedLongTime: &threshold, SavedMaxConnections: &max,
	}
	decode := func(observed mysqlTuningObservation) (core.MySQLTuning, error) {
		raw, _ := json.Marshal(observed)
		out, _, err := parseMySQLTuning(server, string(raw))
		return out, err
	}
	got, err := decode(observation)
	micros := uint64(125000)
	req := core.MySQLTuningRequest{ReleaseID: server.ReleaseID, ExpectedRevision: strings.Repeat("b", 64), Setting: "long_query_time", Value: &micros}
	if err != nil || !got.Confirms(server, req) || mysqlTuningStatement(req) != "SET PERSIST long_query_time = 0.125000;\n" {
		t.Fatal("did not verify exact fractional settings", got, err)
	}
	notPersisted := observation
	notPersisted.SavedLongTime = nil
	got, err = decode(notPersisted)
	if err != nil || got.Confirms(server, req) {
		t.Fatal("runtime-only setting was treated as persistent", got, err)
	}
	runtimeReq := req
	runtimeReq.RuntimeOnly = true
	if !got.Confirms(server, runtimeReq) || mysqlTuningStatement(runtimeReq) != "SET GLOBAL long_query_time = 0.125000;\n" {
		t.Fatal("runtime tuning rejected")
	}
	runtimeReq.Setting = "require_secure_transport"
	runtimeReq.Value = &on
	if runtimeReq.Valid() {
		t.Fatal("unrelated runtime setting admitted")
	}
	secure := "ON"
	withTLS := observation
	withTLS.SecureTransport = &on
	withTLS.SavedSecureTransport = &secure
	tlsRequest := core.MySQLTuningRequest{ReleaseID: server.ReleaseID, ExpectedRevision: strings.Repeat("b", 64), Setting: "require_secure_transport", Value: &on}
	got, err = decode(withTLS)
	if err != nil || !got.Confirms(server, tlsRequest) || mysqlTuningStatement(tlsRequest) != "SET PERSIST require_secure_transport = 1;\n" {
		t.Fatal("did not confirm the effective and persisted TLS policy", got, err)
	}
	withTLS.SavedSecureTransport = nil
	got, err = decode(withTLS)
	if err != nil || got.Confirms(server, tlsRequest) {
		t.Fatal("runtime-only TLS policy was treated as persistent", got, err)
	}
	other := observation
	other.Socket = mysqlSocket(strings.Repeat("f", 32))
	if _, err := decode(other); err == nil {
		t.Fatal("foreign server socket accepted")
	}
	other = observation
	other.PersistedGlobalsLoad = 0
	if _, err := decode(other); err == nil {
		t.Fatal("disabled persisted settings accepted")
	}
	for _, raw := range []string{"3.", "0.1234567", "31536000.000001", "1e-2", "-0.125"} {
		if _, err := mysqlTuningDecimalSeconds(raw); err == nil {
			t.Fatal("malformed decimal accepted", raw)
		}
	}
}

func TestMySQLTuningNativeCommandAndRestart(t *testing.T) {
	id := os.Getenv("PANEL_QA_MYSQL_TUNING_ID")
	phase := os.Getenv("PANEL_QA_MYSQL_TUNING_PHASE")
	if id == "" {
		t.Skip("requires owned native MySQL tuning fixture")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa857clean-u22amd" || os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("MySQL tuning requires owned isolated guest")
	}
	manifest, err := readMySQL(id)
	if err != nil || !manifest.Ready || manifest.Server.ReleaseID != "mysql-8.4.13.1" || manifest.Server.Name != "QA "+id {
		t.Fatal("MySQL fixture manifest does not match this test", err)
	}
	if want := os.Getenv("PANEL_QA_MYSQL_TUNING_SCHEMA"); want != "" {
		got, err := mysqlQuery(t.Context(), manifest.Server, "SELECT @@performance_schema;\n")
		if err != nil || got != want {
			t.Fatalf("unexpected fixture performance_schema %q: %v", got, err)
		}
		t.Log("confirmed native Performance Schema mode:", got)
	}
	mux := http.NewServeMux()
	mysqlTuning(mux)
	mysqlDiagnosticsRoutes(mux)
	path := "/v1/databases/instances/" + id + "/tuning"
	call := func(method, path, body string, wanted int) string {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if w.Code != wanted {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	read := func() core.MySQLTuning {
		t.Helper()
		var value core.MySQLTuning
		body := call("GET", path, "", 200)
		if err := json.Unmarshal([]byte(body), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	apply := func(before core.MySQLTuning, key string, value uint64) core.MySQLTuning {
		t.Helper()
		in := core.MySQLTuningRequest{ReleaseID: manifest.Server.ReleaseID, ExpectedRevision: before.Revision, Setting: key, Value: &value}
		body, _ := json.Marshal(in)
		result := call("POST", path, string(body), 200)
		var after core.MySQLTuning
		if err := json.Unmarshal([]byte(result), &after); err != nil || !after.Confirms(manifest.Server, in) {
			t.Fatal("native persisted result did not match", result, err)
		}
		return after
	}
	original := read()
	switch phase {
	case "save":
		if !original.SlowLogFileVerified || original.Values["slow_query_log"] != 0 {
			t.Fatal("expected fresh slow-log file fixture", original)
		}
		latest := apply(original, "long_query_time", 125000)
		latest = apply(latest, "max_connections", 137)
		apply(latest, "slow_query_log", 1)
		oldValue := uint64(16)
		old, _ := json.Marshal(core.MySQLTuningRequest{ReleaseID: manifest.Server.ReleaseID, ExpectedRevision: original.Revision, Setting: "max_connections", Value: &oldValue})
		call("POST", path, string(old), 409)
		if _, err := mysqlQuery(t.Context(), manifest.Server, "SELECT SLEEP(0.2);\n"); err != nil {
			t.Fatal(err)
		}
		log := call("GET", "/v1/databases/instances/"+id+"/diagnostics?error_log=1", "", 200)
		if !strings.Contains(log, "SELECT SLEEP(0.2)") {
			t.Fatal("selected MySQL instance did not emit its actual slow entry", log)
		}
	case "after-restart":
		for key, value := range map[string]uint64{"long_query_time": 125000, "max_connections": 137, "slow_query_log": 1} {
			if original.Values[key] != value || original.Persisted[key] != value {
				t.Fatal("persisted tuning result lost after restart", key, original)
			}
		}
		out, err := mysqlQuery(t.Context(), manifest.Server, "SELECT data FROM tuning_qa.retained;\n")
		if err != nil || out != "retained-business-record" {
			t.Fatal("original fixture data did not survive", out, err)
		}
		apply(original, "slow_query_log", 0)
	default:
		t.Fatal("unsupported fixture phase")
	}
}

func TestConsoleTuningBoundsAndReceipts(t *testing.T) {
	id := strings.Repeat("c", 32)
	server := core.DatabaseServer{ID: id, ReleaseID: "mysql-8.4.13.1", Port: 3307}
	for _, tc := range []struct {
		key      string
		min, max uint64
	}{
		{"wait_timeout", 1, 31536000},
		{"interactive_timeout", 1, 31536000},
		{"connect_timeout", 2, 31536000},
		{"net_read_timeout", 1, 31536000},
		{"net_write_timeout", 1, 31536000},
		{"thread_cache_size", 0, 16384},
		{"table_open_cache", 1, 524288},
	} {
		val := tc.max
		req := core.MySQLTuningRequest{ReleaseID: server.ReleaseID, ExpectedRevision: strings.Repeat("b", 64), Setting: tc.key, Value: &val}
		val = tc.max + 1
		if req.Valid() || mysqlTuningStatement(req) != "" {
			t.Fatal("above maximum", tc.key)
		}
		if tc.min > 0 {
			val = tc.min - 1
			if req.Valid() {
				t.Fatal("below minimum", tc.key)
			}
		}
		val = tc.min
		if !req.Valid() {
			t.Fatal(tc.key)
		}
		val = tc.max
		on := uint64(1)
		saved := strconv.FormatUint(val, 10)
		observation := mysqlTuningObservation{Version: "8.4.13", Port: 3307, DataDir: mysqlDir(id) + "/data/", Socket: mysqlSocket(id), ServerUUID: id, PersistedGlobalsLoad: 1, SlowLog: &on, LongTime: "1.000000", MaxConnections: 80,
			Extra: map[string]uint64{tc.key: val}, SavedExtra: map[string]*string{tc.key: &saved}}
		raw, _ := json.Marshal(observation)
		out, _, err := parseMySQLTuning(server, string(raw))
		if err != nil || !out.Confirms(server, req) || mysqlTuningStatement(req) != "SET PERSIST "+tc.key+" = "+saved+";\n" {
			t.Fatal(tc.key, err)
		}
		delete(out.Persisted, tc.key)
		if out.Confirms(server, req) {
			t.Fatal("missing persisted value", tc.key)
		}
		req.Setting = "unknown"
		if mysqlTuningStatement(req) != "" {
			t.Fatal("unrecognized setting")
		}
	}
}

func TestMySQLBufferBounds(t *testing.T) {
	for _, tc := range []struct {
		name            string
		min, max, block uint64
	}{
		{"sort_buffer_size", 32768, 16777216, 1024}, {"read_buffer_size", 8192, 16777216, 1024},
		{"read_rnd_buffer_size", 1024, 16777216, 1024}, {"join_buffer_size", 1024, 16777216, 1024},
		{"binlog_cache_size", 4096, 16777216, 4096}, {"tmp_table_size", 1024, 268435456, 1024},
	} {
		for _, n := range []uint64{tc.min - 1, tc.min, tc.min + 1, tc.max, tc.max + 1} {
			req := core.MySQLTuningRequest{ReleaseID: "mysql-8.4.13.1", ExpectedRevision: strings.Repeat("a", 64), Setting: tc.name, Value: &n}
			if (mysqlTuningStatement(req) != "") != (n >= tc.min && n <= tc.max && n%tc.block == 0) {
				t.Fatal(tc.name, n)
			}
		}
	}
}
