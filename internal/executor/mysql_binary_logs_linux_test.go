//go:build linux

package executor

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestMySQLBinaryLogInventoryBoundedRecentFiles(t *testing.T) {
	id := strings.Repeat("a", 32)
	server := core.DatabaseServer{ID: id, ReleaseID: "mysql-8.4.13.1", Port: 3307}
	raw := fmt.Sprintf(`{"version":"8.4.13","port":3307,"data_dir":"%s/data/","socket":"%s","server_uuid":"80413413-1000-1000-1000-000000000001","enabled":1,"expiry_seconds":2592000,"automatic_expiry":1}`, mysqlDir(id), mysqlSocket(id))
	identity, err := parseMySQLBinaryLogStatus(server, raw)
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	for count := 1; count <= 253; count++ {
		fmt.Fprintf(&logs, "panel-bin.%06d\t64\tNo\n", count)
	}
	out, err := listMySQLBinaryLogInventory(server, identity, logs.String())
	if err != nil || out.TotalLogs != 253 || out.TotalBytes != 253*64 ||
		len(out.Files) != 200 || out.Files[0].Name != "panel-bin.000253" || out.Files[199].Name != "panel-bin.000054" {
		t.Fatal("incorrect bounded server inventory", out.TotalLogs, out.TotalBytes, err)
	}
	wrong := strings.Replace(raw, mysqlSocket(id), mysqlSocket(strings.Repeat("b", 32)), 1)
	if _, err := parseMySQLBinaryLogStatus(server, wrong); err == nil {
		t.Fatal("accepted a different instance")
	}
	for _, invalid := range []string{"../foreign.000001\t64\tNo", "log.000001\t0\tNo", "log.000001\t64\tMaybe"} {
		if _, err := listMySQLBinaryLogInventory(server, identity, invalid); err == nil {
			t.Fatal("accepted invalid log metadata", invalid)
		}
	}
}

func TestMySQLBinaryLogsNative(t *testing.T) {
	id := os.Getenv("PANEL_QA_MYSQL_TUNING_ID")
	if id == "" {
		t.Skip("requires owned temporary MySQL service")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa857clean-u22amd" || os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("expected owned AMD64 MySQL fixture")
	}
	m, err := readMySQL(id)
	if err != nil || m.Server.Name != "QA "+id {
		t.Fatal("unknown instance")
	}
	mode := os.Getenv("PANEL_QA_MYSQL_BINARY_LOGS")
	if mode == "enabled" {
		if _, err := mysqlQuery(t.Context(), m.Server, "FLUSH BINARY LOGS;\n"); err != nil {
			t.Fatal("fixture could not rotate native logs", err)
		}
	}
	out, err := sampleMySQLBinaryLogs(t.Context(), id)
	if err != nil || !out.Valid(m.Server) {
		t.Fatal("unable to read native log metadata", err)
	}
	switch mode {
	case "enabled":
		if !out.Enabled || out.TotalLogs < 2 || out.ExpirySeconds != 604800 || !out.AutomaticExpiry ||
			!strings.HasPrefix(out.Files[0].Name, "panel-bin.") || out.TotalBytes == 0 {
			t.Fatal("expected physical binary log metadata", out)
		}
	case "disabled":
		if out.Enabled || out.TotalLogs != 0 || len(out.Files) != 0 {
			t.Fatal("disabled binary logging misreported", out)
		}
	default:
		t.Fatal("unsupported fixture mode")
	}
	t.Logf("observed real MySQL binary logging %s with %d native files", mode, out.TotalLogs)
}

func TestMySQLBinaryLogRetentionNative(t *testing.T) {
	id := os.Getenv("PANEL_QA_MYSQL_TUNING_ID")
	phase := os.Getenv("PANEL_QA_MYSQL_BINLOG_RETENTION")
	if id == "" || phase == "" {
		t.Skip("requires owned native MySQL fixture")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa857clean-u22amd" || os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("requires private AMD64 QA")
	}
	instance, err := readMySQL(id)
	if err != nil || !instance.Ready || instance.Server.Name != "QA "+id {
		t.Fatal("unknown private test instance", err)
	}
	mux := http.NewServeMux()
	mysqlTuning(mux)
	path := "/v1/databases/instances/" + id + "/tuning"
	request := func(method, body string, status int) core.MySQLTuning {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("native tuning got %d: %s", w.Code, w.Body)
		}
		var out core.MySQLTuning
		if status == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("invalid tuning response")
		}
		return out
	}
	const setting = "binlog_expire_logs_seconds"
	value := uint64(172800)
	current := request(http.MethodGet, "", http.StatusOK)
	body := func(revision string) string {
		raw, err := json.Marshal(core.MySQLTuningRequest{ReleaseID: instance.Server.ReleaseID,
			ExpectedRevision: revision, Setting: setting, Value: &value})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	switch phase {
	case "disabled":
		if _, available := current.Values[setting]; available {
			t.Fatal("retention available with binary logs disabled")
		}
		request(http.MethodPost, body(current.Revision), http.StatusConflict)
		return
	case "save":
		if current.Values[setting] != 604800 {
			t.Fatal("initial server option not observed")
		}
		request(http.MethodPost, body(strings.Repeat("e", 64)), http.StatusConflict)
		current = request(http.MethodPost, body(current.Revision), http.StatusOK)
	case "restart":
	default:
		t.Fatal("unknown native phase")
	}
	if current.Values[setting] != value || current.Persisted[setting] != value {
		t.Fatal("binary log expiry was not applied and persisted")
	}
	out, err := sampleMySQLBinaryLogs(t.Context(), id)
	if err != nil || !out.Enabled || !out.AutomaticExpiry || uint64(out.ExpirySeconds) != value || out.TotalLogs < 2 {
		t.Fatal("physical binary log inventory did not confirm the settings", err)
	}
	retained, err := mysqlQuery(t.Context(), instance.Server, "SELECT data FROM tuning_qa.retained;\n")
	if err != nil || retained != "retained-business-record" {
		t.Fatal("original test data lost", err)
	}
	t.Logf("retention %s: live and persisted %d seconds, %d physical binary logs, original business data retained", phase, value, out.TotalLogs)
}
