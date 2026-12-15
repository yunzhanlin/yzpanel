package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestApacheServiceControlRequiresAdminAndCSRF(t *testing.T) {
	s := testStore(t)
	admin := accessUser(t, s, "apache-svc-admin", "admin", nil)
	viewer := accessUser(t, s, "apache-svc-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, s)
	ac, at := login(admin.Username)
	vc, vt := login(viewer.Username)
	const path = "/api/runtimes/apache/service"
	req := ApacheServiceRequest{Action: "reload", Revision: Hash("snapshot")}
	data, _ := json.Marshal(req)
	calls := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/apache/service" {
			t.Error(r.URL.Path)
		}
		calls++
		json.NewEncoder(w).Encode(ApacheServiceReceipt{Action: "reload", Revision: Hash("new"), Release: "apache-2.4.71", State: "active", PID: 2468})
	})
	if w := call("POST", path, string(data), vc, vt); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("POST", path, string(data), ac, ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("POST", path, `{"action":"stop"}`, ac, at); w.Code != 400 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	if w := call("POST", path, string(data), ac, at); w.Code != 200 || calls != 1 {
		t.Fatal(w.Code, calls)
	}
}
