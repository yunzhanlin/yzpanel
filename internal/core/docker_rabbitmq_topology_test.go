package core

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

func TestRabbitMQTopologyChecksScopeAndNativeReceipt(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "rabbit-topology-admin", "admin", nil)
	viewer := accessUser(t, store, "rabbit-topology-viewer", "viewer", []string{"overview"})
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	id := ID()
	vhost := "/验收+路由"
	path := "/api/docker/projects/" + id + "/rabbitmq-topology"
	query := url.Values{"vhost": {vhost}}.Encode()
	yes, no := true, false
	out := RabbitMQTopology{
		ProjectID: id, VHost: vhost, ObservedAt: Now(),
		Exchanges: []RabbitMQExchange{{Name: "", Type: "direct", Durable: &yes, AutoDelete: &no, Internal: &no}},
		Bindings:  []RabbitMQBinding{{Destination: "owned", Kind: "queue", RoutingKey: "message", Arguments: json.RawMessage(`[["x-match", "longstr", "all"]]`)}},
	}
	reads := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+id+"/rabbitmq-topology" || r.URL.RawQuery != query {
			t.Errorf("unexpected scope %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reads++
		_ = json.NewEncoder(w).Encode(out)
	})
	if w := request(http.MethodGet, path+"?"+query, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer outside Docker permissions returned %d", w.Code)
	}
	for _, query := range []string{"", "?vhosts_only=1", "?vhost=foo&vhost=bar"} {
		if w := request(http.MethodGet, path+query, "", cookie, csrf); w.Code != http.StatusBadRequest {
			t.Fatalf("ambiguous scope %q returned %d", query, w.Code)
		}
	}
	if w := request(http.MethodGet, path+"?"+query, "", cookie, csrf); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authorized read failed: %d %s", w.Code, w.Body)
	}
	out.VHost = "/other"
	if w := request(http.MethodGet, path+"?"+query, "", cookie, csrf); w.Code != http.StatusBadGateway || reads != 2 {
		t.Fatalf("foreign report returned %d after %d reads", w.Code, reads)
	}
}
