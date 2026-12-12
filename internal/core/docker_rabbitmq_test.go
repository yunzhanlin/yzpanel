package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/appcatalog"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRabbitMQQueueVHostAcceptsOneLiteralName(t *testing.T) {
	if actual, err := RabbitMQQueueVHost("vhosts_only=1"); err != nil || actual != "" {
		t.Fatalf("inventory request: got %q, %v", actual, err)
	}
	for _, name := range []string{"/", "运营/队列+通知", "--name-with-leading-dashes", "staff?department=ops"} {
		raw := url.Values{"vhost": {name}}.Encode()
		if actual, err := RabbitMQQueueVHost(raw); err != nil || actual != name {
			t.Fatalf("name %q: got %q, %v", name, actual, err)
		}
	}
	for _, raw := range []string{"vhost=", "vhost=/&vhost=x", "vhost=/&filter=y", "vhost=%ff", "vhost=%0A", "vhosts_only=0",
		"vhosts_only=1&vhost=/", "vhosts_only=1&vhosts_only=1", "vhost=" + strings.Repeat("x", 256)} {
		if _, err := RabbitMQQueueVHost(raw); err == nil {
			t.Fatalf("unexpectedly accepted %q", raw)
		}
	}
}

func TestRabbitMQQueueScopeKeepsSeparateQueryLiteralAndUnambiguous(t *testing.T) {
	name := "隔离 space/--literal"
	raw := url.Values{"queues_only": {"1"}, "vhost": {name}}.Encode()
	if got, only, err := RabbitMQQueueScope(raw); err != nil || !only || got != name {
		t.Fatalf("unexpected queue scope: %q, %t, %v", got, only, err)
	}
	for _, rejected := range []string{"queues_only=1", "queues_only=0&vhost=/", "queues_only=1&vhost=/&vhost=x",
		"queues_only=1&vhost=/&vhosts_only=1", "queues_only=1&queues_only=1&vhost=/"} {
		if _, _, err := RabbitMQQueueScope(rejected); err == nil {
			t.Fatalf("accepted ambiguous request %s", rejected)
		}
	}
}

func TestRabbitMQQueueHTTPRejectsUnauthorizedAndForeignReports(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "rabbitmq-workspace-admin", "admin", nil)
	viewer := accessUser(t, store, "rabbitmq-workspace-viewer", "viewer", []string{"overview"})
	a, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	project := ID()
	route := "/api/docker/projects/" + project + "/rabbitmq-queues"
	report := RabbitMQQueueReport{ProjectID: project, ObservedAt: Now(), VHosts: []string{"/"}, VHost: "/", Queues: []RabbitMQQueueRow{}}
	reads := 0
	expectedQuery := "vhost=%2F"
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != "/v1/docker/projects/"+project+"/rabbitmq-queues" ||
			req.URL.RawQuery != expectedQuery || req.Body != nil {
			t.Fatal("unexpected request to executor", req.Method, req.URL)
		}
		reads++
		raw, _ := json.Marshal(report)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}}
	if w := request("GET", route, "", nil, ""); w.Code != 401 {
		t.Fatal("anonymous read allowed", w.Code)
	}
	if w := request("GET", route, "", viewerCookie, viewerCSRF); w.Code != 403 {
		t.Fatal("viewer read allowed", w.Code)
	}
	if w := request("GET", route+"?vhost=%2F&vhost=other", "", cookie, csrf); w.Code != 400 {
		t.Fatal("ambiguous vhost accepted", w.Code)
	}
	if w := request("GET", route, "", cookie, csrf); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("authenticated observation failed", w.Code, w.Body.String())
	}
	inventoryRoute := route + "?vhosts_only=1"
	if w := request("GET", inventoryRoute, "", viewerCookie, viewerCSRF); w.Code != 403 {
		t.Fatal("viewer inventory read allowed", w.Code)
	}
	expectedQuery = "vhosts_only=1"
	report.VHost = ""
	report.VHosts = []string{"/", "ops"}
	if w := request("GET", inventoryRoute, "", cookie, csrf); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Body.String(), `"virtual_hosts":["/","ops"]`) {
		t.Fatal("authenticated inventory failed", w.Code, w.Body.String())
	}
	report.Queues = []RabbitMQQueueRow{{Name: "unexpected"}}
	if w := request("GET", inventoryRoute, "", cookie, csrf); w.Code != 502 {
		t.Fatal("inventory response contained queues", w.Code, w.Body.String())
	}
	expectedQuery = "queues_only=1&vhost=%2F"
	report.VHost = "/"
	report.Queues = []RabbitMQQueueRow{}
	if w := request("GET", route+"?"+expectedQuery, "", cookie, csrf); w.Code != 502 {
		t.Fatal("queue-only response claimed unrelated virtual hosts", w.Code, w.Body.String())
	}
	report.VHosts = []string{"/"}
	if w := request("GET", route+"?"+expectedQuery, "", cookie, csrf); w.Code != 200 {
		t.Fatal("isolated queue result refused", w.Code, w.Body.String())
	}
	expectedQuery = "vhost=%2F"
	report.VHost = "/"
	report.Queues = []RabbitMQQueueRow{}
	report.ProjectID = ID()
	if w := request("GET", route, "", cookie, csrf); w.Code != 502 {
		t.Fatal("foreign report accepted", w.Code, w.Body.String())
	}
	if reads != 6 {
		t.Fatal("unexpected native reads", reads)
	}
}

func TestRabbitMQ440RequiresFixedSignedRecipe(t *testing.T) {
	manifest := appcatalog.Manifest{ID: "rabbitmq", Version: rabbitMQ440AppVersion, Risk: "maintained",
		Delivery: appcatalog.Delivery{Provider: "compose", Target: RabbitMQ440Template,
			Image: dockerRabbitMQ440Image, ManageRoute: "docker"}}
	if err := validateRegistryComposeDelivery(manifest); err != nil {
		t.Fatal(err)
	}
	password := strings.Repeat("a", 64)
	compose := rabbitMQCompose(RabbitMQ440Template, 15672, password)
	if !RabbitMQ440ComposeMatches(compose, 15672, password) ||
		!strings.Contains(compose, "    image: "+manifest.Delivery.Image+"\n") {
		t.Fatal("store template does not use the signed image")
	}
	for _, altered := range []string{
		strings.Replace(compose, dockerRabbitMQ440Image, dockerRabbitMQImage, 1),
		strings.Replace(compose, "127.0.0.1:", "0.0.0.0:", 1),
		strings.Replace(compose, "data:/var/lib/rabbitmq", "earlier_data:/var/lib/rabbitmq", 1),
	} {
		if RabbitMQ440ComposeMatches(altered, 15672, password) {
			t.Fatal("accepted an altered installation recipe")
		}
	}
	manifest.Delivery.Image = dockerRabbitMQImage
	if validateRegistryComposeDelivery(manifest) == nil ||
		MatchesPanelRabbitMQImage(RabbitMQ440Template, dockerRabbitMQImage) ||
		MatchesPanelRabbitMQImage(RabbitMQLegacyTemplate, dockerRabbitMQ440Image) {
		t.Fatal("matched the wrong broker image to the template")
	}
	manifest.Delivery.Image, manifest.Version = dockerRabbitMQ440Image, "4.1-compat1"
	if validateRegistryComposeDelivery(manifest) == nil {
		t.Fatal("accepted an earlier application version with the new image")
	}
}

func TestRabbitMQRegistryKeepsOldInstanceVisibleAlongside440(t *testing.T) {
	old, current := ID(), ID()
	executor := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/runtimes":
			_, _ = w.Write([]byte(`{"installed":[]}`))
		case "/v1/software":
			_, _ = w.Write([]byte(`[]`))
		case "/v1/docker/projects":
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": []map[string]any{
				{"id": old, "template_id": RabbitMQLegacyTemplate, "state": "running",
					"services": 1, "running": 1, "healthy": 1, "images": []string{dockerRabbitMQImage}},
				{"id": current, "template_id": RabbitMQ440Template, "state": "running",
					"services": 1, "running": 1, "healthy": 1, "images": []string{dockerRabbitMQ440Image}},
			}})
		default:
			w.WriteHeader(404)
		}
	})
	server := &Server{Executor: executor, Store: testStore(t)}
	rows := server.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{
		{ID: "rabbitmq", Version: rabbitMQ440AppVersion, Provider: "compose", Target: RabbitMQ440Template, Stage: "ready"},
	}})
	got := rows[0]
	if !got.Installed || !got.Healthy || !got.UpdateAvailable || got.UpdateSupported || got.UpdateKind != "compose-review" {
		t.Fatal("missing old instance migration notice", got)
	}
	if len(got.Instances) != 2 || got.Instances[0].ID != old ||
		got.Instances[0].Version != "4.1.4" || !got.Instances[0].UpdateAvailable ||
		got.Instances[1].ID != current || got.Instances[1].Version != "4.4.0" || got.Instances[1].UpdateAvailable {
		t.Fatal("mixed the old and new broker versions", got.Instances)
	}
}

func TestRabbitMQMigrationComposeBindsOriginalEndpointAndExistingVolume(t *testing.T) {
	password, job := strings.Repeat("3", 64), strings.Repeat("7", 32)
	original := rabbitMQCompose(RabbitMQLegacyTemplate, 25672, password)
	got, err := RabbitMQMigratedCompose(original, 25672, job)
	want := strings.Replace(original, dockerRabbitMQImage, dockerRabbitMQ440Image, 1)
	want = strings.Replace(want, "  data: {}\n", "  data:\n    external: true\n    name: panel_rabbitmq_"+job+"\n", 1)
	if err != nil || got != want || RabbitMQ440ComposeMatches(got, 25672, password) {
		t.Fatal("migrated Compose did not bind the original ports, hostname, credentials, and exact copied volume")
	}
	if _, err := RabbitMQMigratedCompose(original, 25673, job); err == nil {
		t.Fatal("accepted different endpoint")
	}
	if _, err := RabbitMQMigratedCompose(original, 25672, "../different-volume"); err == nil {
		t.Fatal("accepted an external volume override")
	}
}

func TestRabbitMQQueueDeclarationRequiresOriginalVirtualHostAndType(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "rabbit-declare-admin", "admin", nil)
	viewer := accessUser(t, store, "rabbit-declare-viewer", "viewer", []string{"overview"})
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	project := ID()
	route := "/api/docker/projects/" + project + "/rabbitmq-queues"
	input := RabbitMQQueueDeclaration{VHost: "运营/消息", Name: "订单.events", Type: "quorum"}
	raw, _ := json.Marshal(input)
	report := RabbitMQQueueDeclarationReport{RabbitMQQueueDeclaration: input, ProjectID: project, ObservedAt: Now()}
	count := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		var actual RabbitMQQueueDeclaration
		if r.Method != http.MethodPost || r.URL.Path != "/v1/docker/projects/"+project+"/rabbitmq-queues" ||
			r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&actual) != nil || actual != input {
			t.Errorf("unsafe RabbitMQ declaration target: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		count++
		_ = json.NewEncoder(w).Encode(report)
	})
	if got := request(http.MethodPost, route, string(raw), viewerCookie, viewerCSRF); got.Code != http.StatusForbidden {
		t.Fatalf("viewer declared a queue: %d", got.Code)
	}
	for _, invalid := range []string{
		`{"virtual_host":"..","name":"events","type":"classic"}`,
		`{"virtual_host":"/","name":"amq.forbidden","type":"classic"}`,
		`{"virtual_host":"/","name":"events","type":"arbitrary"}`,
		`{"virtual_host":"/","name":"events","type":"classic","auto_delete":true}`,
	} {
		if got := request(http.MethodPost, route, invalid, cookie, csrf); got.Code != http.StatusBadRequest {
			t.Fatalf("unsafe declaration returned %d: %s", got.Code, invalid)
		}
	}
	if got := request(http.MethodPost, route, string(raw), cookie, csrf); got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("valid declaration returned %d: %s", got.Code, got.Body.String())
	}
	report.VHost = "different"
	if got := request(http.MethodPost, route, string(raw), cookie, csrf); got.Code != http.StatusBadGateway || count != 2 {
		t.Fatalf("foreign queue receipt returned %d after %d declarations", got.Code, count)
	}
}
