package core

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestMongoDBDocumentPreviewKeepsReadOnlyScope(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mongo-document-admin", "admin", nil)
	delegate := accessUser(t, store, "mongo-document-delegate", "admin", []string{"docker"})
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	id := ID()
	route := "/api/docker/projects/" + id + mongoDBDocumentRoute
	in := MongoDBCreateCollection{Database: "验收", Collection: "记录.2026"}
	out := MongoDBDocumentPreview{
		ProjectID: id, Database: in.Database, Collection: in.Collection, ObservedAt: Now(),
		Documents: []json.RawMessage{json.RawMessage(`{"amount":{"$numberLong":"9007199254740993"}}`)},
	}
	reads := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		var actual MongoDBCreateCollection
		if r.Method != http.MethodPost || r.URL.Path != "/v1/docker/projects/"+id+mongoDBDocumentRoute ||
			r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&actual) != nil || actual != in {
			t.Errorf("unexpected MongoDB preview request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reads++
		_ = json.NewEncoder(w).Encode(out)
	})
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if w := request(http.MethodPost, route, string(data), delegateCookie, delegateCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("delegated administrator received status %d", w.Code)
	}
	for _, data := range []string{
		`{"database":"admin","collection":"users"}`,
		`{"database":"qa","collection":"system.profile"}`,
		`{"database":"qa","collection":"records","filter":{}}`,
	} {
		if w := request(http.MethodPost, route, data, cookie, csrf); w.Code != http.StatusBadRequest {
			t.Fatalf("out-of-scope request received status %d", w.Code)
		}
	}
	w := request(http.MethodPost, route, string(data), cookie, csrf)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Body.String(), `"$numberLong":"9007199254740993"`) {
		t.Fatalf("preview lost its BSON representation or no-store policy: %d %s", w.Code, w.Body.String())
	}
	out.Collection = "different"
	if w := request(http.MethodPost, route, string(data), cookie, csrf); w.Code != http.StatusBadGateway || reads != 2 {
		t.Fatalf("mismatched receipt received status %d after %d reads", w.Code, reads)
	}
}

func TestMongoDBDocumentPreviewChecksDocumentAndByteCaps(t *testing.T) {
	valid := MongoDBDocumentPreview{Documents: []json.RawMessage{json.RawMessage(`{"nested":{"KEY":1,"key":2}}`)}}
	if !valid.ValidDocuments() {
		t.Fatal("valid BSON document fields were refused")
	}
	for _, document := range []string{`null`, `[]`, `{"unfinished":`, `{"large":"` + strings.Repeat("x", MongoDBDocumentPreviewBytes) + `"}`} {
		out := MongoDBDocumentPreview{Documents: []json.RawMessage{json.RawMessage(document)}}
		if out.ValidDocuments() {
			t.Fatal("non-object, malformed, or oversized document was accepted")
		}
	}
	valid.Omitted = MongoDBDocumentPreviewLimit
	if valid.ValidDocuments() {
		t.Fatal("preview accepted a result beyond its sample limit")
	}
}
