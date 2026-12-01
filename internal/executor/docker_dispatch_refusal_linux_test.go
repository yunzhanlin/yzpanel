//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"local/panel/internal/core"
)

func TestDockerMutationGuardIdentifiesComposeRequestBeforeDispatch(t *testing.T) {
	op := composeProjectRequest{
		JobID: core.ID(), ProjectID: core.ID(), Action: "create", Name: "qa-guard",
		Compose: "services:\n  test:\n    image: nginx:stable\n",
	}
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	handler := dockerMutationHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("blocked request invoked submission", r.URL.Path)
	}))
	for _, path := range []string{"/v1/docker/projects/jobs", "/v1/docker/jobs"} {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(raw))
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, req)
		var body map[string]string
		if reply.Code != http.StatusConflict || json.Unmarshal(reply.Body.Bytes(), &body) != nil {
			t.Fatal(reply.Code, reply.Body.String())
		}
		if path == "/v1/docker/projects/jobs" {
			if body["code"] != core.ComposeDispatchRefusedCode || body["operation_id"] != op.JobID {
				t.Fatal("missing exact refusal identity", body)
			}
		} else if body["code"] != "" || body["operation_id"] != "" {
			t.Fatal("ambiguous reply carried a Compose dispatch receipt", body)
		}
	}
}
