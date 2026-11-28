package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"time"
)

// The HTTP surface selects only fixed updater verbs. No command, URL, path,
// trust key or installer argument is accepted from a browser request.
func (s *Service) panelUpdateRoutes(m *http.ServeMux) {
	const program = "/opt/panel/current/updater/github-update.py"
	run := func(r *http.Request, args []string, out any) error {
		var body string
		var err error
		if args[0] == "update" {
			body, err = s.Config.RunWait(r.Context(), 45*time.Second, "/usr/bin/python3", append([]string{program}, args...)...)
		} else {
			body, err = s.Config.Run(r.Context(), "/usr/bin/python3", append([]string{program}, args...)...)
		}
		if err != nil {
			return err
		}
		if len(body) > 32768 {
			return errors.New("update receipt exceeds limit")
		}
		return json.Unmarshal([]byte(body), out)
	}
	for _, verb := range []string{"status", "check", "requests/{id}"} {
		m.HandleFunc("GET /v1/panel-update/"+verb, func(w http.ResponseWriter, r *http.Request) {
			args := []string{verb}
			if verb == "requests/{id}" {
				id := r.PathValue("id")
				if !core.ValidID(id) {
					respond(w, 400, map[string]string{"error": "invalid original update request"})
					return
				}
				args = []string{"request", id}
			}
			if verb == "check" {
				var out core.PanelUpdateRelease
				if err := run(r, args, &out); err != nil {
					respond(w, 503, map[string]string{"error": "release check unavailable"})
					return
				}
				respond(w, 200, out)
				return
			}
			var out core.PanelUpdateStatus
			if err := run(r, args, &out); err != nil {
				respond(w, 503, map[string]string{"error": "original update status unavailable"})
				return
			}
			respond(w, 200, out)
		})
	}
	m.HandleFunc("POST /v1/panel-update", func(w http.ResponseWriter, r *http.Request) {
		var in core.PanelUpdateRequest
		if !readJSON(w, r, &in) {
			return
		}
		if !in.Valid() {
			respond(w, 400, map[string]string{"error": "invalid checked update request"})
			return
		}
		var out core.PanelUpdateStatus
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
		defer cancel()
		if err := run(r.WithContext(ctx), []string{"update", "--request-id", in.RequestID, "--expected-version", in.Version, "--expected-current", in.Current}, &out); err != nil {
			respond(w, 409, map[string]string{"error": "original update unconfirmed; inspect without redispatch"})
			return
		}
		respond(w, 202, out)
	})
}
