//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
)

// Only the existing authenticated local executor transport reaches these
// routes. A future Core action must persist this request before its one POST;
// these endpoints do not re-enqueue the original database restore operation.
func mysqlWholeRecoveryRoutes(m *http.ServeMux) {
	mysqlWholeRecoveryRoutesUsing(m, StartMySQLWholeRecoveryWorker, InspectMySQLWholeRecoveryWorker, InspectMySQLWholeRecoveryRequest)
	mysqlWholeRecoveryCompletionRoutesUsing(m, CompleteMySQLWholeRecoveryData)
}

func mysqlWholeRecoveryRoutesUsing(m *http.ServeMux, start func(context.Context, string, MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error), inspect func(context.Context, string) (MySQLWholeRecoveryWorkStatus, error), request func(context.Context, string, string) (MySQLWholeRecoveryWorkStatus, error)) {
	m.HandleFunc("GET /v1/databases/jobs/{id}/restore-recovery/requests/{request}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !core.ValidID(r.PathValue("id")) || !core.ValidID(r.PathValue("request")) || r.ContentLength != 0 || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "原恢复请求检查只接受固定job/request"})
			return
		}
		s, e := request(r.Context(), r.PathValue("id"), r.PathValue("request"))
		if errors.Is(e, os.ErrNotExist) {
			respond(w, 404, map[string]string{"error": "原恢复请求尚无持久工作意图"})
			return
		}
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, s)
	})
	m.HandleFunc("GET /v1/databases/jobs/{id}/restore-recovery", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !core.ValidID(r.PathValue("id")) || r.ContentLength != 0 || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "原恢复检查只接受固定原任务ID"})
			return
		}
		s, e := inspect(r.Context(), r.PathValue("id"))
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, s)
	})
	m.HandleFunc("POST /v1/databases/jobs/{id}/restore-recovery", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !core.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "原恢复工作只接受固定原任务ID"})
			return
		}
		var req MySQLWholeRecoveryRequest
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if !readJSON(w, r, &req) {
			return
		}
		if !core.ValidID(req.ID) || req.AfterWorker != "" && !core.ValidID(req.AfterWorker) || !validMySQLPrivilegeSHA(req.OperationSHA) {
			respond(w, 400, map[string]string{"error": "原恢复请求身份、前次工作或操作摘要无效"})
			return
		}
		s, e := start(r.Context(), r.PathValue("id"), req)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 202, s)
	})
}
