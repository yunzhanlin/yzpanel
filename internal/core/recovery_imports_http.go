package core

import (
	"net/http"
	"net/url"
	"time"
)

func (a *Server) recoveryImportRoutes(m *http.ServeMux) {
	a.recoveryExecutionRoutes(m)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		method := method
		m.HandleFunc(method+" /api/backups/recovery-imports/{id}/precheck", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			id := r.PathValue("id")
			if !ValidID(id) {
				fail(w, 404, "原导入不存在")
				return
			}
			var input any
			if method == http.MethodPost {
				var in struct {
					Passphrase string `json:"passphrase"`
				}
				if !decode(w, r, &in) {
					return
				}
				if len(in.Passphrase) < 12 || len(in.Passphrase) > 256 {
					fail(w, 400, "恢复密码应为12–256个字符")
					return
				}
				input = in
			}
			var out RecoveryImportPrecheck
			if err := a.Executor.Call(r.Context(), method, "/v1/recovery-imports/"+id+"/precheck", input, &out); err != nil || out.ID != id || !ValidRecoveryImportPrecheck(out) {
				fail(w, 409, "原预检回执不可核对，原材料已保留")
				return
			}
			// A receipt may be hours old. Give the UI a current server clock
			// without changing the authenticated, persisted precheck receipt.
			response := struct {
				RecoveryImportPrecheck
				ServerTime string `json:"server_time"`
			}{out, Now()}
			if method == http.MethodPost {
				_ = a.Store.Audit(u.Username, "recovery.import.precheck", id, "submitted")
				send(w, 202, response)
			} else {
				send(w, 200, response)
			}
		}))
	}

	m.HandleFunc("POST /api/backups/recovery-imports/{id}/verify", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		id := r.PathValue("id")
		var in struct{}
		if !decode(w, r, &in) {
			return
		}
		if !ValidID(id) {
			fail(w, 404, "原导入不存在")
			return
		}
		var out RecoveryImport
		if err := a.Executor.Call(r.Context(), http.MethodPost, "/v1/recovery-imports/"+id+"/verify", in, &out); err != nil || !ValidRecoveryImport(out) || out.ID != id {
			fail(w, 409, "原摘要核验任务不可继续")
			return
		}
		send(w, 202, out)
	}))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		method := method
		m.HandleFunc(method+" /api/backups/recovery-imports/{id}/stage", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			id := r.PathValue("id")
			if !ValidID(id) {
				fail(w, 404, "导入任务不存在")
				return
			}
			var input any
			if method == http.MethodPost {
				var in struct {
					Passphrase string `json:"passphrase"`
				}
				if !decode(w, r, &in) {
					return
				}
				if len(in.Passphrase) < 12 || len(in.Passphrase) > 256 {
					fail(w, 400, "恢复密码应为12–256个字符")
					return
				}
				input = in
			}
			var out RecoveryImportStage
			if err := a.Executor.Call(r.Context(), method, "/v1/recovery-imports/"+id+"/stage", input, &out); err != nil || out.ID != id || !ValidRecoveryImportStage(out) {
				fail(w, 409, "原认证任务不可核对，原材料已保留")
				return
			}
			if method == http.MethodPost {
				_ = a.Store.Audit(u.Username, "recovery.import.stage", id, "submitted")
				send(w, 202, out)
			} else {
				send(w, 200, out)
			}
		}))
	}
	m.HandleFunc("GET /api/backups/recovery-imports", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var out struct {
			Imports []RecoveryImport `json:"imports"`
		}
		if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/recovery-imports", nil, &out); err != nil {
			fail(w, 409, "导入列表不可核对")
			return
		}
		for _, v := range out.Imports {
			if !ValidRecoveryImport(v) {
				fail(w, 409, "导入列表身份无效")
				return
			}
		}
		send(w, 200, out)
	}))
	m.HandleFunc("POST /api/backups/recovery-imports", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in RecoveryImport
		if !decode(w, r, &in) {
			return
		}
		in.Received, in.State = 0, "receiving"
		in.CreatedAt, in.UpdatedAt = "", ""
		if !ValidRecoveryImport(in) {
			fail(w, 400, "集合编号、文件名、长度或摘要无效")
			return
		}
		var out RecoveryImport
		if err := a.Executor.Call(r.Context(), http.MethodPost, "/v1/recovery-imports", in, &out); err != nil {
			fail(w, 409, "集合导入登记失败，请核对同一任务编号")
			return
		}
		if !ValidRecoveryImport(out) || out.ID != in.ID || out.Name != in.Name || out.Bytes != in.Bytes || out.SHA256 != in.SHA256 {
			fail(w, 409, "集合登记身份不一致")
			return
		}
		_ = a.Store.Audit(u.Username, "recovery.import.reserve", in.ID, "success")
		send(w, 202, out)
	}))
	m.HandleFunc("GET /api/backups/recovery-imports/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		id := r.PathValue("id")
		if !ValidID(id) {
			fail(w, 404, "集合导入不存在")
			return
		}
		var out RecoveryImport
		if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/recovery-imports/"+id, nil, &out); err != nil || !ValidRecoveryImport(out) || out.ID != id {
			fail(w, 409, "集合导入回执不可核对")
			return
		}
		send(w, 200, out)
	}))
	m.HandleFunc("POST /api/backups/recovery-imports/{id}/upload", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		id := r.PathValue("id")
		q := r.URL.Query()
		if !ValidID(id) || len(q) != 2 || len(q["offset"]) != 1 || len(q["sha256"]) != 1 || r.ContentLength < 1 || r.ContentLength > RecoveryImportChunkMax {
			fail(w, 400, "集合分块编号或长度无效")
			return
		}
		ctrl := http.NewResponseController(w)
		_ = ctrl.SetReadDeadline(time.Now().Add(5 * time.Minute))
		_ = ctrl.SetWriteDeadline(time.Now().Add(5 * time.Minute))
		r.Body = http.MaxBytesReader(w, r.Body, RecoveryImportChunkMax)
		sent, err := a.proxyStream(w, r, "/v1/recovery-imports/"+id+"/upload?"+url.Values{"offset": {q.Get("offset")}, "sha256": {q.Get("sha256")}}.Encode(), 5*time.Minute)
		result := "success"
		if err != nil {
			result = "failed"
			if !sent {
				fail(w, 502, "集合分块传输中断，请读取原编号进度")
			}
		}
		_ = a.Store.Audit(u.Username, "recovery.import.upload", id, result)
	}))
}
