package core

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

func (s *Store) RecoveryExports() ([]RecoveryExport, error) {
	rows, err := s.DB.Query(`SELECT id FROM recovery_exports ORDER BY created_at DESC,rowid DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	out := []RecoveryExport{}
	for _, id := range ids {
		v, err := s.RecoveryExport(id)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (a *Server) reconcileRecoveryExport(ctx context.Context, v RecoveryExport) RecoveryExport {
	if v.State == "succeeded" || v.State == "failed" || a.Executor == nil {
		return v
	}
	var status RecoveryExport
	if a.Executor.Call(ctx, http.MethodGet, "/v1/recovery-exports/"+v.ID, nil, &status) == nil {
		if a.Store.RecordRecoveryExportObservation(status) == nil {
			if got, err := a.Store.RecoveryExport(v.ID); err == nil {
				return got
			}
		}
	}
	return v
}

func RunRecoveryExportWorker(ctx context.Context, s *Store, ex *ExecutorClient) {
	if ex == nil {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			items, err := s.RecoveryExports()
			if err != nil {
				continue
			}
			for _, v := range items {
				if v.State != "reserved" && v.State != "running" {
					continue
				}
				var status RecoveryExport
				if ex.Call(ctx, http.MethodGet, "/v1/recovery-exports/"+v.ID, nil, &status) == nil {
					_ = s.RecordRecoveryExportObservation(status)
				}
			}
		}
	}
}

func (a *Server) recoveryExportRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/backups/recovery-exports/{id}/preview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			Passphrase string `json:"passphrase"`
		}
		if !decode(w, r, &in) {
			return
		}
		v, err := a.Store.ValidateRecoveryExportResume(r.PathValue("id"), in.Passphrase)
		if err != nil || v.State != "succeeded" {
			fail(w, 409, "请输入已完成集合原来的恢复密码")
			return
		}
		var report RecoveryExportPreview
		err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/recovery-exports/"+v.ID+"/preview", RecoveryExportPreviewRequest{Export: v, Passphrase: in.Passphrase}, &report)
		in.Passphrase = ""
		if err != nil || !ValidRecoveryExportPreview(v, report) {
			_ = a.Store.Audit(u.Username, "recovery.export.preview", v.ID, "failed")
			fail(w, 409, "集合认证或身份核验失败，原文件已保留")
			return
		}
		_ = a.Store.Audit(u.Username, "recovery.export.preview", v.ID, "success")
		send(w, 200, report)
	}))
	m.HandleFunc("GET /api/backups/recovery-exports", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		items, err := a.Store.RecoveryExports()
		if err != nil {
			fail(w, 500, "读取恢复集合失败")
			return
		}
		for i, v := range items {
			items[i] = a.reconcileRecoveryExport(r.Context(), v)
		}
		send(w, 200, map[string]any{"exports": items})
	}))
	m.HandleFunc("POST /api/backups/recovery-exports", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			SnapshotID string `json:"snapshot_id"`
			NativeWAF  bool   `json:"native_waf"`
			Passphrase string `json:"passphrase"`
		}
		if !decode(w, r, &in) {
			return
		}
		v, err := a.Store.ReserveRecoveryExport(in.SnapshotID, in.NativeWAF, in.Passphrase, r.Header.Get("Idempotency-Key"), u.Username)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		if v.State == "succeeded" || v.State == "failed" {
			send(w, 202, v)
			return
		}
		var status RecoveryExport
		if a.Executor == nil {
			in.Passphrase = ""
			v.Error = "执行服务暂不可用，请查看同一任务"
			send(w, 202, v)
			return
		}
		err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/recovery-exports", RecoveryExportRequest{ID: v.ID, Backup: v.Backup, NativeWAF: v.NativeWAF, Passphrase: in.Passphrase}, &status)
		in.Passphrase = ""
		if err == nil {
			if err = a.Store.RecordRecoveryExportStatus(status); err == nil {
				v, _ = a.Store.RecoveryExport(v.ID)
			}
		}
		// A lost response is uncertain execution, not authorization to allocate
		// another ID. GET/repeated same request will reconcile this reservation.
		if err != nil {
			v = recoveryExportDispatchError(v, err, "执行状态暂未确认，请查看同一任务；需要继续时重新输入原恢复密码")
			_ = a.Store.RecordRecoveryExportStatus(v)
		}
		send(w, 202, v)
	}))
	m.HandleFunc("POST /api/backups/recovery-exports/{id}/resume", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			Passphrase string `json:"passphrase"`
		}
		if !decode(w, r, &in) {
			return
		}
		v, err := a.Store.ValidateRecoveryExportResume(r.PathValue("id"), in.Passphrase)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		if v.State == "succeeded" || v.State == "failed" {
			send(w, 202, v)
			return
		}
		if a.Executor == nil {
			fail(w, 503, "执行服务暂不可用，请保留同一任务")
			return
		}
		var status RecoveryExport
		err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/recovery-exports", RecoveryExportRequest{ID: v.ID, Backup: v.Backup, NativeWAF: v.NativeWAF, Passphrase: in.Passphrase}, &status)
		in.Passphrase = ""
		if err == nil {
			if err = a.Store.RecordRecoveryExportStatus(status); err == nil {
				v, _ = a.Store.RecoveryExport(v.ID)
			}
		}
		if err != nil {
			v = recoveryExportDispatchError(v, err, "执行状态暂未确认，请继续查看同一任务")
			_ = a.Store.RecordRecoveryExportStatus(v)
		}
		send(w, 202, v)
	}))
	m.HandleFunc("GET /api/backups/recovery-exports/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		v, err := a.Store.RecoveryExport(r.PathValue("id"))
		if err != nil {
			fail(w, 404, "恢复集合不存在")
			return
		}
		send(w, 200, a.reconcileRecoveryExport(r.Context(), v))
	}))
	m.HandleFunc("GET /api/backups/recovery-exports/{id}/download", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		v, err := a.Store.RecoveryExport(r.PathValue("id"))
		if err != nil {
			fail(w, 404, "恢复集合不存在")
			return
		}
		v = a.reconcileRecoveryExport(r.Context(), v)
		if v.State != "succeeded" {
			fail(w, 409, "恢复集合尚未完整生成并核验")
			return
		}
		q := url.Values{"bytes": {strconv.FormatInt(v.Bytes, 10)}, "sha256": {v.SHA256}}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
		sent, err := a.proxyStream(w, r, "/v1/recovery-exports/"+v.ID+"/download?"+q.Encode(), 30*time.Minute)
		result := "success"
		if err != nil {
			result = "failed"
			if !sent {
				fail(w, 502, "恢复集合下载未完成")
			}
		}
		_ = a.Store.Audit(u.Username, "recovery.export.download", v.ID, result)
	}))
}
