package core

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (a *Server) panelAccessRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/panel-access", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		v, e := a.Store.PanelAccess()
		if e != nil {
			fail(w, 500, "读取面板访问设置失败")
			return
		}
		send(w, 200, v)
	}))
	m.HandleFunc("POST /api/panel-access/preview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in PanelAccess
		if !decode(w, r, &in) {
			return
		}
		a.panelAccessMu.Lock()
		defer a.panelAccessMu.Unlock()
		v, e := a.Store.ValidatePanelAccess(in)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		v.Revision++
		var result PanelAccessApplyResult
		e = a.Executor.Call(r.Context(), http.MethodPost, "/v1/panel-access/preview", PanelAccessApplyRequest{Config: v}, &result)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 200, result)
	}))
	m.HandleFunc("PUT /api/panel-access", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in PanelAccess
		if !decode(w, r, &in) {
			return
		}
		a.panelAccessMu.Lock()
		defer a.panelAccessMu.Unlock()
		v, e := a.Store.ValidatePanelAccess(in)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		previous, e := a.Store.PanelAccess()
		if e != nil {
			fail(w, 500, "读取原面板访问设置失败")
			return
		}
		if v.Revision != previous.Revision {
			fail(w, 409, "面板访问设置已变化，请刷新后重试")
			return
		}
		applied := v
		applied.Revision++
		operationID := ID()
		finalize := func(expected string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var result PanelAccessApplyResult
			if err := a.Executor.Call(ctx, http.MethodPost, "/v1/panel-access/finalize", PanelAccessFinalizeRequest{OperationID: operationID}, &result); err != nil {
				return err
			}
			if expected != "" && result.Status != expected {
				return fmt.Errorf("入口确认状态为%s，需要核对", result.Status)
			}
			return nil
		}
		if v.HTTPSEnabled {
			material, e := a.Store.CertificateMaterial(v.CertificateID)
			if e != nil {
				fail(w, 409, e.Error())
				return
			}
			var installed Certificate
			if e = a.Executor.Call(r.Context(), http.MethodPost, "/v1/certificates/install", material, &installed); e != nil {
				fail(w, 409, e.Error())
				return
			}
		}
		var result PanelAccessApplyResult
		if e = a.Executor.Call(r.Context(), http.MethodPost, "/v1/panel-access/apply", PanelAccessApplyRequest{Config: applied, OperationID: operationID}, &result); e != nil {
			_ = finalize("")
			fail(w, 409, e.Error())
			return
		}
		updated, e := a.commitAppliedPanelAccess(r.Context(), operationID, v, u.Username)
		if e != nil {
			if restoreErr := finalize("rolled_back"); restoreErr != nil {
				fail(w, 409, e.Error()+"；原入口恢复仍待核验："+restoreErr.Error())
				return
			}
			fail(w, 409, e.Error())
			return
		}
		if e = finalize("committed"); e != nil {
			fail(w, 503, "入口设置已保存，后台恢复状态待核验，请稍后刷新")
			return
		}
		send(w, 200, updated)
	}))

	m.HandleFunc("POST /api/panel-access/login-limits/reset", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if err := a.Store.Audit(u.Username, "toolbox.login-limits.reset", "panel", "success"); err != nil {
			fail(w, 500, "审计保存失败")
			return
		}
		a.mu.Lock()
		a.loginAdmissions = a.loginAdmissions[:0]
		for key := range a.attempts {
			if strings.HasPrefix(key, "login:") {
				delete(a.attempts, key)
			}
		}
		a.mu.Unlock()
		send(w, 200, map[string]bool{"ok": true})
	}))
}
