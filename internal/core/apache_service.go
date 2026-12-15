package core

import (
	"context"
	"encoding/hex"
	"net/http"
	"time"
)

type ApacheServiceRequest struct {
	Tuning   *ApacheTuning `json:"tuning,omitempty"`
	Action   string        `json:"action"`
	Revision string        `json:"revision"`
}
type ApacheServiceReceipt struct {
	Tuning     ApacheTuning `json:"tuning"`
	Customized bool         `json:"customized"`
	State      string       `json:"state"`
	Release    string       `json:"release"`
	PID        int          `json:"pid"`
	Revision   string       `json:"revision"`
	Action     string       `json:"action"`
}

func (in ApacheServiceRequest) Valid() bool {
	if in.Action == "tune" {
		if in.Tuning == nil || !in.Tuning.Valid() {
			return false
		}
	} else if in.Tuning != nil {
		return false
	}
	switch in.Action {
	case "tune", "reset-tuning", "check", "start", "stop", "reload", "restart":
		_, err := hex.DecodeString(in.Revision)
		return len(in.Revision) == 64 && err == nil
	}
	return false
}

func (a *Server) apacheService(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, e := a.Store.UserAccess(u.ID)
	if e != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, 403, "服务操作限完整主机管理员")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, 400, "服务接口不接受查询参数")
		return
	}
	var body any
	var in ApacheServiceRequest
	if r.Method == "POST" {
		if !decode(w, r, &in) {
			return
		}
		if !in.Valid() {
			fail(w, 400, "操作或服务版本无效")
			return
		}
		body = in
		if a.Store.Audit(u.Username, "apache.service."+in.Action, "panel-apache", "requested") != nil {
			fail(w, 503, "无法记录操作，未执行")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	var out ApacheServiceReceipt
	err := a.Executor.Call(ctx, r.Method, "/v1/apache/service", body, &out)
	valid := err == nil && out.Action == in.Action && len(out.Revision) == 64 && out.Release != "" &&
		((out.State == "active" && out.PID > 1) || ((out.State == "inactive" || out.State == "failed") && out.PID == 0))
	switch in.Action {
	case "tune":
		valid = valid && out.State == "active" && out.Customized && out.Tuning == *in.Tuning
	case "reset-tuning":
		valid = valid && out.State == "active" && !out.Customized
	case "start", "restart", "reload":
		valid = valid && out.State == "active"
	case "stop":
		valid = valid && out.State == "inactive"
	}
	if body != nil {
		result := "unconfirmed"
		if valid {
			result = "verified"
		}
		if a.Store.Audit(u.Username, "apache.service."+in.Action, "panel-apache", result) != nil {
			fail(w, 503, "结果记录失败，请重新核对服务状态")
			return
		}
	}
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if !valid {
		fail(w, 502, "Apache 服务回执无法核对")
		return
	}
	send(w, 200, out)
}
