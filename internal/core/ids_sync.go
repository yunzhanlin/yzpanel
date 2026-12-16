package core

import (
	"net/http"
	"strings"
	"time"
)

type idsSyncView struct {
	Grant    string `json:"grant_id"`
	Expires  int64  `json:"expires"`
	Revision int64  `json:"revision"`
	Sequence uint64 `json:"sequence"`
	Checked  int64  `json:"checked"`
	Request  string `json:"request_id"`
	State    string `json:"state"`
}

func (a *Server) idsSyncRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/software/network-threat-detection/sync-grant", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			Action  string `json:"action"`
			Confirm string `json:"confirm"`
		}
		access, err := a.Store.UserAccess(u.ID)
		if err != nil || !fullAdministrator(access) {
			fail(w, 403, "仅完整管理员可签发")
			return
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Action != "issue" && in.Action != "revoke" || in.Confirm != "IDS "+in.Action {
			fail(w, 400, "请确认授权操作")
			return
		}
		if in.Action == "issue" && !a.idsInstalled(r.Context()) {
			fail(w, 409, "请先核对应用状态")
			return
		}
		tx, err := a.Store.DB.Begin()
		if err != nil {
			fail(w, 503, "授权存储不可用")
			return
		}
		defer tx.Rollback()
		access, err = readUserAccess(tx, u.ID)
		if err != nil || !fullAdministrator(access) {
			fail(w, 403, "授权已变化")
			return
		}
		secret := ""
		var expires int64
		if in.Action == "issue" {
			secret = Token()
			expires = time.Now().Unix() + 1800
			var revision int64
			if tx.QueryRow("SELECT revision FROM ids_rule_schedule WHERE id=1 AND enabled=1").Scan(&revision) != nil {
				fail(w, 409, "请先开启规则自动下载")
				return
			}
			_, err = tx.Exec("INSERT OR REPLACE INTO ids_sync_grant(id,digest,actor,expires,revision) VALUES(1,?,?,?,?)", Hash(secret), u.ID, expires, revision)
		} else {
			_, err = tx.Exec("DELETE FROM ids_sync_grant WHERE id=1")
		}
		if err == nil {
			_, err = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,?,?)", u.ID, "network.ids.grant."+in.Action, "network-threat-detection", "succeeded", Now())
		}
		if err != nil || tx.Commit() != nil {
			fail(w, 409, "授权未保存")
			return
		}
		send(w, 200, map[string]any{"token": secret, "expires": expires})
	}))
	m.HandleFunc("GET /api/platform-maintenance/ids", a.idsSyncRequest)
	m.HandleFunc("POST /api/platform-maintenance/ids", a.idsSyncRequest)
}

func (a *Server) idsSyncRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := r.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")
	if len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Cookie") != "" || token == auth || !platformMaintenanceSHA.MatchString(token) || r.URL.RawQuery != "" {
		fail(w, 403, "仅接受独立 IDS 同步授权")
		return
	}
	var in struct {
		Request  string `json:"request_id"`
		Revision int64  `json:"revision"`
		Grant    string `json:"grant_id"`
	}
	if r.Method == "POST" {
		if !decode(w, r, &in) {
			return
		}
		if !ValidID(in.Request) || in.Revision <= 0 || in.Grant != Hash(token) {
			fail(w, 400, "同步请求不匹配")
			return
		}
	}
	var view idsSyncView
	view.Grant = Hash(token)
	tx, err := a.Store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503, "暂时无法核对授权")
		return
	}
	defer tx.Rollback()
	var actor, result string
	var submitted, due int64
	now := time.Now().Unix()
	err = tx.QueryRow(`SELECT g.actor,g.expires,g.request,g.submitted,s.revision,s.checked,s.sequence,s.result,s.due
 FROM ids_sync_grant g JOIN ids_rule_schedule s ON g.id=s.id AND g.revision=s.revision
 WHERE s.enabled=1 AND g.digest=? AND g.expires>?`, view.Grant, now).Scan(&actor, &view.Expires, &view.Request, &submitted, &view.Revision, &view.Checked, &view.Sequence, &result, &due)
	if err != nil {
		fail(w, 403, "授权无效或已失效")
		return
	}
	access, err := readUserAccess(tx, actor)
	if err != nil || !fullAdministrator(access) {
		fail(w, 403, "原授权已失效")
		return
	}
	view.State = "ready"
	if result == "正在检查" && due > now {
		view.State = "busy"
	}
	if r.Method == "POST" {
		if in.Revision != view.Revision || view.Request != "" && view.Request != in.Request {
			fail(w, 409, "授权已使用或设置已变更")
			return
		}
		if view.Request == "" {
			if view.State == "busy" {
				fail(w, 409, "主机正在检查规则")
				return
			}
			view.Request = in.Request
			submitted = now
			_, err = tx.Exec("UPDATE ids_sync_grant SET request=?,submitted=? WHERE id=1", view.Request, now)
			if err == nil {
				_, err = tx.Exec("UPDATE ids_rule_schedule SET due=0,result='等待云控检查' WHERE id=1")
			}
			if err == nil {
				_, err = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,?,?)", actor, "network.ids.sync", view.Request, "queued", Now())
			}
			if err != nil {
				fail(w, 409, "同步任务未提交")
				return
			}
			result = "等待云控检查"
		}
	}
	if view.Request != "" {
		view.State = "queued"
		if view.Checked >= submitted && result != "正在检查" && result != "等待云控检查" {
			view.State = "failed"
			if result == "已验签并缓存" {
				view.State = "verified"
			}
		}
	}
	if tx.Commit() != nil {
		fail(w, 409, "请查询原请求")
		return
	}
	send(w, 200, view)
}
