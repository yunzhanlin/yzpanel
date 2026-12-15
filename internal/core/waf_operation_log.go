package core

import (
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type wafOperation struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	State   string `json:"state"`
	Error   string `json:"error"`
	Created string `json:"created_at"`
	Updated string `json:"updated_at"`
}

func (a *Server) wafOperationLog(w http.ResponseWriter, r *http.Request, engine string) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := url.ParseQuery(r.URL.RawQuery)
	invalid := func() { fail(w, 400, "操作记录筛选条件无效") }
	if err != nil || len(r.URL.RawQuery) > 512 {
		invalid()
		return
	}
	for key, v := range q {
		if len(v) != 1 || v[0] == "" {
			invalid()
			return
		}
		switch key {
		case "limit", "offset", "state", "kind", "from", "to":
		default:
			invalid()
			return
		}
	}
	number := func(key string, fallback int) int {
		if !q.Has(key) {
			return fallback
		}
		n, e := strconv.Atoi(q.Get(key))
		if e != nil || strconv.Itoa(n) != q.Get(key) {
			return -1
		}
		return n
	}
	limit, offset := number("limit", 50), number("offset", 0)
	if limit < 1 || limit > 100 || offset < 0 || offset > 1000000 {
		invalid()
		return
	}
	query := "SELECT id,kind,state,error,created_at,updated_at FROM runtime_jobs WHERE target_id=?"
	args := []any{engine}
	if state := q.Get("state"); state != "" {
		switch state {
		case "queued", "running", "failed", "succeeded", "needs_attention", "cancelled":
		default:
			invalid()
			return
		}
		query += " AND state=?"
		args = append(args, state)
	}
	if kind := q.Get("kind"); kind != "" {
		switch kind {
		case "software_install", "software_configure", "software_update", "software_uninstall", "waf_engine_build":
		default:
			invalid()
			return
		}
		query += " AND kind=?"
		args = append(args, kind)
	}
	var start time.Time
	for _, name := range []string{"from", "to"} {
		if !q.Has(name) {
			continue
		}
		t, e := time.Parse(time.RFC3339, q.Get(name))
		if e != nil {
			invalid()
			return
		}
		if name == "from" {
			start = t
			query += " AND julianday(created_at)>=julianday(?)"
		} else {
			if !start.IsZero() && !t.After(start) {
				invalid()
				return
			}
			query += " AND julianday(created_at)<julianday(?)"
		}
		args = append(args, t.UTC().Format(time.RFC3339Nano))
	}
	query += " ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?"
	rows, err := a.Store.DB.QueryContext(r.Context(), query, append(args, limit+1, offset)...)
	if err != nil {
		fail(w, 500, "读取防火墙操作记录失败")
		return
	}
	defer rows.Close()
	entries := []wafOperation{}
	for rows.Next() {
		var x wafOperation
		if rows.Scan(&x.ID, &x.Kind, &x.State, &x.Error, &x.Created, &x.Updated) != nil {
			fail(w, 500, "读取操作记录失败")
			return
		}
		entries = append(entries, x)
	}
	if rows.Err() != nil {
		fail(w, 500, "读取操作记录失败")
		return
	}
	more := len(entries) > limit
	if more {
		entries = entries[:limit]
	}
	send(w, 200, map[string]any{"entries": entries, "offset": offset, "limit": limit, "has_more": more})
}
