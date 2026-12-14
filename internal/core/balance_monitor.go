package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

type BalanceCounters struct {
	Received int64 `json:"received"`
	Sent     int64 `json:"sent"`
	Requests int64 `json:"requests"`
	Errors   int64 `json:"errors"`
	Samples  int64 `json:"samples"`
	TotalMS  int64 `json:"total_ms"`
	Peak     int   `json:"peak"`
	Last     int64 `json:"last"`
}
type BalanceMetric struct {
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
	Active   *int   `json:"active,omitempty"`
	Domain   string `json:"domain"`
	Address  string `json:"address"`
	Revision int64  `json:"revision"`
	NodeID   string `json:"node_id"`
	Check    bool   `json:"check"`
	Enabled  bool   `json:"enabled"`
	Live     *int   `json:"live,omitempty"`
	Policy   string `json:"policy"`
	BalanceCounters
}
type BalanceMonitor struct {
	State string          `json:"state,omitempty"`
	Since int64           `json:"since"`
	Rows  []BalanceMetric `json:"rows"`
}

func BalanceNodeID(domain, address string) string {
	return Hash("balance-node:" + domain + "\n" + address)[:32]
}

func nodePolicy(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var p string
	err := tx.QueryRowContext(ctx, "SELECT policy FROM balance_node_policy WHERE node_id=?", id).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return "all", nil
	}
	return p, err
}
func (a *Server) balanceMonitorRoutes(m *http.ServeMux) {
	handler := a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		access, e := readUserAccessContext(ctx, a.Store.DB, u.ID)
		if e != nil || !fullAdministrator(access) || len(access.SiteIDs) > 0 {
			fail(w, 403, "需要完整主机管理员权限")
			return
		}
		if r.Method == "GET" && r.URL.Path == "/api/app-modules/load-balance/stream-metrics" {
			var out BalanceMonitor
			if a.Executor == nil || a.Executor.Call(ctx, "GET", "/v1/balance-stream-metrics", nil, &out) != nil || out.Rows == nil || len(out.Rows) > 2176 {
				fail(w, 503, "无法核对 TCP/UDP 实例状态")
				return
			}
			send(w, 200, out)
			return
		}
		var req struct {
			NodeID   string `json:"node_id"`
			Revision int64  `json:"revision"`
			Policy   string `json:"policy"`
			Previous string `json:"previous"`
		}
		write := r.Method == "PUT"
		if write {
			if !decode(w, r, &req) {
				return
			}
			if !ValidID(req.NodeID) || req.Revision < 1 || (req.Policy != "all" && req.Policy != "failure" && req.Policy != "mute") {
				fail(w, 400, "节点告警参数无效")
				return
			}
		}
		var out BalanceMonitor
		if a.Executor == nil || a.Executor.Call(ctx, "GET", "/v1/balance-monitor", nil, &out) != nil || out.Rows == nil || len(out.Rows) > 1088 {
			fail(w, 503, "无法核对负载入口和节点")
			return
		}
		tx, e := a.Store.DB.BeginTx(ctx, nil)
		if e != nil {
			fail(w, 503, "告警策略暂不可读")
			return
		}
		defer tx.Rollback()
		matched := false
		for i := range out.Rows {
			row := &out.Rows[i]
			if row.Address == "" {
				continue
			}
			if row.NodeID != BalanceNodeID(row.Domain, row.Address) {
				fail(w, 409, "节点身份不一致")
				return
			}
			row.Policy, e = nodePolicy(ctx, tx, row.NodeID)
			if e != nil {
				fail(w, 503, "读取告警策略失败")
				return
			}
			if write && row.NodeID == req.NodeID && row.Revision == req.Revision && row.Policy == req.Previous && row.Check {
				matched = true
				if req.Policy == "all" {
					_, e = tx.ExecContext(ctx, "DELETE FROM balance_node_policy WHERE node_id=?", row.NodeID)
				} else {
					_, e = tx.ExecContext(ctx, "INSERT INTO balance_node_policy(node_id,policy) VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET policy=excluded.policy", row.NodeID, req.Policy)
				}
				if e != nil {
					fail(w, 503, "保存告警策略失败")
					return
				}
				row.Policy = req.Policy
			}
		}
		if write && !matched {
			fail(w, 409, "节点、修订或告警策略已变更，请刷新")
			return
		}
		if tx.Commit() != nil {
			fail(w, 503, "操作结果待核对，请刷新")
			return
		}
		if write {
			a.Store.Audit(u.Username, "balance.node.policy", req.NodeID, req.Policy)
		}
		send(w, 200, out)
	})
	m.HandleFunc("GET /api/app-modules/load-balance/monitor", handler)
	m.HandleFunc("GET /api/app-modules/load-balance/stream-metrics", handler)
	m.HandleFunc("PUT /api/app-modules/load-balance/monitor", handler)
}
