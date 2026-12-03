package core

import (
	"context"
	"net/http"
	"time"

	"local/panel/internal/appcatalog"
	"local/panel/internal/loadbalancestream"
)

const LoadBalanceStreamStoreReadinessPath = "/v1/load-balance-stream/install-readiness"

const loadBalanceStreamNginxRequirement = "需先安装可核对的云栈原生 Nginx 1.30.6 或 1.31.5，须包含 stream 模块"

type LoadBalanceStreamStoreReadiness struct {
	Format     int  `json:"format"`
	NginxReady bool `json:"nginx_ready"`
}

func loadBalanceStreamStoreRelease(app appcatalog.CatalogItem) bool {
	return app.ID == "load-balance" && app.Target == "load-balance" && app.Provider == "panel-module" && app.Version == loadbalancestream.AppVersion
}

func (a *Server) loadBalanceStreamStoreBlock(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result LoadBalanceStreamStoreReadiness
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, LoadBalanceStreamStoreReadinessPath, nil, &result) != nil || result.Format != 1 {
		return "暂时无法核对 TCP/UDP 所需的 Nginx 运行时，请检查执行服务后刷新"
	}
	if !result.NginxReady {
		return loadBalanceStreamNginxRequirement
	}
	return ""
}

func (a *Server) applyLoadBalanceStreamStoreReview(ctx context.Context, app appcatalog.CatalogItem, status *AppRegistryStatus) {
	if !loadBalanceStreamStoreRelease(app) || !status.StateKnown ||
		(status.Installed && !status.UpdateSupported) || (!status.Installed && !status.Supported) {
		return
	}
	detail := a.loadBalanceStreamStoreBlock(ctx)
	if detail == "" {
		return
	}
	status.Supported, status.UpdateSupported = false, false
	status.UpdateKind = "module-prerequisite"
	if status.Installed {
		status.UpdateDetail = detail
	} else {
		status.CompatibilityDetail = detail
	}
}
