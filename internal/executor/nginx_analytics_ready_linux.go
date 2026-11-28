//go:build linux

package executor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// This socket is inside the root-owned Nginx runtime directory. It neither
// exposes a TCP listener nor sends diagnostic requests to customer websites.
const analyticsReadyPath = "/.__panel_analytics_ready"

func waitAnalyticsApplied(parent context.Context, socket, token string) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 350 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("访问统计日志配置尚未完成应用：%w", err)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "http://localhost"+analyticsReadyPath, nil)
		response, err := client.Do(req)
		if err == nil {
			ready := response.StatusCode == http.StatusNoContent && response.Header.Get("X-Panel-Analytics-Ready") == token
			response.Body.Close()
			if ready {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("访问统计日志配置尚未完成应用：%w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
