//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"
)

const loadBalanceReadyPath = "/.__panel_lb_ready"

func loadBalanceReadyToken(in core.AppModuleInput) string {
	configuration := core.AppModuleInput{Domain: in.Domain, Port: in.Port, Nodes: in.Nodes, Sticky: in.Sticky}
	b, _ := json.Marshal(configuration)
	return core.Hash(string(b))
}

// A successful reload command only signals the master. Wait for the actual
// configuration to accept requests, or for a removed listener to close.
// The readiness response is local and never sends a probe to an upstream app.
func waitLoadBalanceApplied(parent context.Context, in core.AppModuleInput, remove bool) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(in.Port))
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 350 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("负载均衡入口尚未完成应用：%w", err)
		}
		if remove {
			conn, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "tcp", address)
			if conn != nil {
				conn.Close()
			}
			if ctx.Err() == nil && errors.Is(err, syscall.ECONNREFUSED) {
				return nil
			}
		} else {
			req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "http://"+address+loadBalanceReadyPath, nil)
			req.Host = in.Domain
			response, err := client.Do(req)
			if err == nil {
				ready := response.StatusCode == 204 && response.Header.Get("X-Panel-LB-Ready") == loadBalanceReadyToken(in)
				response.Body.Close()
				if ready {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("负载均衡入口尚未完成应用：%w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
