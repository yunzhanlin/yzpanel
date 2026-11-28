//go:build linux

package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

func waitForWAFProbe(ctx context.Context, client *http.Client, address, wanted string) error {
	// A successful reload command only sends HUP. Fast old-worker responses
	// must not consume an attempt counter before the actual deadline expires.
	for ctx.Err() == nil {
		r, e := http.NewRequestWithContext(ctx, "GET", address, nil)
		if e != nil {
			return e
		}
		r.Host = "panel-waf-check.invalid"
		res, e := client.Do(r)
		if e == nil {
			body, readErr := io.ReadAll(io.LimitReader(res.Body, 1024))
			res.Body.Close()
			if readErr == nil && res.StatusCode == 200 && string(body) == wanted {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Nginx 重载后实际配置指纹探针不匹配，未确认新版规则已加载: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("Nginx 重载后实际配置指纹探针不匹配，未确认新版规则已加载: %w", ctx.Err())
}
