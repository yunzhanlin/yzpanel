package core

import (
	"context"
	"errors"
)

// Refuse before inserting a new provisioning site. Otherwise an old native
// WAF can reject the later Root apply, leaving a failed new site that itself
// blocks the complete-inventory check needed to update that WAF.
func (a *Server) checkWAFWebCreation(ctx context.Context) error {
	if a.Executor == nil {
		return errors.New("网站创建前无法核对防火墙状态，未创建网站任务")
	}
	var out struct {
		Ready   bool   `json:"ready"`
		Version string `json:"implementation_version"`
	}
	if err := a.Executor.Call(ctx, "GET", "/v1/software/nginx-waf/web-admission", nil, &out); err != nil {
		return err
	}
	if !out.Ready || out.Version != WAFVersion {
		return errors.New("防火墙写入准入尚未核实，未创建网站任务")
	}
	return nil
}
