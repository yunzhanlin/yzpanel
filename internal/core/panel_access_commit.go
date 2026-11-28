package core

import (
	"context"
	"fmt"
	"local/panel/internal/accesslock"
	"net/http"
	"os/user"
	"strconv"
)

func (a *Server) commitAppliedPanelAccess(ctx context.Context, operationID string, v PanelAccess, actor string) (PanelAccess, error) {
	group, err := user.LookupGroup("panel")
	if err != nil {
		return v, err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return v, err
	}
	lock, err := accesslock.Lock(ctx, accesslock.Path, gid, false)
	if err != nil {
		return v, err
	}
	defer lock.Close()
	// Root recovery takes this lock before selecting the database branch.
	// A recovered or superseded operation cannot subsequently commit in Core.
	var status PanelAccessApplyResult
	if err = a.Executor.Call(ctx, http.MethodPost, "/v1/panel-access/commit-status", PanelAccessFinalizeRequest{OperationID: operationID}, &status); err != nil {
		return v, err
	}
	if status.Status != "prepared" {
		return v, fmt.Errorf("入口操作已%s，请刷新后重试", status.Status)
	}
	if err = ctx.Err(); err != nil {
		return v, err
	}
	return a.Store.CommitPanelAccess(v, actor)
}
