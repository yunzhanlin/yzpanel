//go:build !linux

package executor

import (
	"context"
	"errors"

	"local/panel/internal/core"
)

func verifyPhpMyAdminPortalMove(context.Context, core.ApplyRequest) error {
	return errors.New("phpMyAdmin 运行环境切换需要 Linux 执行器")
}
