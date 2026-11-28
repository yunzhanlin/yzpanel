//go:build !linux

package accesslock

import (
	"context"
	"errors"
	"os"
)

const Path = "/run/panel-executor/panel-access-commit.lock"

func Lock(context.Context, string, int, bool) (*os.File, error) {
	return nil, errors.New("panel access commit coordination requires Linux")
}
