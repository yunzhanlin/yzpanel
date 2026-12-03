//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"local/panel/internal/core"
)

// New independent attempts do not create the former task/cache namespace.
// Its absence means there are no old bytes to reuse, not a failed download.
// Check every existing ancestor before accepting an absent descendant; never
// create, adopt, chmod or repair a legacy directory to make a new build work.
// Existing archives retain the original strict byte/identity checks, and the
// copy into the independent attempt verifies the original again before use.
func verifiedOptionalLegacyRuntimeSourceCache(ctx context.Context, base, id, name, want string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !core.ValidID(id) || (name != "source.tar.gz" && name != "extension.tgz") ||
		!runtimeSourceDigestValid(want) || !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		return false, errors.New("旧源码缓存身份或摘要无效")
	}
	directory := filepath.Join(base, id, "source-cache")
	current := "/"
	components := append([]string{""}, strings.Split(strings.TrimPrefix(directory, "/"), "/")...)
	for _, component := range components {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if component != "" {
			current = filepath.Join(current, component)
		}
		if _, err := os.Lstat(current); errors.Is(err, os.ErrNotExist) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		if err := ownedRuntimePath(current, true); err != nil {
			return false, err
		}
	}
	return verifiedRuntimeSourceCache(ctx, filepath.Join(directory, name), want)
}
