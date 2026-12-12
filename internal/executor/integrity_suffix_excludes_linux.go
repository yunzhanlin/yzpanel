//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"local/panel/internal/core"
)

func expandIntegritySuffixExcludes(ctx context.Context, site *siteFiles, paths, suffixes []string) ([]string, []integrityKernelFileException, error) {
	const maxExcludes = 128
	if len(paths) > maxExcludes {
		return nil, nil, errors.New("路径和扩展名匹配文件合计最多 128 项")
	}
	for i, exclude := range paths {
		if !core.ValidFilePath(exclude, false) || exclude == "." {
			return nil, nil, errors.New("排除路径无效")
		}
		if slices.Contains(paths[:i], exclude) {
			return nil, nil, errors.New("排除路径不能重复")
		}
	}
	root, err := moduleSitePublic(site)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	excludes := slices.Clone(paths)
	var verified []integrityKernelFileException
	entries := 0
	err = fs.WalkDir(moduleMountDirectories{root}, ".", func(relative string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		entries++
		if entries > 100000 {
			return errors.New("未能完整匹配扩展名，原基线保留")
		}
		if integrityKernelExcluded(relative, paths) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(relative)), ".")
		if entry.IsDir() || !slices.Contains(suffixes, ext) {
			return nil
		}
		if !core.ValidFilePath(relative, false) {
			return errors.New("扩展名例外文件的相对路径无效")
		}
		proof, err := readIntegrityKernelFileException(root, relative)
		if err != nil {
			return fmt.Errorf("扩展名例外 %s 需要同一文件系统中的普通单链接文件: %w", relative, err)
		}
		if len(excludes) >= maxExcludes {
			return errors.New("路径和扩展名匹配文件合计最多 128 项")
		}
		excludes = append(excludes, relative)
		verified = append(verified, proof)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	slices.Sort(excludes)
	return excludes, verified, nil
}

func verifyIntegritySuffixExcludes(site *siteFiles, verified []integrityKernelFileException) error {
	if len(verified) == 0 {
		return nil
	}
	root, err := moduleSitePublic(site)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, file := range verified {
		if err := verifyIntegrityKernelFileException(root, file); err != nil {
			return err
		}
	}
	return nil
}
