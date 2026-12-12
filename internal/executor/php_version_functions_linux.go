//go:build linux

package executor

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"local/panel/internal/runtimecatalog"
)

var nativePHPFunction = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,79}$`)

func parseFPMDisabledFunctions(raw string) ([]string, error) {
	var functions []string
	found := false
	for line := range strings.SplitSeq(raw, "\n") {
		values, ok := strings.CutPrefix(line, "disable_functions => ")
		if !ok {
			continue
		}
		active, master, valid := strings.Cut(values, " => ")
		if found || !valid || active != master {
			return nil, errors.New("PHP-FPM 基础函数限制无法核对")
		}
		found = true
		if active == "" || active == "no value" {
			continue
		}
		functions = strings.FieldsFunc(strings.ToLower(active), func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
		if len(functions) > 512 {
			return nil, errors.New("PHP-FPM 基础函数限制超出读取上限")
		}
		for _, function := range functions {
			if !nativePHPFunction.MatchString(function) {
				return nil, errors.New("PHP-FPM 基础函数限制包含无效函数名")
			}
		}
	}
	if !found {
		return nil, errors.New("无法读取 PHP-FPM 基础函数限制")
	}
	return functions, nil
}

func phpVersionFunctionArgs(ctx context.Context, release runtimecatalog.Release, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return nil, nil
	}
	native, err := RunCommandWithTimeout(ctx, 5*time.Second, release.FPM(), "-i")
	if err != nil {
		return nil, errors.New("无法读取受管 PHP-FPM 函数配置")
	}
	base, err := parseFPMDisabledFunctions(native)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(base)+len(requested))
	functions := make([]string, 0, len(base)+len(requested))
	for _, function := range append(base, requested...) {
		if !seen[function] {
			seen[function] = true
			functions = append(functions, function)
		}
	}
	return []string{"-d", "disable_functions=" + strings.Join(functions, ",")}, nil
}
