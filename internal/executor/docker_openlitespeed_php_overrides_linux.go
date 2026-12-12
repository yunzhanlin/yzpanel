//go:build linux

package executor

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"local/panel/internal/core"
)

var openLiteSpeedPHPOverrideLine = regexp.MustCompile(`(?i)^([ \t]*(?:php_admin_value|php_value)[ \t]+(?:memory_limit|max_execution_time|upload_max_filesize|post_max_size|max_input_vars|max_file_uploads)[ \t]+)([^# \t\r]+)([ \t]*(?:#.*)?\r?)$`)

type openLiteSpeedPHPOverrideBlock struct {
	values           core.OpenLiteSpeedPHPOverrides
	positions        map[string]int
	closing          int
	uploadUnverified bool
	inputUnverified  bool
}

func parseOpenLiteSpeedPHPOverrides(raw string) (openLiteSpeedPHPOverrideBlock, error) {
	out := openLiteSpeedPHPOverrideBlock{positions: make(map[string]int), closing: -1}
	blocks := 0
	invalid := errors.New("虚拟主机 PHP 配置有重复、包含文件或无法核对的值")
	var unsupported bool
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, line int) {
		if len(stack) != 1 || stack[0].kind != "phpinioverride" || len(fields) < 2 {
			return
		}
		name := strings.ToLower(fields[1])
		isSize := name == "upload_max_filesize" || name == "post_max_size"
		isInputLimit := name == "max_input_vars" || name == "max_file_uploads"
		if !isSize && !isInputLimit && name != "memory_limit" && name != "max_execution_time" {
			return
		}
		if _, found := out.positions[name]; found || len(fields) != 3 ||
			(!strings.EqualFold(fields[0], "php_value") && !strings.EqualFold(fields[0], "php_admin_value")) {
			switch {
			case isSize:
				out.uploadUnverified = true
			case isInputLimit:
				out.inputUnverified = true
			default:
				unsupported = true
			}
			return
		}
		out.positions[name] = line
		word := fields[2]
		if isSize {
			if _, valid := core.ParseOpenLiteSpeedPHPSize(word); !valid {
				out.uploadUnverified = true
				return
			}
			if name == "upload_max_filesize" {
				out.values.UploadMaxSize = &word
			} else {
				out.values.PostMaxSize = &word
			}
			return
		}
		if isInputLimit {
			value, err := strconv.Atoi(word)
			maximum := 100000
			if name == "max_file_uploads" {
				maximum = 1024
			}
			if err != nil || strconv.Itoa(value) != word || value < 0 || value > maximum {
				out.inputUnverified = true
			} else if name == "max_input_vars" {
				out.values.MaxInputVars = &value
			} else {
				out.values.MaxFileUploads = &value
			}
			return
		}
		if name == "memory_limit" {
			if len(word) < 2 || !strings.EqualFold(word[len(word)-1:], "M") {
				unsupported = true
				return
			}
			word = word[:len(word)-1]
		}
		value, err := strconv.Atoi(word)
		if err != nil || strconv.Itoa(value) != word || value == 0 {
			unsupported = true
			return
		}
		if name == "memory_limit" {
			out.values.MemoryMiB = &value
		} else {
			out.values.MaxExecutionSeconds = &value
		}
	}, func(block openLiteSpeedConfigBlock, line int, close bool) {
		if block.kind != "phpinioverride" {
			return
		}
		if block.depth != 0 || block.arity != 1 {
			unsupported = true
		}
		if close {
			out.closing = line
		} else {
			blocks++
		}
	})
	if err != nil || partial || unsupported || blocks > 1 || !core.ValidOpenLiteSpeedPHPOverrides(out.values, false) {
		return out, invalid
	}
	return out, nil
}

func renderOpenLiteSpeedPHPOverrides(raw string, request core.OpenLiteSpeedPHPOverrides) (string, core.OpenLiteSpeedPHPOverrides, core.OpenLiteSpeedPHPOverrides, error) {
	before, err := parseOpenLiteSpeedPHPOverrides(raw)
	if err != nil {
		return "", before.values, before.values, err
	}
	changeSize := request.UploadMaxSize != nil || request.PostMaxSize != nil
	if changeSize && before.uploadUnverified {
		return "", before.values, before.values, errors.New("原 PHP 上传设置无法完整核对")
	}
	changeInput := request.MaxInputVars != nil || request.MaxFileUploads != nil
	if changeInput && before.inputUnverified {
		return "", before.values, before.values, errors.New("原 PHP 输入数量设置无法完整核对")
	}
	lines := strings.Split(raw, "\n")
	separator := ""
	if strings.Contains(raw, "\r\n") {
		separator = "\r"
	}
	var additions []string
	remove := make(map[int]bool)
	quantity := func(value *int, inherit int, suffix string) *string {
		if value == nil {
			return nil
		}
		word := ""
		if *value != inherit {
			word = strconv.Itoa(*value) + suffix
		}
		return &word
	}
	for _, entry := range []struct {
		name  string
		value *string
	}{
		{"memory_limit", quantity(request.MemoryMiB, 0, "M")},
		{"max_execution_time", quantity(request.MaxExecutionSeconds, 0, "")},
		{"upload_max_filesize", request.UploadMaxSize},
		{"post_max_size", request.PostMaxSize},
		{"max_input_vars", quantity(request.MaxInputVars, -1, "")},
		{"max_file_uploads", quantity(request.MaxFileUploads, -1, "")},
	} {
		if entry.value == nil {
			continue
		}
		line, exists := before.positions[entry.name]
		if *entry.value == "" && !exists {
			continue
		}
		if !exists {
			additions = append(additions, "  php_admin_value "+entry.name+" "+*entry.value+separator)
			continue
		}
		match := openLiteSpeedPHPOverrideLine.FindStringSubmatch(lines[line])
		if len(match) != 4 {
			return "", before.values, before.values, errors.New("实际 PHP 配置行无法完整保留")
		}
		if *entry.value != "" {
			lines[line] = match[1] + *entry.value + match[3]
		} else if comment := strings.IndexByte(match[3], '#'); comment >= 0 {
			indent := match[1][:len(match[1])-len(strings.TrimLeft(match[1], " \t"))]
			lines[line] = indent + match[3][comment:]
		} else {
			remove[line] = true
		}
	}
	result := make([]string, 0, len(lines)+len(additions)+2)
	for i, line := range lines {
		if i == before.closing {
			result = append(result, additions...)
		}
		if !remove[i] {
			result = append(result, line)
		}
	}
	if before.closing < 0 && len(additions) > 0 {
		if len(result) > 0 && result[len(result)-1] == "" {
			result = result[:len(result)-1]
		}
		result = append(result, "phpIniOverride {"+separator)
		result = append(result, additions...)
		result = append(result, "}"+separator, "")
	}
	candidate := strings.Join(result, "\n")
	after, err := parseOpenLiteSpeedPHPOverrides(candidate)
	if len(candidate) > openLiteSpeedConfigReadLimit || err != nil || changeInput && after.inputUnverified || !request.Matches(after.values) {
		return "", before.values, before.values, errors.New("候选虚拟主机 PHP 设置无法核对")
	}
	if changeSize && (after.uploadUnverified || !after.values.ConsistentUploadLimits()) {
		return "", before.values, before.values, errors.New("PHP 请求体上限应大于单个上传文件上限")
	}
	return candidate, before.values, after.values, nil
}

// Both sides come from the checked operation plan, including older pending
// journals. Rewrite-only changes must not refresh PHP.
func openLiteSpeedPHPOverridesChanged(plan openLiteSpeedRewritePlan) bool {
	if plan.project.TemplateID != core.OpenLiteSpeed194PHP8337Template {
		return false
	}
	before, first := parseOpenLiteSpeedPHPOverrides(plan.original)
	after, second := parseOpenLiteSpeedPHPOverrides(plan.candidate)
	return first == nil && second == nil &&
		(!before.values.Matches(after.values) || !after.values.Matches(before.values))
}

// This fixed marker is OpenLiteSpeed's native detached-PHP refresh request.
// The signed image runs its administration directory under lsadm. Reject a
// changed path, foreign identity or linked marker instead of following it.
const openLiteSpeedPHPRestartMarker = `
set -eu
dir=/usr/local/lsws/admin/tmp
marker="$dir/.lsphp_restart.txt"
test "$(readlink -f -- "$dir")" = "$dir"
test -d "$dir"
admin="$(id -u lsadm)"
set -- "$1" $(stat -c '%u %a' -- "$dir")
test "$2" = "$admin" || test "$2" = 0
test "$((0$3 & 022))" = 0
if test -e "$marker" || test -L "$marker"; then
  test ! -L "$marker" && test -f "$marker"
  set -- "$1" $(stat -c '%u %a %h' -- "$marker")
  test "$2" = "$admin" || test "$2" = 0
  test "$((0$3 & 022))" = 0 && test "$4" = 1
fi
if test "$1" = refresh; then
  if test -f "$marker"; then
    touch -h -- "$marker"
  else
    (umask 022; set -C; : > "$marker")
  fi
  test ! -L "$marker" && test -f "$marker"
fi
`

func openLiteSpeedCheckPHPRefresh(ctx context.Context, plan openLiteSpeedRewritePlan, action string) error {
	if !openLiteSpeedPHPOverridesChanged(plan) {
		return nil
	}
	if action != "check" && action != "refresh" {
		return errors.New("PHP 重载请求无效")
	}
	if _, err := openLiteSpeedExec(ctx, plan.instance.ID, "/bin/sh", "-c", openLiteSpeedPHPRestartMarker, "php-refresh", action); err != nil {
		return errors.New("无法核对 OpenLiteSpeed 独立 PHP 工作进程的重载标记")
	}
	return nil
}
