//go:build linux

package executor

import (
	"errors"
	"regexp"
	"strings"

	"local/panel/internal/core"
)

var openLiteSpeedRewriteFlagLine = regexp.MustCompile(`(?i)^([ \t]*(?:enable|autoloadhtaccess)[ \t]+)[01]([ \t]*(?:#.*)?\r?)$`)

func renderOpenLiteSpeedRewrite(raw string, request core.OpenLiteSpeedRewriteRequest) (string, core.OpenLiteSpeedRewrite, core.OpenLiteSpeedRewrite, error) {
	before, err := parseOpenLiteSpeedRewrite(raw)
	invalid := errors.New("重写配置存在外部包含或不能安全编辑的格式")
	if err != nil || before.Partial {
		return "", before, before, invalid
	}
	lines := strings.Split(raw, "\n")
	closing := -1
	positions := map[string]int{}
	_, err = walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, line int) {
		if len(stack) != 1 || stack[0].kind != "rewrite" {
			return
		}
		key := strings.ToLower(fields[0])
		if key == "enable" || key == "autoloadhtaccess" {
			positions[key] = line
		}
	}, func(block openLiteSpeedConfigBlock, line int, close bool) {
		if block.depth == 0 && block.kind == "rewrite" && close {
			closing = line
		}
	})
	if err != nil {
		return "", before, before, invalid
	}
	eolSuffix := ""
	if strings.Contains(raw, "\r\n") {
		eolSuffix = "\r"
	}
	var additions []string
	for _, flag := range []struct {
		name   string
		target *bool
	}{
		{"enable", request.Enabled},
		{"autoLoadHtaccess", request.AutoLoadHtaccess},
	} {
		if flag.target == nil {
			continue
		}
		value := "0"
		if *flag.target {
			value = "1"
		}
		line, exists := positions[strings.ToLower(flag.name)]
		if !exists {
			additions = append(additions, "  "+flag.name+" "+value+eolSuffix)
			continue
		}
		match := openLiteSpeedRewriteFlagLine.FindStringSubmatch(lines[line])
		if len(match) != 3 {
			return "", before, before, invalid
		}
		lines[line] = match[1] + value + match[2]
	}
	if closing >= 0 {
		result := make([]string, 0, len(lines)+len(additions))
		result = append(result, lines[:closing]...)
		result = append(result, additions...)
		lines = append(result, lines[closing:]...)
	} else if len(additions) != 0 {
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		lines = append(lines, "rewrite {"+eolSuffix)
		lines = append(lines, additions...)
		lines = append(lines, "}"+eolSuffix, "")
	}
	candidate := strings.Join(lines, "\n")
	if len(candidate) > openLiteSpeedConfigReadLimit {
		return "", before, before, errors.New("变更后的重写配置超出大小上限")
	}
	after, err := parseOpenLiteSpeedRewrite(candidate)
	if err != nil || after.Partial ||
		request.Enabled != nil && (after.Enabled == nil || *after.Enabled != *request.Enabled) ||
		request.AutoLoadHtaccess != nil && (after.AutoLoadHtaccess == nil || *after.AutoLoadHtaccess != *request.AutoLoadHtaccess) {
		return "", before, before, invalid
	}
	return candidate, before, after, nil
}
