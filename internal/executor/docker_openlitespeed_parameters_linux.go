package executor

import (
	"errors"
	"local/panel/internal/core"
	"regexp"
	"strings"
)

const openLiteSpeedMainFile = openLiteSpeedConfigRoot + "httpd_config.conf"

var openLiteSpeedParamLine = regexp.MustCompile(`^([ \t]*[a-zA-Z]+[ \t]+)([0-9]+M?)([ \t]*(?:#.*)?\r?)$`)

func renderOpenLiteSpeedParameter(raw string, param core.OpenLiteSpeedParameter) (string, string, error) {
	invalid := errors.New("主配置参数缺失、重复或无法安全修改")
	if !param.Valid() {
		return "", "", invalid
	}
	kind := "tuning"
	if param.Name == "rollingSize" {
		kind = "errorlog"
	}
	lines := strings.Split(raw, "\n")
	pos, count, blocks := -1, 0, 0
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, line int) {
		if len(stack) == 1 && stack[0].kind == kind && strings.EqualFold(fields[0], param.Name) {
			count++
			pos = line
		}
	}, func(b openLiteSpeedConfigBlock, _ int, closing bool) {
		if !closing && b.depth == 0 && b.kind == kind {
			blocks++
		}
	})
	if err != nil || partial || count != 1 || blocks != 1 {
		return "", "", invalid
	}
	parts := openLiteSpeedParamLine.FindStringSubmatch(lines[pos])
	if parts == nil || !(core.OpenLiteSpeedParameter{Name: param.Name, Value: parts[2]}).Valid() {
		return "", "", invalid
	}
	lines[pos] = parts[1] + param.Value + parts[3]
	candidate := strings.Join(lines, "\n")
	if len(candidate) > openLiteSpeedConfigReadLimit {
		return "", "", errors.New("修改后主配置超过读取上限")
	}
	return candidate, parts[2], nil
}
