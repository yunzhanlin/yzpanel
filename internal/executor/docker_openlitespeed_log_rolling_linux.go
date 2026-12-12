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

var openLiteSpeedRollingLine = regexp.MustCompile(`(?i)^([ 	]*(?:rollingSize|keepDays|compressArchive)[ 	]+)[0-9]+[kmg]?([ 	]*(?:#.*)?\r?)$`)

func openLiteSpeedLogRollingRoot(ctx context.Context, id, main, site, path string) (string, error) {
	root, err := openLiteSpeedSiteLogRoot(main, site)
	if err != nil {
		return "", err
	}
	if err := verifyOpenLiteSpeedTemplateMapping(main, site, path, func(file string) (string, error) {
		return readOpenLiteSpeedConfigFile(ctx, id, file)
	}, func(template string, members []string) bool {
		return openLiteSpeedTemplateLogRootsDistinct(template, root, members)
	}); err != nil {
		return "", err
	}
	return root, nil
}

// Only a unique, explicitly configured log in this site's root can be edited.
func openLiteSpeedLogRollingValue(raw, root, kind string) (core.OpenLiteSpeedLogRolling, map[string]int, error) {
	result := core.OpenLiteSpeedLogRolling{Kind: kind}
	positions := make(map[string]int, 3)
	scanned := make(map[string]bool, 3)
	invalid := errors.New("无法独立核对该站点日志的轮转配置")
	if _, state, err := openLiteSpeedLogPath(raw, root, kind); err != nil || state != "ready" {
		return result, nil, invalid
	}
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, line int) {
		if len(stack) != 1 || stack[0].kind != kind+"log" {
			return
		}
		key := strings.ToLower(fields[0])
		if key != "rollingsize" && key != "keepdays" && key != "compressarchive" {
			return
		}
		already := scanned[key]
		scanned[key] = true
		if already || len(fields) != 2 {
			delete(positions, key)
			return
		}
		positions[key] = line
		switch key {
		case "rollingsize":
			result.Size = fields[1]
		case "keepdays":
			value, err := strconv.Atoi(fields[1])
			if err == nil && value >= 0 && value <= 3650 && strconv.Itoa(value) == fields[1] {
				result.KeepDays = &value
			}
		case "compressarchive":
			if fields[1] == "0" || fields[1] == "1" {
				value := fields[1] == "1"
				result.CompressArchive = &value
			}
		}
	}, func(openLiteSpeedConfigBlock, int, bool) {})
	if _, verified := positions["rollingsize"]; err != nil || partial || !verified || !result.Valid() {
		return result, nil, invalid
	}
	if _, verified := positions["keepdays"]; !verified {
		result.KeepDays = nil
	}
	if _, verified := positions["compressarchive"]; !verified {
		result.CompressArchive = nil
	}
	return result, positions, nil
}

func renderOpenLiteSpeedLogRolling(raw, root string, next core.OpenLiteSpeedLogRolling) (string, core.OpenLiteSpeedLogRolling, core.OpenLiteSpeedLogRolling, error) {
	previous, positions, err := openLiteSpeedLogRollingValue(raw, root, next.Kind)
	if err != nil {
		return "", previous, previous, err
	}
	invalid := errors.New("轮转配置变更值超出范围或包含无法独立核对的设置")
	if !next.Valid() || next.KeepDays != nil && previous.KeepDays == nil ||
		next.CompressArchive != nil && previous.CompressArchive == nil {
		return "", previous, previous, invalid
	}
	updates := map[string]string{"rollingsize": next.Size}
	if next.KeepDays != nil {
		updates["keepdays"] = strconv.Itoa(*next.KeepDays)
	}
	if next.CompressArchive != nil {
		updates["compressarchive"] = "0"
		if *next.CompressArchive {
			updates["compressarchive"] = "1"
		}
	}
	lines := strings.Split(raw, "\n")
	for key, value := range updates {
		position := positions[key]
		format := openLiteSpeedRollingLine.FindStringSubmatch(lines[position])
		if len(format) != 3 {
			return "", previous, previous, invalid
		}
		lines[position] = format[1] + value + format[2]
	}
	candidate := strings.Join(lines, "\n")
	got, _, err := openLiteSpeedLogRollingValue(candidate, root, next.Kind)
	if err != nil || !next.Matches(got) || len(candidate) > openLiteSpeedConfigReadLimit {
		return "", previous, previous, errors.New("候选日志轮转配置无法核对")
	}
	return candidate, previous, got, nil
}
