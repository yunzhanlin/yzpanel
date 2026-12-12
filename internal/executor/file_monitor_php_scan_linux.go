//go:build linux

package executor

import (
	"context"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const fileMonitorPHPMaxFileBytes = 256 << 10

type fileMonitorPHPScan struct {
	State string   `json:"state"`
	Rules []string `json:"rules,omitempty"`
}

var phpModulePatterns = func() []*regexp.Regexp {
	patterns := make([]*regexp.Regexp, len(phpModuleRules))
	for i, rule := range phpModuleRules {
		patterns[i] = regexp.MustCompile(rule.pattern)
	}
	return patterns
}()

func fileMonitorPHPChangeEligible(change moduleChange) bool {
	if change.Kind != "created" && change.Kind != "modified" {
		return false
	}
	switch strings.ToLower(filepath.Ext(change.Path)) {
	case ".php", ".phtml", ".inc":
		return true
	default:
		return false
	}
}

func inspectFileMonitorPHPChange(ctx context.Context, site *siteFiles, change moduleChange, size int64, remaining *int) *fileMonitorPHPScan {
	if *remaining <= 0 || size > fileMonitorPHPMaxFileBytes || ctx.Err() != nil {
		return &fileMonitorPHPScan{State: "limited"}
	}
	(*remaining)--
	root, err := moduleSitePublic(site)
	if err != nil {
		return &fileMonitorPHPScan{State: "unverified"}
	}
	defer root.Close()
	file, err := openModuleRegular(root, change.Path)
	if err != nil {
		return &fileMonitorPHPScan{State: "unverified"}
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, fileMonitorPHPMaxFileBytes+1))
	if err != nil || len(data) > fileMonitorPHPMaxFileBytes || int64(len(data)) != size || phpSHA(data) != change.After || ctx.Err() != nil {
		return &fileMonitorPHPScan{State: "unverified"}
	}
	result := &fileMonitorPHPScan{State: "checked"}
	for i, pattern := range phpModulePatterns {
		if pattern.Match(data) {
			result.Rules = append(result.Rules, phpModuleRules[i].name)
		}
	}
	return result
}

func validFileMonitorPHPScan(change moduleChange) bool {
	report := change.PHPScan
	if report == nil {
		return true
	}
	if !fileMonitorPHPChangeEligible(change) || len(report.Rules) > len(phpModuleRules) {
		return false
	}
	switch report.State {
	case "limited", "unverified":
		return len(report.Rules) == 0
	case "checked":
		seen := map[string]bool{}
		for _, name := range report.Rules {
			if seen[name] || !slices.ContainsFunc(phpModuleRules, func(rule phpModuleRule) bool { return rule.name == name }) {
				return false
			}
			seen[name] = true
		}
		return true
	default:
		return false
	}
}
