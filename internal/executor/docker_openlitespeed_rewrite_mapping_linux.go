//go:build linux

package executor

import (
	"context"
	"errors"
	"strings"

	"local/panel/internal/core"
)

func isOpenLiteSpeedTemplate(kind string) bool {
	return kind == "vhtemplate" || kind == "virtualhosttemplate"
}

func openLiteSpeedIndependentRewritePath(ctx context.Context, container, server, selected string) (string, error) {
	if selected == core.OpenLiteSpeedMain {
		return openLiteSpeedMainFile, nil
	}
	sites, _, err := parseOpenLiteSpeedSites(server)
	if err != nil {
		return "", err
	}
	var selectedPath string
	for _, site := range sites {
		if site.Name != selected {
			continue
		}
		file, valid := openLiteSpeedVhostConfigPath(site.file)
		if valid {
			selectedPath = file
		}
		break
	}
	if selectedPath == "" {
		return "", errors.New("找不到所选网站的独立容器配置文件")
	}
	for _, site := range sites {
		if site.Name != selected {
			file, valid := openLiteSpeedVhostConfigPath(site.file)
			if !valid || file == selectedPath {
				return "", errors.New("无法排除多个虚拟主机共用该配置文件")
			}
		}
	}
	err = verifyOpenLiteSpeedTemplateIsolation(server, selected, selectedPath, func(file string) (string, error) {
		return readOpenLiteSpeedConfigFile(ctx, container, file)
	})
	return selectedPath, err
}

func verifyOpenLiteSpeedTemplateIsolation(server, selected, selectedPath string, readTemplate func(string) (string, error)) error {
	return verifyOpenLiteSpeedTemplateMapping(server, selected, selectedPath, readTemplate, nil)
}

func verifyOpenLiteSpeedTemplateMapping(server, selected, selectedPath string, readTemplate func(string) (string, error), suitable func(string, []string) bool) error {
	type template struct {
		file    string
		members []string
	}
	badTemplate := errors.New("主配置含外部包含或无法核对的模板站点")
	var templates []template
	ambiguous := false
	active := false
	partial, err := walkOpenLiteSpeedConfig(server, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if len(stack) == 0 || !isOpenLiteSpeedTemplate(stack[0].kind) {
			return
		}
		kind := strings.ToLower(fields[0])
		if len(stack) == 1 && kind == "templatefile" {
			current := &templates[len(templates)-1]
			if current.file != "" || len(fields) != 2 {
				ambiguous = true
			} else {
				current.file = fields[1]
			}
		} else if len(stack) > 1 && kind != "vhdomain" && kind != "vhaliases" && kind != "vhroot" {
			ambiguous = true
		}
	}, func(block openLiteSpeedConfigBlock, _ int, closing bool) {
		if block.depth == 0 {
			active = isOpenLiteSpeedTemplate(block.kind) && !closing
			if active {
				templates = append(templates, template{})
				ambiguous = ambiguous || block.arity != 2 || !core.ValidOpenLiteSpeedConfigName(block.name)
			}
			return
		}
		if !active || closing {
			return
		}
		current := &templates[len(templates)-1]
		if block.depth != 1 || block.kind != "member" || block.arity != 2 ||
			!core.ValidOpenLiteSpeedConfigName(block.name) || strings.EqualFold(block.name, selected) || len(current.members) >= 128 {
			ambiguous = true
			return
		}
		current.members = append(current.members, block.name)
	})
	if err != nil || partial || ambiguous || len(templates) > 16 {
		return badTemplate
	}
	for _, tmpl := range templates {
		if len(tmpl.members) == 0 {
			continue
		}
		name := strings.TrimPrefix(tmpl.file, "$SERVER_ROOT/")
		name = strings.TrimPrefix(name, "/usr/local/lsws/")
		name, ok := strings.CutPrefix(name, "conf/templates/")
		if !ok || !core.ValidOpenLiteSpeedConfigName(name) || !strings.HasSuffix(name, ".conf") {
			return badTemplate
		}
		raw, err := readTemplate(openLiteSpeedConfigRoot + "templates/" + name)
		if err != nil || !openLiteSpeedTemplateConfigDistinct(raw, selectedPath, tmpl.members) ||
			suitable != nil && !suitable(raw, tmpl.members) {
			return badTemplate
		}
	}
	return nil
}

func openLiteSpeedTemplateConfigDistinct(raw, selectedPath string, members []string) bool {
	var file string
	ambiguous := false
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if !strings.EqualFold(fields[0], "configFile") {
			return
		}
		if len(fields) != 2 || len(stack) != 0 || file != "" {
			ambiguous = true
			return
		}
		file = fields[1]
	}, func(openLiteSpeedConfigBlock, int, bool) {})
	if err != nil || partial || ambiguous || file == "" {
		return false
	}
	for _, member := range members {
		path, valid := openLiteSpeedVhostConfigPath(strings.ReplaceAll(file, "$VH_NAME", member))
		if !valid || strings.EqualFold(path, selectedPath) {
			return false
		}
	}
	return true
}
