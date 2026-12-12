//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"local/panel/internal/core"
)

func readOpenLiteSpeedConfiguration(ctx context.Context, id, selected string) (core.OpenLiteSpeedConfiguration, error) {
	out := core.OpenLiteSpeedConfiguration{ProjectID: id, Site: selected}
	err := withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, container composeHTTPContainer) error {
		mainPath := openLiteSpeedConfigRoot + "httpd_config.conf"
		main, err := openOpenLiteSpeedRewriteVolume(ctx, project, container, mainPath)
		if err != nil {
			return err
		}
		defer main.close()
		raw, info, err := main.read(main.name)
		if err != nil {
			return err
		}
		file, content := mainPath, string(raw)
		if selected != "" {
			file, err = openLiteSpeedSelectedConfigPath(content, selected)
			if err != nil {
				return err
			}
			vhost, err := openOpenLiteSpeedRewriteVolume(ctx, project, container, file)
			if err != nil {
				return err
			}
			defer vhost.close()
			vhostRaw, _, err := vhost.read(vhost.name)
			if err != nil {
				return err
			}
			after, current, err := main.read(main.name)
			if err != nil || !sameOpenLiteSpeedConfigStat(info, current) || !bytes.Equal(raw, after) {
				return errors.New("OpenLiteSpeed 网站映射已变化，请重新读取")
			}
			content = string(vhostRaw)
		}
		out.Path = strings.TrimPrefix(file, openLiteSpeedConfigRoot)
		out.Content, out.SHA256 = content, core.Hash(content)
		if !out.ValidFor(id, selected) {
			return errors.New("OpenLiteSpeed 配置必须为有效的 UTF-8 文本")
		}
		return nil
	})
	return out, err
}

func openLiteSpeedSelectedConfigPath(server, selected string) (string, error) {
	sites, _, err := parseOpenLiteSpeedSites(server)
	if err != nil {
		return "", err
	}
	for _, site := range sites {
		if file, ok := openLiteSpeedVhostConfigPath(site.file); site.Name == selected && ok {
			return file, nil
		}
	}
	return "", errors.New("找不到所选 OpenLiteSpeed 网站的受管配置文件")
}

func openLiteSpeedConfigurationRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	selected, valid := core.OpenLiteSpeedSiteSelection(r)
	if !core.ValidID(id) || !valid {
		respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 项目标识或网站名称无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 24*time.Second)
	defer cancel()
	out, err := readOpenLiteSpeedConfiguration(ctx, id, selected)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, out)
}
