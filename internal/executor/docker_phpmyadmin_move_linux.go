//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"local/panel/internal/core"
)

func phpMyAdminRuntimeChoice(ctx context.Context, source composeMetadata, sourceMode string, site core.Site, id string) (core.PhpMyAdminPortalRuntime, error) {
	var out core.PhpMyAdminPortalRuntime
	err := withVerifiedPhpMyAdmin(ctx, id, func(project composeMetadata, container phpMyAdminInspection, mode string) error {
		if source.ID == project.ID || source.HostPort == project.HostPort || source.TemplateID == project.TemplateID ||
			sourceMode != mode || source.MySQLServerID != project.MySQLServerID {
			return errors.New("候选运行环境必须使用不同镜像和相同数据库连接")
		}
		if mode == "local_socket" && phpMyAdminDatabaseReachability(ctx, project.ID, project.MySQLServerID) != "reachable" {
			return errors.New("候选运行环境的 MySQL 套接字未响应")
		}
		runtime := inspectPhpMyAdminPHP(ctx, container.ID)
		if runtime == nil {
			return errors.New("候选 PHP 进程无法核对")
		}
		out = core.PhpMyAdminPortalRuntime{ProjectID: id, Name: project.Name,
			TemplateID: project.TemplateID, Port: project.HostPort, PHPVersion: runtime.Version}
		if !out.Valid() {
			return errors.New("候选运行环境元数据无效")
		}
		return verifyPhpMyAdminHTTPSLogin(ctx, site, project.HostPort)
	})
	return out, err
}

func phpMyAdminPortalRuntimes(ctx context.Context, project string, in core.PhpMyAdminPortalRuntimeRequest) ([]core.PhpMyAdminPortalRuntime, error) {
	choices := make([]core.PhpMyAdminPortalRuntime, 0)
	err := withVerifiedPhpMyAdmin(ctx, project, func(source composeMetadata, _ phpMyAdminInspection, mode string) error {
		if in.Site.Settings.PhpMyAdminPanelProject != source.ID || !core.PhpMyAdminMatchesHTTPSProxy(in.Site, source.HostPort) {
			return errors.New("原授权入口和回环端口无法核对")
		}
		if in.NextProject != "" {
			target, err := phpMyAdminRuntimeChoice(ctx, source, mode, in.Site, in.NextProject)
			if err != nil {
				return err
			}
			choices = append(choices, target)
			return nil
		}
		directory, err := os.Open(dockerProjects)
		if err != nil {
			return err
		}
		defer directory.Close()
		entries, err := directory.ReadDir(257)
		if err != nil || len(entries) > 256 {
			return errors.New("运行环境清单无法在当前限制内核对")
		}
		for _, entry := range entries {
			if !entry.IsDir() || !core.ValidID(entry.Name()) || entry.Name() == source.ID {
				continue
			}
			meta, _, err := readComposeMetadata(entry.Name())
			if err != nil || !core.IsPhpMyAdminTemplate(meta.TemplateID) || meta.TemplateID == source.TemplateID ||
				meta.MySQLServerID != source.MySQLServerID {
				continue
			}
			if target, err := phpMyAdminRuntimeChoice(ctx, source, mode, in.Site, meta.ID); err == nil {
				choices = append(choices, target)
				if len(choices) == 8 {
					break
				}
			}
		}
		return nil
	})
	return choices, err
}

func verifyPhpMyAdminPortalMove(ctx context.Context, in core.ApplyRequest) error {
	move := in.PhpMyAdminMove
	source, valid := move.SourceSite(in.Site)
	if !valid || !in.Enabled || len(in.ExpectedConfigSHA) != 64 {
		return errors.New("切换任务缺少原授权入口或实际配置摘要")
	}
	probe, cancel := context.WithTimeout(ctx, 23*time.Second)
	defer cancel()
	choices, err := phpMyAdminPortalRuntimes(probe, move.PreviousProject,
		core.PhpMyAdminPortalRuntimeRequest{Site: source, NextProject: move.NextProject})
	if err != nil || len(choices) != 1 || choices[0].ProjectID != move.NextProject ||
		choices[0].Port != move.NextPort || choices[0].TemplateID != move.NextTemplate {
		return errors.New("目标 phpMyAdmin 的原回执或实际联通状态已变化")
	}
	return nil
}

func (s *Service) servePhpMyAdminPortalRuntimes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	project := r.PathValue("id")
	if !core.ValidID(project) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "源项目无效"})
		return
	}
	var in core.PhpMyAdminPortalRuntimeRequest
	if !readJSON(w, r, &in) {
		return
	}
	if !core.ValidID(in.Site.ID) || in.NextProject != "" && !core.ValidID(in.NextProject) {
		respond(w, http.StatusBadRequest, map[string]string{"error": "候选项目或站点无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 23*time.Second)
	defer cancel()
	result, err := phpMyAdminPortalRuntimes(ctx, project, in)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, result)
}
