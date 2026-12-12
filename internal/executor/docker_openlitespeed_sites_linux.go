//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"

	"local/panel/internal/core"
)

const openLiteSpeedConfigRoot = "/usr/local/lsws/conf/"
const openLiteSpeedConfigReadLimit = core.OpenLiteSpeedConfigReadLimit

// The argument is a previously validated container path. No command or host
// path is accepted from the panel. Read only regular, non-symlink config files.
const openLiteSpeedReadConfig = `
set -eu
p=$1
test "$(readlink -f -- "$p")" = "$p"
test -f "$p"
exec head -c 131073 -- "$p"
`

func readOpenLiteSpeedConfigFile(ctx context.Context, container, file string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "exec",
		container, "/bin/sh", "-c", openLiteSpeedReadConfig, "read-config", file)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	output := &boundedBuffer{max: openLiteSpeedConfigReadLimit}
	cmd.Stdout, cmd.WaitDelay = output, time.Second
	if err := cmd.Run(); err != nil || output.truncated {
		return "", errors.New("无法完整读取 OpenLiteSpeed 容器配置")
	}
	return output.String(), nil
}

type openLiteSpeedConfigBlock struct {
	kind  string
	name  string
	arity int
	depth int
}

// Walk only the native text format. Includes and templates are reported as
// partial instead of following other files or guessing their configuration.
func walkOpenLiteSpeedConfig(raw string, property func([]openLiteSpeedConfigBlock, []string, int), block func(openLiteSpeedConfigBlock, int, bool)) (bool, error) {
	var stack []openLiteSpeedConfigBlock
	var heredoc string
	partial := false
	for lineNumber, row := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(row)
		if heredoc != "" {
			if line == heredoc {
				heredoc = ""
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if body, _, ok := strings.Cut(line, " #"); ok {
			line = strings.TrimSpace(body)
		}
		if line == "}" {
			if len(stack) == 0 {
				return false, errors.New("OpenLiteSpeed 配置块缺少对应开头")
			}
			block(stack[len(stack)-1], lineNumber, true)
			stack = stack[:len(stack)-1]
			continue
		}
		if len(stack) >= 32 {
			return false, errors.New("OpenLiteSpeed 配置嵌套超出核对上限")
		}
		if header, ok := strings.CutSuffix(line, "{"); ok {
			fields := strings.Fields(header)
			if len(fields) == 0 {
				return false, errors.New("OpenLiteSpeed 配置块没有名称")
			}
			next := openLiteSpeedConfigBlock{kind: strings.ToLower(fields[0]), arity: len(fields), depth: len(stack)}
			if len(fields) == 2 {
				next.name = fields[1]
			}
			block(next, lineNumber, false)
			stack = append(stack, next)
			continue
		}
		fields := strings.Fields(line)
		if strings.HasPrefix(fields[len(fields)-1], "<<<") {
			heredoc = strings.TrimPrefix(fields[len(fields)-1], "<<<")
			if heredoc == "" {
				return false, errors.New("OpenLiteSpeed 多行配置缺少结束标记")
			}
		}
		if strings.EqualFold(fields[0], "include") {
			partial = true
			continue
		}
		property(stack, fields, lineNumber)
	}
	if len(stack) != 0 || heredoc != "" {
		return false, errors.New("OpenLiteSpeed 容器配置没有完整结束")
	}
	return partial, nil
}

type openLiteSpeedVirtualHost struct {
	core.OpenLiteSpeedSiteConfig
	file string
}

func parseOpenLiteSpeedSites(raw string) ([]openLiteSpeedVirtualHost, bool, error) {
	sites := make([]openLiteSpeedVirtualHost, 0)
	index := map[string]int{}
	listeners := map[string]bool{}
	var mappings []struct {
		site, listener string
		domains        []string
	}
	malformed := false
	unresolved := false
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if len(stack) != 1 {
			return
		}
		b := stack[0]
		switch strings.ToLower(fields[0]) {
		case "configfile":
			if i, found := index[b.name]; b.kind == "virtualhost" && found {
				site := &sites[i]
				if len(fields) != 2 || site.file != "" {
					malformed = true
					return
				}
				site.file = fields[1]
			}
		case "map":
			if b.kind == "listener" && core.ValidOpenLiteSpeedConfigName(b.name) {
				if len(fields) < 3 || len(mappings) >= 512 {
					unresolved = true
					return
				}
				mappings = append(mappings, struct {
					site, listener string
					domains        []string
				}{fields[1], b.name, strings.FieldsFunc(strings.Join(fields[2:], " "), func(r rune) bool { return r == ' ' || r == ',' })})
			}
		}
	}, func(b openLiteSpeedConfigBlock, _ int, closing bool) {
		if closing || b.depth != 0 {
			return
		}
		switch b.kind {
		case "virtualhost":
			if _, duplicate := index[b.name]; !core.ValidOpenLiteSpeedConfigName(b.name) || duplicate || len(sites) >= 128 {
				malformed = true
				return
			}
			index[b.name] = len(sites)
			sites = append(sites, openLiteSpeedVirtualHost{OpenLiteSpeedSiteConfig: core.OpenLiteSpeedSiteConfig{
				Name: b.name, Bindings: []core.OpenLiteSpeedSiteBinding{},
			}})
		case "listener":
			if !core.ValidOpenLiteSpeedConfigName(b.name) || listeners[b.name] {
				malformed = true
			}
			listeners[b.name] = true
		case "vhtemplate", "virtualhosttemplate":
			unresolved = true
		}
	})
	if err != nil {
		return nil, false, err
	}
	if malformed {
		return nil, false, errors.New("OpenLiteSpeed 网站或监听器定义无法唯一核对")
	}
	for _, m := range mappings {
		i, exists := index[m.site]
		if !exists || len(m.domains) == 0 || len(m.domains) > 128 {
			unresolved = true
			continue
		}
		host := &sites[i]
		var binding *core.OpenLiteSpeedSiteBinding
		for i := range host.Bindings {
			if host.Bindings[i].Listener == m.listener {
				binding = &host.Bindings[i]
				break
			}
		}
		if binding == nil {
			if len(host.Bindings) >= 64 {
				unresolved = true
				continue
			}
			host.Bindings = append(host.Bindings, core.OpenLiteSpeedSiteBinding{Listener: m.listener, Domains: []string{}})
			binding = &host.Bindings[len(host.Bindings)-1]
		}
		for _, rawDomain := range m.domains {
			domain := strings.ToLower(rawDomain)
			if !core.ValidOpenLiteSpeedBindingDomain(domain) || len(binding.Domains) >= 128 {
				unresolved = true
				continue
			}
			seen := false
			for _, existing := range binding.Domains {
				if domain == existing {
					seen = true
					break
				}
			}
			if !seen {
				binding.Domains = append(binding.Domains, domain)
			}
		}
		if len(binding.Domains) == 0 {
			host.Bindings = host.Bindings[:len(host.Bindings)-1]
		}
	}
	return sites, partial || unresolved, nil
}

func openLiteSpeedVhostConfigPath(value string) (string, bool) {
	value = strings.Trim(value, "\"")
	value = strings.TrimPrefix(value, "$SERVER_ROOT/")
	if strings.HasPrefix(value, "conf/") {
		value = "/usr/local/lsws/" + value
	}
	relative, ok := strings.CutPrefix(value, openLiteSpeedConfigRoot+"vhosts/")
	if !ok || path.Clean(value) != value {
		return "", false
	}
	parts := strings.Split(relative, "/")
	return value, len(parts) == 2 && core.ValidOpenLiteSpeedConfigName(parts[0]) &&
		core.ValidOpenLiteSpeedConfigName(parts[1]) && strings.HasSuffix(parts[1], ".conf")
}

func parseOpenLiteSpeedRewrite(raw string) (core.OpenLiteSpeedRewrite, error) {
	var report core.OpenLiteSpeedRewrite
	blocks := 0
	malformed := false
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if len(stack) == 2 && stack[0].kind == "context" && stack[1].kind == "rewrite" &&
			strings.EqualFold(fields[0], "rewritefile") {
			if len(fields) == 2 && report.ContextRewriteFiles < 256 {
				report.ContextRewriteFiles++
			} else {
				malformed = true
			}
		}
		if len(stack) != 1 || stack[0].kind != "rewrite" {
			return
		}
		var target **bool
		switch strings.ToLower(fields[0]) {
		case "enable":
			target = &report.Enabled
		case "autoloadhtaccess":
			target = &report.AutoLoadHtaccess
		default:
			return
		}
		if len(fields) != 2 || *target != nil || fields[1] != "0" && fields[1] != "1" {
			malformed = true
			return
		}
		value := fields[1] == "1"
		*target = &value
	}, func(b openLiteSpeedConfigBlock, _ int, closing bool) {
		if closing || b.depth != 0 {
			return
		}
		if b.kind == "rewrite" {
			blocks++
			malformed = malformed || b.arity != 1
		}
	})
	if err != nil {
		return report, err
	}
	if partial || malformed || blocks > 1 {
		return core.OpenLiteSpeedRewrite{Partial: true}, nil
	}
	return report, nil
}

func readOpenLiteSpeedSites(ctx context.Context, id, selected string) (core.OpenLiteSpeedSiteReport, error) {
	report := core.OpenLiteSpeedSiteReport{ProjectID: id, Selected: selected, Sites: []core.OpenLiteSpeedSiteConfig{}}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return report, err
	}
	defer dir.Close()
	if journal, err := readOpenLiteSpeedRewriteJournal(dir.root, id); err == nil {
		report.PendingSite = journal.Site
	} else if !errors.Is(err, os.ErrNotExist) {
		return report, err
	}
	err = withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, instance composeHTTPContainer) error {
		serverConfig, err := readOpenLiteSpeedConfigFile(ctx, instance.ID, openLiteSpeedConfigRoot+"httpd_config.conf")
		if err != nil {
			return err
		}
		sites, partial, err := parseOpenLiteSpeedSites(serverConfig)
		if err != nil {
			return err
		}
		report.Partial = partial
		found := false
		for _, site := range sites {
			report.Sites = append(report.Sites, site.OpenLiteSpeedSiteConfig)
			if selected == "" || site.Name != selected {
				continue
			}
			found = true
			file, ok := openLiteSpeedVhostConfigPath(site.file)
			if !ok {
				report.Rewrite = &core.OpenLiteSpeedRewrite{Partial: true}
				continue
			}
			raw, err := readOpenLiteSpeedConfigFile(ctx, instance.ID, file)
			if err != nil {
				return err
			}
			rewrite, err := parseOpenLiteSpeedRewrite(raw)
			if err != nil {
				return err
			}
			report.Rewrite = &rewrite
			if project.TemplateID == core.OpenLiteSpeed194PHP8337Template {
				if parsed, err := parseOpenLiteSpeedPHPOverrides(raw); err == nil {
					report.PHPOverrides = &parsed.values
					report.UploadLimitsUnverified = parsed.uploadUnverified
					report.InputLimitsUnverified = parsed.inputUnverified
				}
			}
			if !rewrite.Partial || report.PHPOverrides != nil {
				_, accessErr := openLiteSpeedIndependentRewritePath(ctx, instance.ID, serverConfig, selected)
				report.RewriteEditable = accessErr == nil && !rewrite.Partial
				report.PHPEditable = accessErr == nil && report.PHPOverrides != nil
			}
			if report.RewriteEditable || report.PHPEditable {
				if root, err := openLiteSpeedLogRollingRoot(ctx, instance.ID, serverConfig, selected, file); err == nil {
					for _, kind := range []string{"access", "error"} {
						if setting, _, err := openLiteSpeedLogRollingValue(raw, root, kind); err == nil {
							report.LogRolling = append(report.LogRolling, setting)
						}
					}
				}
			}
			after, err := readOpenLiteSpeedConfigFile(ctx, instance.ID, openLiteSpeedConfigRoot+"httpd_config.conf")
			if err != nil || after != serverConfig {
				return errors.New("OpenLiteSpeed 网站配置读取期间发生变化，请重新读取")
			}
		}
		if selected != "" && !found {
			return errors.New("当前项目找不到所选 OpenLiteSpeed 网站")
		}
		return nil
	})
	report.ObservedAt = core.Now()
	return report, err
}

func openLiteSpeedSitesRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	selected, valid := core.OpenLiteSpeedSiteSelection(r)
	if !core.ValidID(id) || !valid {
		respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 项目标识或网站名称无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 24*time.Second)
	defer cancel()
	report, err := readOpenLiteSpeedSites(ctx, id, selected)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, report)
}
