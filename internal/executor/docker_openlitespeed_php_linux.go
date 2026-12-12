//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"time"

	"local/panel/internal/core"
)

// Use the container's non-root CLI and the companion LSAPI binary for the
// installed runtime. Do not read phpinfo or pass user-controlled commands.
func runOpenLiteSpeedPHPProbe(ctx context.Context, id, binary, flag string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "exec", "--user", "65534:65534", id, binary, flag)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	output := &boundedBuffer{max: 16 << 10}
	cmd.Stdout, cmd.WaitDelay = output, time.Second
	if err := cmd.Run(); err != nil || output.truncated {
		return "", errors.New("OpenLiteSpeed PHP 原生检查未完成")
	}
	return output.String(), nil
}

func parseOpenLiteSpeedPHPInfo(id, version, modules string) (core.OpenLiteSpeedPHPInfo, error) {
	out := core.OpenLiteSpeedPHPInfo{ProjectID: id, ObservedAt: core.Now()}
	first := strings.Fields(strings.SplitN(version, "\n", 2)[0])
	if len(first) < 3 || first[0] != "PHP" || first[2] != "(litespeed)" {
		return out, errors.New("OpenLiteSpeed LSAPI 版本无法核对")
	}
	out.Version = first[1]
	seen := map[string]bool{}
	inModules := false
	for _, line := range strings.Split(modules, "\n") {
		line = strings.TrimSpace(line)
		switch line {
		case "[PHP Modules]", "[Zend Modules]":
			inModules = true
		case "":
		default:
			if !inModules {
				return out, errors.New("OpenLiteSpeed PHP 扩展清单来源无法核对")
			}
			key := strings.ToLower(line)
			if !seen[key] {
				seen[key] = true
				out.Extensions = append(out.Extensions, line)
			}
		}
	}
	sort.Slice(out.Extensions, func(i, j int) bool { return strings.ToLower(out.Extensions[i]) < strings.ToLower(out.Extensions[j]) })
	if !core.ValidOpenLiteSpeedPHPInfo(out) {
		return out, errors.New("OpenLiteSpeed PHP 扩展清单无法核对")
	}
	return out, nil
}

func readOpenLiteSpeedPHPInfo(ctx context.Context, id string) (core.OpenLiteSpeedPHPInfo, error) {
	var report core.OpenLiteSpeedPHPInfo
	err := withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, instance composeHTTPContainer) error {
		if project.TemplateID != core.OpenLiteSpeed194PHP8337Template {
			return errors.New("该项目没有受管的 OpenLiteSpeed PHP 8.3 运行时")
		}
		const phpDir = "/usr/local/lsws/lsphp83/bin/"
		version, err := runOpenLiteSpeedPHPProbe(ctx, instance.ID, phpDir+"lsphp", "-v")
		if err != nil {
			return err
		}
		modules, err := runOpenLiteSpeedPHPProbe(ctx, instance.ID, phpDir+"php8.3", "-m")
		if err != nil {
			return err
		}
		report, err = parseOpenLiteSpeedPHPInfo(id, version, modules)
		return err
	})
	if err != nil {
		return core.OpenLiteSpeedPHPInfo{}, err
	}
	return report, nil
}

func openLiteSpeedPHPRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !core.ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 项目标识或查询参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 17*time.Second)
	defer cancel()
	report, err := readOpenLiteSpeedPHPInfo(ctx, id)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, report)
}
