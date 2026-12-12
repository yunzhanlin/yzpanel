//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const openLiteSpeedSiteData = "/var/www/vhosts"

var errOpenLiteSpeedSiteLog = errors.New("无法核对该站点的独立日志文件")

// Accept distinct top-level roots within the project's own named site volume.
func openLiteSpeedSiteLogRoot(server, selected string) (string, error) {
	roots := make(map[string]string)
	malformed := false
	partial, err := walkOpenLiteSpeedConfig(server, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if !strings.EqualFold(fields[0], "vhRoot") || len(stack) == 0 {
			return
		}
		if isOpenLiteSpeedTemplate(stack[0].kind) {
			// Per-member root overrides require a separate resolution.
			malformed = true
			return
		}
		if len(stack) != 1 || stack[0].kind != "virtualhost" {
			return
		}
		name := stack[0].name
		original := roots[name]
		if len(fields) != 2 || original != "" {
			malformed = true
			return
		}
		root := strings.TrimSuffix(fields[1], "/")
		leaf, ok := strings.CutPrefix(root, openLiteSpeedSiteData+"/")
		if !ok || !core.ValidOpenLiteSpeedConfigName(leaf) {
			malformed = true
			return
		}
		roots[name] = root
	}, func(b openLiteSpeedConfigBlock, _ int, closing bool) {
		if closing && b.depth == 0 && b.kind == "virtualhost" && roots[b.name] == "" {
			malformed = true
		}
	})
	root := roots[selected]
	if err != nil || partial || malformed || root == "" {
		return "", errOpenLiteSpeedSiteLog
	}
	for site, other := range roots {
		if site != selected && other == root {
			return "", errOpenLiteSpeedSiteLog
		}
	}
	return root, nil
}

func openLiteSpeedTemplateLogRootsDistinct(raw, selectedRoot string, members []string) bool {
	var root string
	invalid := false
	partial, err := walkOpenLiteSpeedConfig(raw, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if !strings.EqualFold(fields[0], "vhRoot") {
			return
		}
		if len(stack) != 0 || len(fields) != 2 || root != "" {
			invalid = true
			return
		}
		root = strings.TrimSuffix(fields[1], "/")
	}, func(openLiteSpeedConfigBlock, int, bool) {})
	if err != nil || partial || invalid || root == "" {
		return false
	}
	for _, name := range members {
		expanded := strings.ReplaceAll(root, "$VH_NAME", name)
		leaf, ok := strings.CutPrefix(expanded, openLiteSpeedSiteData+"/")
		if !ok || !core.ValidOpenLiteSpeedConfigName(leaf) || expanded == selectedRoot {
			return false
		}
	}
	return true
}

// Accept only the native top-level log directive and its explicit scope.
// The server-wide log is never opened for a vhost query.
func openLiteSpeedLogPath(config, root, kind string) (relative, state string, err error) {
	logName, useServer := "", ""
	count := 0
	invalid := false
	partial, walkErr := walkOpenLiteSpeedConfig(config, func(stack []openLiteSpeedConfigBlock, fields []string, _ int) {
		if len(stack) != 1 || stack[0].kind != kind+"log" || !strings.EqualFold(fields[0], "useServer") {
			return
		}
		if len(fields) != 2 || useServer != "" || fields[1] != "0" && fields[1] != "1" {
			invalid = true
			return
		}
		useServer = fields[1]
	}, func(b openLiteSpeedConfigBlock, _ int, closing bool) {
		if !closing && b.depth == 0 && b.kind == kind+"log" {
			count++
			invalid = invalid || b.arity != 2
			logName = b.name
		}
	})
	if walkErr != nil || partial || invalid || count != 1 || useServer == "" {
		return "", "", errOpenLiteSpeedSiteLog
	}
	if useServer == "1" {
		return "", "inherited", nil
	}
	logName = strings.Replace(logName, "$VH_ROOT/", root+"/", 1)
	leaf, local := strings.CutPrefix(logName, root+"/logs/")
	if !local || !core.ValidOpenLiteSpeedConfigName(leaf) || !strings.HasSuffix(leaf, ".log") {
		return "", "", errOpenLiteSpeedSiteLog
	}
	return path.Join(path.Base(root), "logs", leaf), "ready", nil
}

func openLiteSpeedReadLogTail(root *os.File, relative string) (content string, truncated, missing bool, err error) {
	dir, err := openLiteSpeedOpenPath(int(root.Fd()), path.Dir(relative), unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, true, nil
	}
	if err != nil {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	defer dir.Close()
	leaf := path.Base(relative)
	f, err := openLiteSpeedOpenPath(int(dir.Fd()), leaf, unix.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, true, nil
	}
	if err != nil {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	defer f.Close()
	st, err := coldStorageStat(f)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size < 0 {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	size := min(st.Size, int64(core.OpenLiteSpeedLogReadLimit))
	buf := make([]byte, size)
	if _, err := f.ReadAt(buf, st.Size-size); err != nil {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	// Refuse a rotated entry rather than pairing previous bytes with a new path.
	var current unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), leaf, &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		current.Dev != st.Dev || current.Ino != st.Ino || current.Mode != st.Mode || current.Nlink != 1 || current.Size < st.Size {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	now, err := openLiteSpeedOpenPath(int(root.Fd()), path.Dir(relative), unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	defer now.Close()
	directory, dirErr := coldStorageStat(dir)
	named, namedErr := coldStorageStat(now)
	if dirErr != nil || namedErr != nil || directory.Dev != named.Dev || directory.Ino != named.Ino {
		return "", false, false, errOpenLiteSpeedSiteLog
	}
	truncated = size < st.Size
	if truncated {
		if line := bytes.IndexByte(buf, '\n'); line >= 0 {
			buf = buf[line+1:]
		}
	}
	return strings.ToValidUTF8(strings.ReplaceAll(string(buf), "\x00", ""), ""), truncated, false, nil
}

func readOpenLiteSpeedSiteLog(ctx context.Context, id, site, kind string) (core.OpenLiteSpeedSiteLog, error) {
	out := core.OpenLiteSpeedSiteLog{ProjectID: id, Site: site, Kind: kind}
	err := withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, container composeHTTPContainer) error {
		main, err := openOpenLiteSpeedRewriteVolume(ctx, project, container, openLiteSpeedConfigRoot+"httpd_config.conf")
		if err != nil {
			return err
		}
		defer main.close()
		raw, previous, err := main.read(main.name)
		if err != nil {
			return err
		}
		root, err := openLiteSpeedSiteLogRoot(string(raw), site)
		if err != nil {
			return err
		}
		selected, err := openLiteSpeedSelectedConfigPath(string(raw), site)
		if err != nil {
			return err
		}
		type configSnapshot struct {
			file *openLiteSpeedRewriteVolume
			data []byte
			info unix.Stat_t
		}
		var templates []configSnapshot
		err = verifyOpenLiteSpeedTemplateMapping(string(raw), site, selected, func(templatePath string) (string, error) {
			file, err := openOpenLiteSpeedRewriteVolume(ctx, project, container, templatePath)
			if err != nil {
				return "", err
			}
			data, info, err := file.read(file.name)
			if err != nil {
				file.close()
				return "", err
			}
			templates = append(templates, configSnapshot{file, data, info})
			return string(data), nil
		}, func(template string, members []string) bool {
			return openLiteSpeedTemplateLogRootsDistinct(template, root, members)
		})
		defer func() {
			for _, template := range templates {
				template.file.close()
			}
		}()
		if err != nil {
			return err
		}
		config, err := openOpenLiteSpeedRewriteVolume(ctx, project, container, selected)
		if err != nil {
			return err
		}
		defer config.close()
		vhost, vhostBefore, err := config.read(config.name)
		if err != nil {
			return err
		}
		relative, state, err := openLiteSpeedLogPath(string(vhost), root, kind)
		if err != nil {
			return err
		}
		out.State = state
		if state == "ready" {
			volume, _, err := openManagedOpenLiteSpeedVolume(ctx, project, container, "site-data", openLiteSpeedSiteData)
			if err != nil {
				return err
			}
			defer volume.Close()
			var missing bool
			out.Content, out.Truncated, missing, err = openLiteSpeedReadLogTail(volume, relative)
			if err != nil {
				return err
			}
			if missing {
				out.State = "pending"
			}
		}
		for _, template := range templates {
			current, info, err := template.file.read(template.file.name)
			if err != nil || !sameOpenLiteSpeedConfigStat(template.info, info) ||
				!bytes.Equal(template.data, current) || !template.file.visible() {
				return errOpenLiteSpeedSiteLog
			}
		}
		serverAfter, current, mainErr := main.read(main.name)
		vhostAfter, vhostCurrent, vhostErr := config.read(config.name)
		if mainErr != nil || vhostErr != nil || !sameOpenLiteSpeedConfigStat(previous, current) ||
			!sameOpenLiteSpeedConfigStat(vhostBefore, vhostCurrent) || !bytes.Equal(raw, serverAfter) ||
			!bytes.Equal(vhost, vhostAfter) || !main.visible() || !config.visible() {
			return errOpenLiteSpeedSiteLog
		}
		return nil
	})
	return out, err
}

func openLiteSpeedSiteLogRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	site, kind, valid := core.OpenLiteSpeedLogSelection(r)
	if !core.ValidID(id) || !valid {
		respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 项目、网站或日志类型无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	out, err := readOpenLiteSpeedSiteLog(ctx, id, site, kind)
	if err != nil || !out.ValidFor(id, site, kind) {
		respond(w, http.StatusConflict, map[string]string{"error": "无法核对所选站点的实际日志"})
		return
	}
	respond(w, http.StatusOK, out)
}
