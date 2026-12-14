package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

type cleanupScope struct {
	dir     string
	pattern *regexp.Regexp
}

var rotatedWebLog = regexp.MustCompile(`^(access|error)\.log\.[0-9]{1,4}\.gz$`)
var tempWebFile = regexp.MustCompile(`^[0-9]{10}$`)
var cleanupScopes = map[string][]cleanupScope{
	"web":  {{"/var/log/nginx", rotatedWebLog}, {"/var/log/apache2", rotatedWebLog}, {"/var/log/panel-gateway", rotatedWebLog}},
	"apt":  {{"/var/cache/apt/archives", regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9~.+:%_-]+\.deb$`)}},
	"temp": {{"/var/cache/panel-nginx/client", tempWebFile}, {"/var/cache/panel-nginx/proxy", tempWebFile}, {"/var/cache/panel-nginx/fastcgi", tempWebFile}, {"/var/cache/panel-nginx/uwsgi", tempWebFile}, {"/var/cache/panel-nginx/scgi", tempWebFile}},
}

func cleanupIdentity(root *os.Root, path, name string, before time.Time) (core.CleanupFile, bool) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 0 || !st.ModTime().Before(before) {
		return core.CleanupFile{}, false
	}
	raw := st.Sys().(*syscall.Stat_t)
	if raw.Nlink != 1 || raw.Ctim.Sec >= before.Unix() {
		return core.CleanupFile{}, false
	}
	key := fmt.Sprintf("%s/%s:%d:%d:%d:%d:%d:%d", path, name, raw.Dev, raw.Ino, st.Size(), st.ModTime().UnixNano(), raw.Ctim.Sec, raw.Ctim.Nsec)
	return core.CleanupFile{ID: core.Hash(key)[:32], Path: filepath.Join(path, name), Size: st.Size(), Modified: st.ModTime().Unix()}, true
}
func cleanupSystem(ctx context.Context, req core.SystemCleanupRequest, scopes []cleanupScope, now time.Time) (core.SystemCleanupResult, error) {
	result := core.SystemCleanupResult{Files: []core.CleanupFile{}}
	before := now.AddDate(0, 0, -req.Days)
	type candidate struct {
		root      *os.Root
		handle    *os.File
		dir, name string
		file      core.CleanupFile
	}
	found := map[string]candidate{}
	scanned := 0
	for _, scope := range scopes {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		resolved, err := filepath.EvalSymlinks(scope.dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || resolved != scope.dir {
			return result, os.ErrInvalid
		}
		root, err := os.OpenRoot(scope.dir)
		if err != nil {
			return result, err
		}
		defer root.Close()
		dir, err := root.Open(".")
		if err != nil {
			return result, err
		}
		defer dir.Close()
		if req.Category == "apt" && len(req.IDs) > 0 {
			lock, err := root.OpenFile("lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return result, err
			}
			defer lock.Close()
			if err = syscall.FcntlFlock(lock.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK}); err != nil {
				return result, err
			}
		}
		names, err := dir.Readdirnames(10001 - scanned)
		if err != nil && !errors.Is(err, io.EOF) {
			return result, err
		}
		scanned += len(names)
		if scanned > 10000 {
			return result, os.ErrInvalid
		}
		for _, name := range names {
			if !scope.pattern.MatchString(name) {
				continue
			}
			file, ok := cleanupIdentity(root, scope.dir, name, before)
			if !ok {
				continue
			}
			found[file.ID] = candidate{root, dir, scope.dir, name, file}
			if len(result.Files) < 500 {
				result.Files = append(result.Files, file)
			} else {
				result.Limited = true
			}
		}
	}
	if len(req.IDs) == 0 {
		return result, nil
	}
	for _, id := range req.IDs {
		if _, ok := found[id]; !ok {
			return result, os.ErrInvalid
		}
	}
	result.Files = []core.CleanupFile{}
	for _, id := range req.IDs {
		item := found[id]
		file, ok := cleanupIdentity(item.root, item.dir, item.name, before)
		if !ok || file != item.file || ctx.Err() != nil || syscall.Unlinkat(int(item.handle.Fd()), item.name) != nil {
			result.Skipped++
			continue
		}
		result.Removed++
		result.Bytes += file.Size
	}
	return result, nil
}
func (s *Service) systemCleanupRoutes(m *http.ServeMux) {
	for _, op := range []string{"preview", "apply"} {
		m.HandleFunc("POST /v1/disk-cleanup/"+op, func(w http.ResponseWriter, r *http.Request) {
			var req core.SystemCleanupRequest
			if !readJSON(w, r, &req) {
				return
			}
			if !req.Valid(op == "apply") {
				respond(w, 400, map[string]string{"error": "清理参数无效"})
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			guard, installed, e := s.beginModuleAlertRead("disk-analysis")
			if e != nil || !installed {
				respond(w, 409, map[string]string{"error": "磁盘分析未安装或状态异常"})
				return
			}
			defer guard.dir.Close()
			result, e := cleanupSystem(r.Context(), req, cleanupScopes[req.Category], time.Now())
			if e != nil || guard.check(r.Context()) != nil {
				respond(w, 409, map[string]string{"error": "请重新扫描核对"})
				return
			}
			respond(w, 200, result)
		})
	}
}
