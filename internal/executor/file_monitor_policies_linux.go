//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"sort"
)

func (s *Service) fileMonitorPolicyPaths(siteID string) ([]string, error) {
	root := filepath.Join(s.moduleDir("file-monitor"), "baselines")
	if err := ordinary(root, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		site := entry.Name()
		if !entry.IsDir() || !core.ValidID(site) || siteID != "" && site != siteID {
			continue
		}
		path := filepath.Join(root, site, "baseline.json")
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// Each sweep admits a bounded batch. The last examined name, rather than a
// permanently fixed prefix, lets later sites run even if earlier ones stay due.
func (s *Service) integrityScheduledPaths(id string) []string {
	if id != "file-monitor" {
		paths, _ := filepath.Glob(filepath.Join(s.moduleDir(id), "baselines", "*", "baseline.json"))
		return paths[:min(len(paths), 100)]
	}
	paths, err := s.fileMonitorPolicyPaths("")
	if err != nil || len(paths) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	start := sort.Search(len(paths), func(i int) bool { return paths[i] > s.fileMonitorScheduleCursor })
	if start == len(paths) {
		start = 0
	}
	end := min(start+100, len(paths))
	s.fileMonitorScheduleCursor = paths[end-1]
	return paths[start:end]
}

func (s *Service) readFileMonitorPolicies(in core.AppModuleInput) (map[string]any, error) {
	paths, err := s.fileMonitorPolicyPaths(in.SiteID)
	if err != nil {
		return nil, err
	}
	total, offset := len(paths), in.Offset
	if total == 0 {
		offset = 0
	} else if offset >= total {
		offset = (total - 1) / in.Limit * in.Limit
	}
	end := min(offset+in.Limit, total)
	return map[string]any{
		"policies": s.integrityPolicyRows("file-monitor", paths[offset:end]),
		"scope":    integrityPolicyScope,
		"offset":   offset, "limit": in.Limit, "total": total,
		"site_id": in.SiteID, "read_only": true,
	}, nil
}

func (s *Service) fileMonitorPolicyRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/app-modules/file-monitor/policies", func(w http.ResponseWriter, r *http.Request) {
		input, err := core.ParseFileMonitorPolicyQuery(r.URL.RawQuery)
		if err != nil {
			respond(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.moduleActionInstalled(r.Context(), "file-monitor") {
			respond(w, http.StatusConflict, map[string]string{"error": "文件监控安装状态无法核对"})
			return
		}
		page, err := s.readFileMonitorPolicies(input)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "监控策略记录读取失败"})
			return
		}
		respond(w, http.StatusOK, page)
	})
}
