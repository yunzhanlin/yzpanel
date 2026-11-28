//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"local/panel/internal/core"
)

// An explicit build must retain its target even while Core is unavailable.
// Terminal artifacts alone do not permanently reserve an inactive runtime.
func (s *Service) wafEngineRuntimeReferences(parent context.Context, release string) ([]core.RuntimeReference, error) {
	out := []core.RuntimeReference{}
	if err := s.wafOwnedDirectory(wafEngineRequests, false); errors.Is(err, os.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(wafEngineRequests)
	if err != nil || len(entries) > 64 {
		return nil, errors.New("无法完整核对原生 WAF 构建请求")
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".json")
		if entry.IsDir() || !core.ValidID(id) || entry.Name() != id+".json" {
			return nil, errors.New("原生 WAF 构建请求包含未知条目")
		}
		request, err := readWAFEngineControlRecord(wafEngineRequests, id)
		if err != nil {
			return nil, err
		}
		if request.NginxReleaseID != release {
			continue
		}
		record, err := readWAFBuildRecord(id)
		if err == nil {
			if record.NginxReleaseID != request.NginxReleaseID {
				return nil, errors.New("原生 WAF 构建与请求目标不一致")
			}
			if record.State == "ready" || record.State == "failed" {
				continue
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		status, err := s.wafEngineStatus(ctx, id)
		if err != nil {
			return nil, err
		}
		if status.State != "failed" {
			out = append(out, core.RuntimeReference{Kind: "waf_engine_build", ID: id, Name: "Nginx WAF 目标程序构建", State: status.State})
		}
	}
	return out, nil
}
