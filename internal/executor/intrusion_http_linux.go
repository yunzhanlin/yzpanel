//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"local/panel/internal/core"
)

// More specific than the generic software route. The request cannot carry the
// WAF site's inventory, retry intent, caller-chosen attempt or an executable.
func (s *Service) intrusionMutationRoutes(m *http.ServeMux) {
	s.intrusionJobReceiptRoutes(m)
	m.HandleFunc("POST /v1/software/intrusion-prevention/{action}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		var in struct {
			Settings map[string]any `json:"settings"`
			Version  string         `json:"version"`
			JobID    string         `json:"job_id"`
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil || decodeIntrusionV2JSON(raw, &in) != nil || !core.ValidID(in.JobID) {
			respond(w, 400, map[string]string{"error": "防入侵原任务请求缺失、重复、未知或超过固定范围"})
			return
		}
		action := r.PathValue("action")
		if action != "install" && action != "update" && action != "configure" && action != "uninstall" && action != "recover" && action != "migrate" {
			respond(w, 400, map[string]string{"error": "防入侵操作无效"})
			return
		}
		if (action == "install" || action == "update") && !core.IntrusionTransactionalVersion(in.Version) ||
			action == "migrate" && in.Version != intrusionTransactionVersion {
			respond(w, 409, map[string]string{"error": "防入侵操作未绑定当前精确处理器版本"})
			return
		}
		if action != "install" && action != "update" && action != "migrate" && in.Version != "" || (action == "update" || action == "uninstall" || action == "migrate") && len(in.Settings) != 0 {
			respond(w, 400, map[string]string{"error": "防入侵请求附带额外版本或限额意图"})
			return
		}
		if action == "migrate" {
			if err := core.CheckIntrusionMigrationRelease(); err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
		}
		unlock, err := s.lockWebMutationContext(r.Context(), false)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		defer unlock()
		if _, err := s.readSoftwareManifest("intrusion-prevention"); err != nil && !errors.Is(err, os.ErrNotExist) {
			respond(w, 409, map[string]any{"error": "防入侵原安装身份无法核对；未执行变更", "state_unknown": true})
			return
		}
		result := core.ApplyResult{Steps: []core.Step{}}
		add := func(message string) {
			result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: message})
		}
		ctx = context.WithValue(r.Context(), intrusionJobContextKey{}, in.JobID)
		if action == "install" || action == "update" {
			ctx = context.WithValue(ctx, intrusionVersionContextKey{}, in.Version)
		}
		if action == "migrate" {
			err = s.startIntrusionMigrationWorker(ctx, in.JobID, add)
		} else if action == "recover" {
			err = s.recoverIntrusionOperation(ctx, in.Settings, add)
		} else {
			err = s.applyIntrusionOperation(ctx, in.Settings, action, add)
		}
		if err != nil {
			respond(w, 409, map[string]any{"error": err.Error(), "steps": result.Steps})
			return
		}
		result.Status = map[string]string{"install": "installed", "update": "updated", "configure": "configured", "uninstall": "uninstalled", "recover": "recovered"}[action]
		respond(w, 200, result)
	})
}
