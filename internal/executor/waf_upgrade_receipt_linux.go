//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
)

// Project one authenticated immutable attempt. Do not take mutation/WAF locks,
// invoke a parser, restore, restart or consult today's potentially edited
// policy. A response lost after commit remains observable after later edits.
func (s *Service) wafUpgradeReceipt(g nginxGuard, job, attempt string) (core.WAFUpgradeReceipt, error) {
	var out core.WAFUpgradeReceipt
	if !core.ValidID(job) || !core.ValidID(attempt) || job == attempt || g.JobID != attempt || !wafSoftwareGuard(g) || g.WAF.SoftwareJobID != job {
		return out, errors.New("原任务不是此 WAF 软件更新尝试")
	}
	if err := validateNginxGuard(s, g); err != nil {
		return out, err
	}
	var before, after softwareManifest
	for _, c := range g.WAF.Files.Changes {
		if c.Path == s.softwareManifestPath("nginx-waf") {
			if decodeNginxGuardObject(c.OldData, &before) != nil || decodeNginxGuardObject(c.NextData, &after) != nil {
				return out, errors.New("WAF 更新原清单图像不可核实")
			}
		}
	}
	oldCfg, err := core.DecodeWAFConfig(before.Settings)
	if err != nil {
		return out, err
	}
	nextCfg, err := core.DecodeWAFConfig(after.Settings)
	if err != nil || !wafSharedRulesVersion(after.Version) {
		return out, errors.New("WAF 更新目标清单图像不可核实")
	}
	mode := g.WAF.SoftwareMode
	if g.WAF.Format == 2 {
		mode = "cold"
	}
	return core.WAFUpgradeReceipt{JobID: job, AttemptID: attempt, SourceVersion: before.Version, TargetVersion: after.Version, State: g.State, Operation: mode, NginxReleaseID: g.NewID, EngineJobID: g.WAF.NewEngine.JobID, BeforeRevision: oldCfg.Policy.Revision, Revision: nextCfg.Policy.Revision}, nil
}

func (s *Service) wafUpgradeReceiptRoute(w http.ResponseWriter, r *http.Request) {
	job, attempt := r.PathValue("job"), r.PathValue("attempt")
	if !core.ValidID(job) || !core.ValidID(attempt) || job == attempt {
		respond(w, 400, map[string]string{"error": "WAF 原任务或尝试身份无效"})
		return
	}
	g, err := readNginxGuardWithService(s, filepath.Join(s.Config.StateDir, "nginx-switches"), attempt)
	if errors.Is(err, os.ErrNotExist) {
		respond(w, 404, map[string]string{"error": "原 WAF 更新尝试尚无持久恢复记录"})
		return
	}
	if err != nil {
		respond(w, 409, map[string]string{"error": err.Error()})
		return
	}
	out, err := s.wafUpgradeReceipt(g, job, attempt)
	if err != nil {
		respond(w, 409, map[string]string{"error": err.Error()})
		return
	}
	respond(w, 200, out)
}
