package core

import (
	"errors"

	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
)

// A historical job receipt, not an inventory snapshot or a runtime selection.
// The guard attempt and original public software job have distinct identities.
type WAFUpgradeReceipt struct {
	JobID          string `json:"job_id"`
	AttemptID      string `json:"attempt_id"`
	SourceVersion  string `json:"source_version"`
	TargetVersion  string `json:"target_version"`
	State          string `json:"state"`
	Operation      string `json:"operation"`
	NginxReleaseID string `json:"nginx_release_id"`
	EngineJobID    string `json:"engine_job_id"`
	BeforeRevision int64  `json:"before_revision"`
	Revision       int64  `json:"revision"`
}

// Keep this closed internal protocol separate from WAFVersion/catalog
// activation. Understanding a receipt does not advertise/install that version.
const wafSharedUpgradeVersion = WAFCountryDataVersion
const wafUnknownOriginalFormat = "WAF 更新回执的原规则格式不可核实"

func validateWAFUpgradeReceipt(r WAFUpgradeReceipt, job, attempt, target string) error {
	if !ValidID(job) || !ValidID(attempt) || job == attempt || r.JobID != job || r.AttemptID != attempt || !WAFCountryVersion(target) || r.TargetVersion != target || r.BeforeRevision < 0 || r.EngineJobID != "" && !ValidID(r.EngineJobID) {
		return errors.New("WAF 更新回执的原任务、尝试、版本或修订号不符")
	}
	switch r.Operation {
	case "cold", "metadata":
		if r.Revision <= r.BeforeRevision || r.Revision-r.BeforeRevision != 1 || r.Operation == "cold" && !ValidID(r.EngineJobID) || r.Operation == "metadata" && r.EngineJobID != "" {
			return errors.New("WAF 更新回执的操作、引擎或修订号不符")
		}
		switch r.SourceVersion {
		case "2.0.1", "2.1.0", "2.1.1", "2.2.0", "2.3.0", "2.4.0", "2.5.0", "2.5.1", "2.5.2":
		case WAFCountryDataVersion, appcatalog.CountryDataDebian12Version, appcatalog.CountryDataUbuntuLTSVersion:
			if !appcatalog.CountryDataReleaseAdvance(r.SourceVersion, target) {
				return errors.New("WAF 更新回执不能覆盖相同的原规则版本")
			}
		default:
			return errors.New(wafUnknownOriginalFormat)
		}
		if r.SourceVersion == "2.0.1" && r.Operation != "metadata" {
			return errors.New("原 WAF 版本不支持请求体引擎")
		}
	case "noop":
		if r.SourceVersion != target || r.Revision != r.BeforeRevision || r.State != "committed" {
			return errors.New("WAF 无操作回执不能表示版本或配置变更")
		}
	default:
		return errors.New("WAF 更新回执的操作类型不可核实")
	}
	if r.NginxReleaseID != "nginx-system" {
		release, ok := runtimecatalog.Find(r.NginxReleaseID)
		if !ok || release.Family != "nginx" {
			return errors.New("WAF 更新回执的原入口版本不符")
		}
	}
	switch r.State {
	case "pending", "committed", "rolled_back", "aborted":
		return nil
	default:
		return errors.New("WAF 更新回执状态不可核实")
	}
}
