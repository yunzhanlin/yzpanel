//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

func systemdPoolCounter(value string) *uint64 {
	// systemd reports unaccounted values as an empty value or UINT64_MAX.
	// Limit the largest integer that can cross the browser JSON boundary.
	n, err := strconv.ParseUint(value, 10, 53)
	if err != nil {
		return nil
	}
	return &n
}

func (s *Service) samplePHPPool(ctx context.Context, instance string, readJournal, readSlowLog, readConfig bool) (core.PHPPoolDiagnostics, error) {
	out := core.PHPPoolDiagnostics{JournalState: "restricted"}
	unit, err := monitoredUnit(monitoredServiceRequest{Kind: "php", ResourceID: instance})
	if err != nil {
		return out, err
	}
	bindings, err := openMariaDBCredentialRoot(s.systemPath(phpConfigRoot + "/bindings"))
	if err != nil {
		return out, err
	}
	defer bindings.Close()
	site, rawBinding, err := readPHPPoolBinding(bindings, instance)
	if err != nil {
		return out, err
	}
	out.SiteID, out.ReleaseID, out.InstanceID = site.ID, site.PHPVersionID, instance
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit, "--property=Id,LoadState,ActiveState,SubState,ControlGroup,TasksCurrent,MemoryCurrent,CPUUsageNSec,Job,InvocationID")
	if err != nil {
		return out, err
	}
	p := parseSystemdProperties(raw)[unit]
	switch {
	case p["LoadState"] == "loaded" && p["ActiveState"] == "active" && p["SubState"] == "running" && p["ControlGroup"] == poolControlGroup(site):
		out.State = "running"
		if idlePHPSystemdJob(p["Job"]) && core.ValidPHPServiceInvocation(p["InvocationID"]) {
			out.ServiceInvocation = p["InvocationID"]
		}
		out.Metrics = core.PHPPoolMetrics{
			Tasks: systemdPoolCounter(p["TasksCurrent"]), MemoryBytes: systemdPoolCounter(p["MemoryCurrent"]),
			CPUNanoseconds: systemdPoolCounter(p["CPUUsageNSec"]),
		}
	case p["LoadState"] == "loaded" && p["ActiveState"] == "failed":
		out.State = "failed"
	case p["LoadState"] == "loaded" && p["ActiveState"] == "inactive":
		out.State = "stopped"
	default:
		out.State = "unknown"
	}
	out.SlowLogSeconds = core.PHPSlowLogSeconds(site.Settings.PHP)
	out.SlowLogState = "restricted"
	if readSlowLog {
		out.SlowLog, out.SlowLogState, out.SlowLogTruncated = samplePHPSlowLog(s.systemPath(phpSlowLogRoot), site.ID, out.SlowLogSeconds > 0)
	}
	if readJournal {
		var logErr error
		out.Journal, logErr = s.Config.Run(ctx, "/usr/bin/journalctl", "--unit="+unit, "--lines=120", "--no-pager", "--quiet", "--output=short-iso")
		if logErr != nil {
			out.Journal, out.JournalState = "", "unavailable"
		} else {
			const limit = 32 * 1024
			out.LogTruncated = len(out.Journal) >= limit
			out.Journal = strings.TrimSpace(out.Journal[:min(len(out.Journal), limit)])
			out.JournalState = "ready"
		}
	}
	if readConfig {
		out.FPMConfig, out.FPMConfigState = s.readFPMConfiguration(site, instance)
	}
	_, current, err := readPHPPoolBinding(bindings, instance)
	if err != nil || !bytes.Equal(rawBinding, current) {
		return core.PHPPoolDiagnostics{}, errors.New("PHP 绑定在采样期间变化")
	}
	if err := ctx.Err(); err != nil {
		return core.PHPPoolDiagnostics{}, err
	}
	out.SampledAt = time.Now().UTC().Format(time.RFC3339)
	return out, nil
}

// Return the checked file only when its bytes match the managed configuration.
func (s *Service) readFPMConfiguration(site core.Site, instance string) (content, state string) {
	pools, err := openMariaDBCredentialRoot(s.systemPath(phpConfigRoot))
	if err != nil {
		return "", "unavailable"
	}
	defer pools.Close()
	dir, err := openMariaDBCredentialChild(pools, instance, false)
	if err != nil {
		return "", "unavailable"
	}
	defer dir.Close()
	actual, err := phpWakeReadConfig(dir)
	if err != nil {
		return "", "unavailable"
	}
	siteDir := filepath.Join(s.Config.SitesDir, site.ID)
	if string(actual) != phpPoolConfiguration(site, siteDir) {
		return "", "differs"
	}
	return string(actual), "ready"
}

func (s *Service) phpPoolDiagnosticRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/php/pools/{instance}/restart", s.servePHPPoolRestart)
	m.HandleFunc("GET /v1/php/pools/{instance}/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		scope := r.URL.RawQuery
		readJournal := scope == "journal=1" || scope == "scope=service"
		readSlowLog := scope == "journal=1" || scope == "scope=slow"
		readConfig := scope == "scope=config"
		if scope != "" && !readJournal && !readSlowLog && !readConfig {
			respond(w, 400, map[string]string{"error": "无效的 PHP-FPM 诊断选项"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		report, err := s.samplePHPPool(ctx, r.PathValue("instance"), readJournal, readSlowLog, readConfig)
		if err != nil {
			respond(w, 503, map[string]string{"error": fmt.Sprintf("无法读取该 PHP-FPM 池：%v", err)})
			return
		}
		respond(w, 200, report)
	})
}
