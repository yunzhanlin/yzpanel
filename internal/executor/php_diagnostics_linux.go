//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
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

// Read the kernel queue without opening a FastCGI connection or waking an idle pool.
func parsePHPQueue(raw, path string) (depth, limit, inode uint64, ok bool) {
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != path {
			continue
		}
		if ok || len(f) != 8 || f[0] != "u_str" || f[1] != "LISTEN" || f[6] != "*" || f[7] != "0" {
			return 0, 0, 0, false
		}
		a, e1 := strconv.ParseUint(f[2], 10, 32)
		b, e2 := strconv.ParseUint(f[3], 10, 32)
		id, e3 := strconv.ParseUint(f[5], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil || id == 0 {
			return 0, 0, 0, false
		}
		depth, limit, inode, ok = a, b, id, true
	}
	return
}

func (s *Service) samplePHPQueue(ctx context.Context, path, master, group string, m *core.PHPPoolMetrics) {
	pid, err := strconv.ParseUint(master, 10, 31)
	if err != nil || pid < 2 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	raw, err := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-x", "-l", "-n", "src", path)
	if err != nil {
		return
	}
	depth, limit, inode, ok := parsePHPQueue(raw, path)
	if !ok {
		return
	}
	proc := "/proc/" + master
	cg, err := os.ReadFile(proc + "/cgroup")
	if err != nil || strings.TrimSpace(string(cg)) != "0::"+group {
		return
	}
	children, childErr := os.ReadFile(proc + "/task/" + master + "/children")
	fds, err := os.ReadDir(proc + "/fd")
	if err != nil || len(fds) > 128 {
		return
	}
	want := fmt.Sprintf("socket:[%d]", inode)
	for _, fd := range fds {
		if target, _ := os.Readlink(proc + "/fd/" + fd.Name()); target == want {
			m.ListenQueue, m.ListenQueueLen = &depth, &limit
			if childErr == nil {
				n := uint64(len(bytes.Fields(children)))
				m.Workers = &n
			}
			return
		}
	}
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
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit, "--property=Id,LoadState,ActiveState,SubState,ControlGroup,TasksCurrent,MemoryCurrent,CPUUsageNSec,Job,InvocationID,MainPID")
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
		out.Metrics.StatusEnabled = site.Settings.PHP != nil && site.Settings.PHP.FPMStatus
		if out.ServiceInvocation != "" && !readJournal && !readSlowLog && !readConfig && s.Config.SystemRoot == "/" {
			s.samplePHPQueue(ctx, poolSocket(site), p["MainPID"], p["ControlGroup"], &out.Metrics)
			if out.Metrics.StatusEnabled {
				// /proc children includes the independent status pool.
				out.Metrics.Workers = nil
				status := readFPMStatus(ctx, fpmStatusDir(instance), p["MainPID"])
				if status != nil {
					out.Metrics.FPM = status
					out.Metrics.Workers = &status.Total
				}
			}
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
