//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

const mysqlMemoryPolicyName = "memory-protection.json"
const mysqlMemoryInitialRevision = "00000000000000000000000000000000"

type mysqlMemoryPolicy struct {
	ServerID string `json:"server_id"`
	Revision string `json:"revision"`
	Enabled  *bool  `json:"enabled"`
}

func readMySQLMemoryPolicy(dir *os.File, serverID string) (mysqlMemoryPolicy, error) {
	var policy mysqlMemoryPolicy
	err := readPrivateMySQLJSONAt(dir, mysqlMemoryPolicyName, 256, &policy)
	if errors.Is(err, os.ErrNotExist) {
		disabled := false
		return mysqlMemoryPolicy{ServerID: serverID, Revision: mysqlMemoryInitialRevision, Enabled: &disabled}, nil
	}
	if err == nil && (policy.ServerID != serverID || !core.ValidID(policy.Revision) || policy.Revision == mysqlMemoryInitialRevision || policy.Enabled == nil) {
		err = errors.New("MySQL 内存保护配置无效")
	}
	return policy, err
}

func applyMySQLMemoryProtection(id string) {
	dir, err := openManagedMySQLConfig(id)
	if err == nil {
		defer dir.Close()
		policy, readErr := readMySQLMemoryPolicy(dir, id)
		if readErr == nil && *policy.Enabled {
			f, writeErr := os.OpenFile("/proc/self/oom_score_adj", os.O_WRONLY, 0)
			if writeErr == nil {
				_, writeErr = io.WriteString(f, "-1000\n")
				writeErr = errors.Join(writeErr, f.Close())
			}
			err = writeErr
		} else {
			err = readErr
		}
	}
	if err != nil {
		log.Printf("MySQL %s 内存保护未应用: %v", id, err)
	}
}

// This read is a live observation of the managed mysqld, independent of the policy on disk.
func observeMySQLMemoryAdjustment(ctx context.Context, server core.DatabaseServer) *int {
	release, ok := runtimecatalog.Find(server.ReleaseID)
	if !ok {
		return nil
	}
	unit := mysqlUnit(server.ID)
	readUnit := func() map[string]string {
		raw, err := RunCommand(ctx, "/usr/bin/systemctl", "show", unit,
			"--property=Id,LoadState,ActiveState,MainPID,InvocationID,ControlGroup")
		if err != nil {
			return nil
		}
		return parseSystemdProperties(raw)[unit]
	}
	current := readUnit()
	pid, err := strconv.Atoi(current["MainPID"])
	group := current["ControlGroup"]
	if err != nil || pid <= 1 || current["LoadState"] != "loaded" || current["ActiveState"] != "active" ||
		!core.ValidID(current["InvocationID"]) || !strings.HasSuffix(group, "/"+unit) {
		return nil
	}
	proc := "/proc/" + strconv.Itoa(pid)
	binary, err := os.Readlink(proc + "/exe")
	if err != nil || binary != release.Prefix()+"/bin/mysqld" {
		return nil
	}
	cgroup, err := os.ReadFile(proc + "/cgroup")
	if err != nil {
		return nil
	}
	bound := false
	for _, line := range strings.Split(string(cgroup), "\n") {
		_, cgroupPath, _ := strings.Cut(line, ":")
		_, cgroupPath, _ = strings.Cut(cgroupPath, ":")
		if cgroupPath == group {
			bound = true
			break
		}
	}
	if !bound {
		return nil
	}
	raw, err := os.ReadFile(proc + "/oom_score_adj")
	if err != nil {
		return nil
	}
	value, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || value < -1000 || value > 1000 {
		return nil
	}
	latest := readUnit()
	if latest["ActiveState"] != "active" || latest["InvocationID"] != current["InvocationID"] ||
		latest["MainPID"] != current["MainPID"] || latest["ControlGroup"] != group {
		return nil
	}
	return &value
}

func mysqlMemoryProtectionRoutes(m *http.ServeMux) {
	handle := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusNotFound, map[string]string{"error": "MySQL 实例不存在"})
			return
		}
		var in core.MySQLMemoryProtectionRequest
		changing := r.Method == http.MethodPost
		mode := syscall.LOCK_SH
		if changing {
			if !readJSON(w, r, &in) {
				return
			}
			if !in.Valid() {
				respond(w, http.StatusBadRequest, map[string]string{"error": "内存保护参数无效"})
				return
			}
			mode = syscall.LOCK_EX
		}
		lock, err := lockMySQLInstanceAt(mysqlJobs, id, mode)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "MySQL 实例锁不可用"})
			return
		}
		defer lock.Close()
		manifest, err := readMySQL(id)
		if err != nil || !manifest.Ready || changing && in.ReleaseID != manifest.Server.ReleaseID {
			respond(w, http.StatusConflict, map[string]string{"error": "MySQL 实例清单或版本无法核对"})
			return
		}
		dir, err := openManagedMySQLConfig(id)
		if err != nil {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "无法验证实例配置目录"})
			return
		}
		defer dir.Close()
		policy, err := readMySQLMemoryPolicy(dir, id)
		if err != nil {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "无法核对原内存保护配置"})
			return
		}
		if changing {
			if r.Context().Err() != nil || policy.Revision != in.ExpectedRevision {
				respond(w, http.StatusConflict, map[string]string{"error": "内存保护配置已变化，请刷新"})
				return
			}
			if *in.Enabled != *policy.Enabled {
				policy = mysqlMemoryPolicy{ServerID: id, Revision: core.ID(), Enabled: in.Enabled}
				path := filepath.Join(mysqlConfig(id), mysqlMemoryPolicyName)
				if err = writeJSON(path, policy); err != nil {
					respond(w, http.StatusServiceUnavailable, map[string]string{"error": "无法确认内存保护配置已保存"})
					return
				}
				saved, err := readMySQLMemoryPolicy(dir, id)
				if err != nil || saved.Revision != policy.Revision || *saved.Enabled != *in.Enabled {
					respond(w, http.StatusServiceUnavailable, map[string]string{"error": "无法读回内存保护配置"})
					return
				}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		respond(w, http.StatusOK, core.MySQLMemoryProtection{
			ServerID: id, ReleaseID: manifest.Server.ReleaseID, Revision: policy.Revision, Enabled: *policy.Enabled,
			EffectiveAdjustment: observeMySQLMemoryAdjustment(ctx, manifest.Server),
		})
	}
	m.HandleFunc("GET /v1/databases/instances/{id}/memory-protection", handle)
	m.HandleFunc("POST /v1/databases/instances/{id}/memory-protection", handle)
}
