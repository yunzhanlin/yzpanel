//go:build linux

package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The held installed-release lease binds both current executables and RELEASE
// to the package's immutable checksums. No request selects a root/program/hash.
func mysqlRestoreProtocolAt(root, self string) (*os.File, core.DatabaseRestoreRuntime, error) {
	var empty core.DatabaseRestoreRuntime
	lease, current, e := installedExecutorLeaseAt(root, self)
	if e != nil {
		return nil, empty, e
	}
	keep := false
	defer func() {
		if !keep {
			lease.Close()
		}
	}()
	logical := "/opt/panel/releases/" + filepath.Base(current)
	raw, e := readInstalledInput(root, logical+"/SHA256SUMS", 4<<20)
	if e != nil {
		return nil, empty, e
	}
	sums := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		sha, path, ok := strings.Cut(line, "  ")
		if !ok {
			return nil, empty, errors.New("安装摘要清单格式无效")
		}
		if path == "bin/panel" || path == "bin/panel-executor" || path == "RELEASE" {
			if sums[path] != "" {
				return nil, empty, errors.New("安装摘要清单重复")
			}
			sums[path] = sha
		}
	}
	for _, path := range []string{"bin/panel", "bin/panel-executor", "RELEASE"} {
		h := sha256.New()
		if e = streamInstalledInput(root, logical+"/"+path, 256<<20, h); e != nil {
			return nil, empty, e
		}
		if sums[path] != hex.EncodeToString(h.Sum(nil)) {
			return nil, empty, errors.New("安装包中的恢复程序或版本文件摘要不符")
		}
	}
	data, e := readInstalledInput(root, logical+"/RELEASE", 4096)
	if e != nil {
		return nil, empty, e
	}
	meta := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || meta[k] != "" {
			return nil, empty, errors.New("安装版本文件不完整或重复")
		}
		meta[k] = v
	}
	if len(meta) != 4 || meta["PANEL_FORMAT"] != "1" || meta["PANEL_VERSION"] != filepath.Base(current) || meta["PANEL_OS"] != "linux" || meta["PANEL_ARCH"] != runtime.GOARCH {
		return nil, empty, errors.New("安装版本或平台不匹配")
	}
	v := core.DatabaseRestoreRuntime{Format: 1, Protocol: core.MySQLWholeRestoreProtocol, Release: filepath.Base(current), CoreSHA256: sums["bin/panel"], ExecutorSHA256: sums["bin/panel-executor"]}
	if !core.ValidDatabaseRestoreRuntime(&v) {
		return nil, empty, errors.New("完整恢复安装协议不匹配")
	}
	keep = true
	return lease, v, nil
}

func mysqlRestoreProtocolLease(op core.DatabaseOperation) (*os.File, error) {
	if !core.WholeInstanceDatabaseRestore(op.Restore) || !core.ValidDatabaseRestoreRuntime(op.RestoreRuntime) {
		return nil, errors.New("完整恢复需要同一安装包中的面板与执行服务，请完成面板升级后重试")
	}
	self, e := os.Executable()
	if e != nil {
		return nil, e
	}
	return mysqlRestoreProtocolLeaseAt("/", self, op)
}

func mysqlRestoreProtocolLeaseAt(root, self string, op core.DatabaseOperation) (*os.File, error) {
	if !core.WholeInstanceDatabaseRestore(op.Restore) || !core.ValidDatabaseRestoreRuntime(op.RestoreRuntime) {
		return nil, errors.New("完整恢复需要同一安装包中的面板与执行服务，请完成面板升级后重试")
	}
	lease, v, e := mysqlRestoreProtocolAt(root, self)
	if e != nil {
		return nil, e
	}
	if v != *op.RestoreRuntime {
		lease.Close()
		return nil, errors.New("原恢复任务绑定的程序已变化，未执行恢复")
	}
	return lease, nil
}

func mysqlRestoreProtocolRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/databases/restore-recovery-capabilities", func(w http.ResponseWriter, r *http.Request) {
		self, e := os.Executable()
		if e != nil {
			respond(w, 409, map[string]string{"error": "当前恢复控制程序无法核对"})
			return
		}
		lease, v, e := mysqlRestoreProtocolAt("/", self)
		if e != nil {
			respond(w, 409, map[string]string{"error": "当前安装尚未就绪，请完成面板升级"})
			return
		}
		defer lease.Close()
		respond(w, 200, core.DatabaseRestoreRecoveryCapability{Format: 1, Protocol: core.MySQLWholeRestoreRecoveryProtocol, Runtime: v})
	})
	m.HandleFunc("GET /v1/databases/restore-capabilities", func(w http.ResponseWriter, r *http.Request) {
		self, e := os.Executable()
		if e != nil {
			respond(w, 409, map[string]string{"error": "当前恢复程序无法核对"})
			return
		}
		lease, v, e := mysqlRestoreProtocolAt("/", self)
		if e != nil {
			respond(w, 409, map[string]string{"error": "当前安装尚未就绪，请完成面板升级"})
			return
		}
		defer lease.Close()
		respond(w, 200, v)
	})
}
