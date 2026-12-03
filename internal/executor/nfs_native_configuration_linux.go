//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

var errNFSInitializationNotObserved = errors.New("尚未核对到本次 NFS 原生初始化完成记录，请更新应用或核对本次启动日志")

var nfsInvocationID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var nfsConfigurationFailure = regexp.MustCompile(`:(CONFIG|EXPORT|FSAL)[[:space:]]*:(FATAL|CRIT|MAJ)[[:space:]]*:`)
var nfsInitializationComplete = regexp.MustCompile(`:NFS STARTUP[[:space:]]*:EVENT[[:space:]]*:[[:space:]]*NFS SERVER INITIALIZED[[:space:]]*$`)

type nfsNativeIdentity struct {
	Invocation string
	PID        int
}

func (s *Service) nfsNativeIdentity(ctx context.Context) (nfsNativeIdentity, error) {
	var out nfsNativeIdentity
	raw, err := s.moduleCommand(ctx, 3*time.Second, "/usr/bin/systemctl", "show", nfsServerUnit, "--property=InvocationID", "--property=MainPID", "--property=ActiveState")
	if err != nil {
		return out, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		_, exists := fields[key]
		if !ok || exists {
			return out, errors.New("NFS 原生服务身份不可核对")
		}
		fields[key] = value
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if len(fields) != 3 || err != nil || pid <= 1 || fields["ActiveState"] != "active" || !nfsInvocationID.MatchString(fields["InvocationID"]) {
		return out, errors.New("NFS 原生服务身份不可核对")
	}
	if s.Config.SystemRoot == "/" {
		runtime, err := s.nfsRuntime()
		if err != nil {
			return out, err
		}
		exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
		if err != nil || exe != runtime.Binary {
			return out, errors.New("NFS 当前进程不是已核对的原生程序")
		}
	}
	return nfsNativeIdentity{Invocation: fields["InvocationID"], PID: pid}, nil
}

// Read the start of this exact systemd invocation, not a previous successful
// start or the tail of a busy log. INIT=EVENT supplies the ordered completion
// marker after the native parser and exports finish. Missing/partial evidence
// cannot turn a successful NULL call into a successful configuration apply.
func (s *Service) verifyNFSNativeConfiguration(ctx context.Context) error {
	before, err := s.nfsNativeIdentity(ctx)
	if err != nil {
		return err
	}
	raw, err := s.moduleCommand(ctx, 3*time.Second, "/usr/bin/journalctl", "--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE,_SYSTEMD_INVOCATION_ID", "--lines=+513", "_SYSTEMD_INVOCATION_ID="+before.Invocation)
	if err != nil {
		return fmt.Errorf("无法读取本次 NFS 原生启动日志：%w", err)
	}
	if err = nfsNativeConfigurationJournal(raw, before.Invocation); err != nil {
		return err
	}
	after, err := s.nfsNativeIdentity(ctx)
	if err != nil || before != after {
		return errors.New("NFS 原生服务在配置核对期间已变化，未确认本次配置")
	}
	return nil
}

func nfsNativeConfigurationJournal(raw, invocation string) error {
	if len(raw) == 0 {
		return errNFSInitializationNotObserved
	}
	if !nfsInvocationID.MatchString(invocation) || len(raw) >= 128<<10 {
		return errors.New("NFS 原生启动日志缺失或超过核对上限")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	ready := false
	count := 0
	for {
		var row struct {
			Message    string `json:"MESSAGE"`
			Invocation string `json:"_SYSTEMD_INVOCATION_ID"`
		}
		err := decoder.Decode(&row)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || row.Invocation != invocation || row.Message == "" {
			return errors.New("NFS 原生启动日志不完整或不属于当前服务")
		}
		count++
		if count > 512 {
			return errors.New("NFS 原生启动日志超过核对条数，未确认配置")
		}
		if nfsConfigurationFailure.MatchString(row.Message) {
			return errors.New("NFS 原生程序拒绝了导出配置；原配置和失败日志保留，请核对客户端 CIDR 与原生版本兼容性")
		}
		if nfsInitializationComplete.MatchString(row.Message) {
			ready = true
		}
	}
	if !ready {
		return errNFSInitializationNotObserved
	}
	return nil
}

// A signed application update must apply the current native grammar to an
// active server through its existing recovery transaction. An idle server is
// never started, and pending work must not be overwritten by an app update.
func (s *Service) prepareNFSNativeAppUpdate(ctx context.Context, version string, reapply bool) error {
	if version != core.NFSFixedServiceAppVersion && version != core.NFSNativeStoreUpdateAppVersion && version != core.NFSKernelMountModeAppVersion {
		return nil
	}
	lock, err := s.lockNFSServer()
	if err != nil {
		return err
	}
	defer lock.Close()
	if s.nfsPending() {
		return errors.New("NFS 有待恢复配置，未提交应用更新")
	}
	if !reapply {
		return nil
	}
	state, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", nfsServerUnit, "--property=ActiveState", "--value")
	if err != nil {
		return fmt.Errorf("无法核对 NFS 服务状态，未提交应用更新：%w", err)
	}
	switch strings.TrimSpace(state) {
	case "inactive":
		return nil
	case "active":
	default:
		return errors.New("NFS 服务未处于运行或停止状态，请核对原服务后再更新")
	}
	cfg, err := s.nfsServerConfig()
	if err != nil {
		return err
	}
	cfg.Revision++
	return s.applyNFSServer(ctx, cfg)
}
