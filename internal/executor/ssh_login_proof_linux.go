//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type sshLoginProof struct {
	PID            int    `json:"pid"`
	StartedBootNS  int64  `json:"started_boot_ns"`
	CapturedBootNS int64  `json:"captured_boot_ns"`
	RecordedAt     int64  `json:"recorded_at"`
	BootID         string `json:"boot_id"`
	ClientIP       string `json:"client_ip"`
	ClientPort     int    `json:"client_port"`
	ServerIP       string `json:"server_ip"`
	ServerPort     int    `json:"server_port"`
}

func validSSHBootID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, c := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func sshBootStamp() (string, int64, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", 0, err
	}
	boot := strings.TrimSpace(string(raw))
	if !validSSHBootID(boot) {
		return "", 0, errors.New("系统启动标识无效")
	}
	var stamp unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &stamp); err != nil {
		return "", 0, err
	}
	return boot, stamp.Nano(), nil
}

func validSSHLoginProof(r sshChangeReceipt, p sshLoginProof) bool {
	client, ce := netip.ParseAddr(p.ClientIP)
	server, se := netip.ParseAddr(p.ServerIP)
	return p.PID > 1 && p.BootID == r.BootID && validSSHBootID(p.BootID) && p.StartedBootNS > r.AppliedBootNS && p.CapturedBootNS >= p.StartedBootNS && p.CapturedBootNS >= r.ArmedBootNS && p.CapturedBootNS-r.ArmedBootNS < int64(sshConfirmationSeconds)*int64(time.Second) && r.AppliedBootNS > 0 && p.RecordedAt > 0 && p.RecordedAt <= r.Deadline && ce == nil && se == nil && !client.IsUnspecified() && !server.IsUnspecified() && p.ClientPort >= 1 && p.ClientPort <= 65535 && slices.Contains(r.Desired.Ports, p.ServerPort)
}

func sshConfirmationOpen(r sshChangeReceipt) bool {
	boot, now, err := sshBootStamp()
	return err == nil && boot == r.BootID && r.ArmedBootNS > 0 && now >= r.AppliedBootNS && now-r.ArmedBootNS < int64(sshConfirmationSeconds)*int64(time.Second) && time.Now().Unix() < r.Deadline
}

type sshProcIdentity struct {
	parent int
	ticks  uint64
}

func parseSSHProcStat(raw string, pid int) (sshProcIdentity, error) {
	var out sshProcIdentity
	i, j := strings.IndexByte(raw, '('), strings.LastIndexByte(raw, ')')
	if i < 1 || j <= i || strings.TrimSpace(raw[:i]) != strconv.Itoa(pid) {
		return out, errors.New("SSH 进程标识无法解析")
	}
	fields := strings.Fields(raw[j+1:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return out, errors.New("SSH 进程已退出或状态不完整")
	}
	parent, e := strconv.Atoi(fields[1])
	if e != nil || parent < 0 {
		return out, errors.New("SSH 父进程无效")
	}
	ticks, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || ticks == 0 {
		return out, errors.New("SSH 进程启动时间无效")
	}
	return sshProcIdentity{parent: parent, ticks: ticks}, nil
}

func readSSHProcStat(pid int) (sshProcIdentity, error) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return sshProcIdentity{}, err
	}
	if len(raw) > 8192 {
		return sshProcIdentity{}, errors.New("SSH 进程信息超限")
	}
	return parseSSHProcStat(string(raw), pid)
}

func sshTicksNS(ticks, hz uint64) (int64, error) {
	if hz == 0 || hz > 10000 || ticks/hz > uint64((1<<63-1)/int64(time.Second)) {
		return 0, errors.New("SSH 进程时钟范围无效")
	}
	return int64(ticks/hz)*int64(time.Second) + int64(ticks%hz)*int64(time.Second)/int64(hz), nil
}

func sshAncestorSocketInodes(pid int) (map[uint64]bool, error) {
	parent := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	f, err := os.Open(parent)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(257)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 256 {
		return nil, errors.New("SSH 文件描述符超过核对范围")
	}
	out := map[uint64]bool{}
	for _, entry := range entries {
		name, err := os.Readlink(filepath.Join(parent, entry.Name()))
		if err != nil {
			continue
		}
		if !strings.HasPrefix(name, "socket:[") || !strings.HasSuffix(name, "]") {
			continue
		}
		inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, "socket:["), "]"), 10, 64)
		if err == nil && inode > 0 {
			out[inode] = true
		}
	}
	return out, nil
}

// The socket inode is matched against /proc/<ancestor>/fd. Process names in
// ss's users:(...) text are never accepted as ownership evidence.
func sshProofConnections(raw string, inodes map[uint64]bool, ports []int) ([]sshLoginProof, error) {
	var out []sshLoginProof
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != "ESTAB" {
			continue
		}
		var inode uint64
		for _, field := range fields[5:] {
			if strings.HasPrefix(field, "ino:") {
				inode, _ = strconv.ParseUint(strings.TrimPrefix(field, "ino:"), 10, 64)
			}
		}
		if !inodes[inode] {
			continue
		}
		local, le := netip.ParseAddrPort(fields[3])
		peer, pe := netip.ParseAddrPort(fields[4])
		if le != nil || pe != nil {
			return nil, errors.New("SSH 已连接套接字地址无效")
		}
		if !slices.Contains(ports, int(local.Port())) {
			continue
		}
		out = append(out, sshLoginProof{ServerIP: local.Addr().Unmap().String(), ServerPort: int(local.Port()), ClientIP: peer.Addr().Unmap().String(), ClientPort: int(peer.Port())})
	}
	return out, nil
}

func trustedSSHAncestor(pid int) bool {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	exe, err := os.Readlink(filepath.Join(base, "exe"))
	if err != nil || exe != "/usr/sbin/sshd" {
		return false
	}
	fd, err := openSSHTrusted("/", exe, false)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var trusted, current unix.Stat_t
	if unix.Fstat(fd, &trusted) != nil || unix.Stat(filepath.Join(base, "exe"), &current) != nil || trusted.Dev != current.Dev || trusted.Ino != current.Ino {
		return false
	}
	var process unix.Stat_t
	return unix.Stat(base, &process) == nil && process.Uid == 0
}

// Called only by the fixed root CLI inside the operator's SSH session. No PID,
// connection tuple, timestamp, token, or environment assertion comes from HTTP.
func captureSSHLoginProof(ctx context.Context, r sshChangeReceipt) (sshLoginProof, error) {
	var none sshLoginProof
	if os.Geteuid() != 0 || r.Phase != "pending_login" || !sshConfirmationOpen(r) {
		return none, errors.New("SSH 变更不在可确认期限内")
	}
	out, err := RunCommand(ctx, "/usr/bin/getconf", "CLK_TCK")
	if err != nil {
		return none, errors.New("无法核对系统进程时钟")
	}
	hz, err := strconv.ParseUint(strings.TrimSpace(out), 10, 64)
	if err != nil || hz == 0 {
		return none, errors.New("进程时钟无效")
	}
	connections, err := RunCommand(ctx, "/usr/bin/ss", "-H", "-t", "-n", "-p", "-e")
	if err != nil {
		return none, errors.New("无法读取实际 SSH 连接")
	}
	pid := os.Getpid()
	seen := map[int]bool{}
	var candidates []sshLoginProof
	for depth := 0; pid > 1 && depth < 32; depth++ {
		if seen[pid] {
			return none, errors.New("SSH 父进程链异常")
		}
		seen[pid] = true
		identity, err := readSSHProcStat(pid)
		if err != nil {
			return none, errors.New("SSH 会话进程链已变化")
		}
		started, err := sshTicksNS(identity.ticks, hz)
		if err != nil {
			return none, err
		}
		if started > r.AppliedBootNS && trustedSSHAncestor(pid) {
			inodes, err := sshAncestorSocketInodes(pid)
			if err != nil {
				return none, err
			}
			rows, err := sshProofConnections(connections, inodes, r.Desired.Ports)
			if err != nil {
				return none, err
			}
			after, err := readSSHProcStat(pid)
			if err != nil || after != identity {
				return none, errors.New("SSH 证明读取期间进程已变化")
			}
			for _, proof := range rows {
				boot, stamp, err := sshBootStamp()
				if err != nil || boot != r.BootID {
					return none, errors.New("SSH 证明期间系统启动标识不符")
				}
				proof.PID, proof.StartedBootNS, proof.BootID, proof.RecordedAt = pid, started, r.BootID, time.Now().Unix()
				proof.CapturedBootNS = stamp
				duplicate := false
				for _, old := range candidates {
					if old.ClientIP == proof.ClientIP && old.ClientPort == proof.ClientPort && old.ServerIP == proof.ServerIP && old.ServerPort == proof.ServerPort {
						duplicate = true
						break
					}
				}
				if !duplicate {
					candidates = append(candidates, proof)
				}
			}
		}
		pid = identity.parent
	}
	if len(candidates) != 1 || !validSSHLoginProof(r, candidates[0]) || !sshConfirmationOpen(r) {
		return none, errors.New("请使用候选端口重新建立 SSH 登录，再从该新会话运行确认命令")
	}
	return candidates[0], nil
}

func (s *Service) recordSSHLoginProof(ctx context.Context, id string) (sshChangeReceipt, error) {
	t, err := s.lockSSHChange(false)
	if err != nil {
		return sshChangeReceipt{}, err
	}
	defer t.close()
	r, err := t.read("current.json")
	if err != nil || r.ID != id {
		return r, errors.New("SSH 变更不存在或已结束")
	}
	t.receipt = r
	proof, err := captureSSHLoginProof(ctx, r)
	if err != nil {
		return r, err
	}
	t.receipt.LoginProof = &proof
	if err := t.save("pending_login"); err != nil {
		return r, err
	}
	return t.receipt, nil
}

func (s *Service) commitSSHChange(ctx context.Context, id, actor string) (sshChangeReceipt, error) {
	t, err := s.lockSSHChange(false)
	if err != nil {
		return sshChangeReceipt{}, err
	}
	defer t.close()
	r, err := t.read("current.json")
	if err != nil || r.ID != id || r.Actor != actor {
		return r, errors.New("SSH 变更不存在或操作者不匹配")
	}
	t.receipt = r
	if r.Phase == "committed" {
		return r, nil
	}
	if r.Phase != "pending_login" || r.LoginProof == nil || !validSSHLoginProof(r, *r.LoginProof) || !sshConfirmationOpen(r) {
		return r, errors.New("SSH 变更尚无有效的新登录证明或已超时")
	}
	if err := t.verifyMembership(); err != nil {
		return r, err
	}
	if err := t.verifySSHProtection(ctx, false); err != nil {
		return r, err
	}
	if err := t.requireSSHProtectionService(ctx); err != nil {
		return r, err
	}
	stage, err := s.sshStageRoot(id, false)
	if err != nil {
		return r, err
	}
	defer stage.Close()
	if err := t.save("committing"); err != nil {
		return r, err
	}
	err = func() error {
		for i, file := range r.Files {
			if err := t.exchange(stage, i, true, file.Pending, file.Final); err != nil {
				return err
			}
		}
		if err := t.reload(ctx, r.Desired); err != nil {
			return err
		}
		if err := t.exchangeSSHProtection(stage, "final"); err != nil {
			return err
		}
		if err := t.reloadSSHProtection(ctx, r.Desired.Ports, false); err != nil {
			return err
		}
		if !sshConfirmationOpen(r) {
			return errors.New("SSH 确认期间已超时")
		}
		return t.save("committed")
	}()
	if err != nil {
		recovery, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if restoreErr := t.rollback(recovery); restoreErr != nil {
			return t.receipt, errors.Join(err, restoreErr)
		}
		return t.receipt, err
	}
	_ = t.timer(context.Background(), false)
	return t.receipt, nil
}
