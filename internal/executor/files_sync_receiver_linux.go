//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"

	"golang.org/x/crypto/ssh"
)

const filesSyncReceiverCapacity = 16

type filesSyncReceiverRecord struct {
	Config   core.FilesSyncReceiverConfig `json:"config"`
	Prepared bool                         `json:"prepared"`
}

func (s *Service) filesSyncReceiverState() string {
	return filepath.Join(s.Config.StateDir, "files-sync-receivers")
}

func (s *Service) filesSyncReceiverHome(id string) string {
	return s.systemPath("/srv/panel/files-sync-receivers/" + id)
}

func (s *Service) filesSyncReceiverProfile(id string) string {
	return filepath.Join(s.filesSyncReceiverState(), id)
}

func filesSyncReceiverUnit(id string) string { return "panel-files-sync-receiver-" + id + ".service" }

func (s *Service) filesSyncReceiverUnitPath(id string) string {
	return s.systemPath("/etc/systemd/system/" + filesSyncReceiverUnit(id))
}

func (s *Service) lockFilesSyncReceivers() (*os.File, error) {
	if err := s.wafOwnedDirectory(s.filesSyncReceiverState(), true); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(s.filesSyncReceiverState(), "records.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || stat.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || stat.Sys().(*syscall.Stat_t).Nlink != 1 {
		file.Close()
		return nil, errors.New("接收端变更锁身份无效")
	}
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("正在处理其他接收端操作")
	}
	return file, nil
}

func (s *Service) filesSyncReceiverRecordsDirectory() string {
	return filepath.Join(s.filesSyncReceiverState(), "records")
}

func (s *Service) filesSyncReceiverRecordPath(id string) string {
	return filepath.Join(s.filesSyncReceiverRecordsDirectory(), id+".json")
}

func (s *Service) readFilesSyncReceiver(id string) (filesSyncReceiverRecord, error) {
	var out filesSyncReceiverRecord
	if !core.ValidID(id) {
		return out, errors.New("接收端编号无效")
	}
	if err := s.wafOwnedDirectory(s.filesSyncReceiverRecordsDirectory(), false); err != nil {
		return out, err
	}
	path := s.filesSyncReceiverRecordPath(id)
	if err := remotePrivateFile(path); err != nil {
		return out, err
	}
	raw, err := apacheWAFReadStableFile(path, 8192)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out) != nil || out.Config.ID != id {
		return out, errors.New("接收端记录身份无效")
	}
	normalized, err := out.Config.Normalize()
	if err != nil || normalized != out.Config {
		return out, errors.New("接收端配置无法核对")
	}
	return out, nil
}

func (s *Service) filesSyncReceiverRecords() ([]filesSyncReceiverRecord, error) {
	dir := s.filesSyncReceiverRecordsDirectory()
	if err := s.wafOwnedDirectory(dir, false); errors.Is(err, os.ErrNotExist) {
		return []filesSyncReceiverRecord{}, nil
	} else if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	records := []filesSyncReceiverRecord{}
	for _, entry := range entries {
		id, isRecord := strings.CutSuffix(entry.Name(), ".json")
		if !isRecord || !core.ValidID(id) || entry.IsDir() || len(records) >= filesSyncReceiverCapacity {
			return nil, errors.New("接收端目录有未知记录或超过数量上限")
		}
		row, err := s.readFilesSyncReceiver(id)
		if err != nil {
			return nil, err
		}
		records = append(records, row)
	}
	return records, nil
}

func (s *Service) filesSyncReceiverKey(id string, create bool) (ssh.PublicKey, error) {
	path := filepath.Join(s.filesSyncReceiverProfile(id), "host_ed25519")
	if err := remotePrivateFile(path); errors.Is(err, os.ErrNotExist) && create {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(key, "")
		clear(key)
		if err != nil {
			return nil, err
		}
		raw := pem.EncodeToMemory(block)
		defer clear(raw)
		if err = atomicWrite(path, raw, 0600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	raw, err := apacheWAFReadStableFile(path, 8192)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	key, err := ssh.ParsePrivateKey(raw)
	if err != nil || key.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("接收端主机公钥无法核对")
	}
	return key.PublicKey(), nil
}

func (s *Service) filesSyncReceiverAuthorizedKey(config core.FilesSyncReceiverConfig) string {
	return s.systemPath("/var/lib/panel-files-sync-receiver-keys/" + config.ID + ".pub")
}

func (s *Service) filesSyncReceiverKeyDirectory(config core.FilesSyncReceiverConfig, create bool) error {
	dir := filepath.Dir(s.filesSyncReceiverAuthorizedKey(config))
	if err := s.wafOwnedDirectory(filepath.Dir(dir), false); err != nil {
		return err
	}
	if create {
		if err := os.Mkdir(dir, 0755); err == nil {
			if err = os.Chmod(dir, 0755); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if err := s.wafOwnedDirectory(dir, false); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode().Perm() != 0755 {
		return errors.New("接收端公钥目录权限无法核对")
	}
	return nil
}

func (s *Service) filesSyncSSHConfig(config core.FilesSyncReceiverConfig) ([]byte, []byte, []byte) {
	id := config.ID
	base := s.filesSyncReceiverProfile(id)
	account := core.FilesSyncReceiverUsername(id)
	authorized := s.filesSyncReceiverAuthorizedKey(config)
	hostKey := filepath.Join(base, "host_ed25519")
	configPath := filepath.Join(base, "sshd_config")
	settings := fmt.Sprintf(`Port %[1]d
ListenAddress %[2]s
HostKey %[3]s
PidFile none
AuthorizedKeysFile %[4]s
HostKeyAlgorithms ssh-ed25519
PubkeyAcceptedAlgorithms ssh-ed25519
AllowUsers %[5]s
ChrootDirectory %[6]s
ForceCommand internal-sftp -d /payload
Subsystem sftp internal-sftp
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
UsePAM yes
UseDNS no
DisableForwarding yes
PermitTTY no
PermitUserEnvironment no
PermitUserRC no
X11Forwarding no
MaxStartups 3:50:6
MaxSessions 2
LoginGraceTime 20s
ClientAliveInterval 30
ClientAliveCountMax 2
LogLevel VERBOSE
`, config.Port, net.JoinHostPort(config.Address, strconv.Itoa(config.Port)), hostKey, authorized, account, s.filesSyncReceiverHome(id))
	key := fmt.Sprintf("restrict,from=\"%s\" %s\n", config.Source, config.PublicKey)
	unit := fmt.Sprintf(`[Unit]
Description=Yunzhan file sync receiver %s
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStartPre=/usr/sbin/sshd -t -f %s
ExecStart=/usr/sbin/sshd -D -e -f %s
KillMode=control-group
TimeoutStopSec=10s
TasksMax=32
MemoryMax=256M
[Install]
WantedBy=multi-user.target
`, id, configPath, configPath)
	return []byte(settings), []byte(key), []byte(unit)
}

func (s *Service) verifyFilesSyncReceiverAccount(config core.FilesSyncReceiverConfig, create bool) (int, int, error) {
	account := core.FilesSyncReceiverUsername(config.ID)
	record, err := user.Lookup(account)
	if _, missing := err.(user.UnknownUserError); missing && create {
		_, err = sftpCommand(context.Background(), nil, "/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", core.FilesSyncReceiverRoot, "--shell", sftpUserShell, "--comment", "panel-files-sync-"+config.ID, account)
		if err != nil {
			return 0, 0, errors.New("接收端专用系统账户未创建")
		}
		record, err = user.Lookup(account)
	}
	if err != nil {
		return 0, 0, err
	}
	group, groupErr := user.LookupGroup(account)
	uid, uidErr := strconv.Atoi(record.Uid)
	gid, gidErr := strconv.Atoi(record.Gid)
	if groupErr != nil || uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 || group.Gid != record.Gid || record.HomeDir != core.FilesSyncReceiverRoot ||
		record.Name != "panel-files-sync-"+config.ID {
		return 0, 0, errors.New("接收端系统账户身份不同")
	}
	return uid, gid, nil
}

func (s *Service) filesSyncReceiverFolders(config core.FilesSyncReceiverConfig, create bool) error {
	uid, gid, err := s.verifyFilesSyncReceiverAccount(config, create)
	if err != nil {
		return err
	}
	home := s.filesSyncReceiverHome(config.ID)
	if err = s.wafOwnedDirectory(home, create); err != nil {
		return err
	}
	if create {
		if err = os.Chmod(home, 0755); err != nil {
			return err
		}
	}
	homeInfo, err := os.Lstat(home)
	if err != nil || homeInfo.Mode().Perm() != 0755 {
		return errors.New("接收端 chroot 权限不正确")
	}
	for _, name := range []string{core.FilesSyncReceiverRoot, core.FilesSyncReceiverBackups} {
		path := filepath.Join(home, strings.TrimPrefix(name, "/"))
		if create {
			if err = os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return errors.New("接收端目标或备份目录不是普通私有目录")
		}
		owner := info.Sys().(*syscall.Stat_t)
		if create && owner.Uid == 0 {
			if list, err := os.ReadDir(path); err != nil || len(list) != 0 {
				return errors.New("拒绝接管已含内容的接收端目录")
			}
			if err = os.Chown(path, uid, gid); err != nil {
				return err
			}
			info, err = os.Lstat(path)
			if err != nil || !info.IsDir() {
				return errors.New("无法核对接收端新建目录")
			}
			owner = info.Sys().(*syscall.Stat_t)
		}
		if int(owner.Uid) != uid || int(owner.Gid) != gid || owner.Dev != homeInfo.Sys().(*syscall.Stat_t).Dev {
			return errors.New("接收端目标和备份须由对应账户拥有并位于同一文件系统")
		}
	}
	return nil
}

func (s *Service) filesSyncVerifyReceiverFiles(config core.FilesSyncReceiverConfig, create bool) error {
	settings, authorized, unit := s.filesSyncSSHConfig(config)
	base := s.filesSyncReceiverProfile(config.ID)
	if err := s.filesSyncReceiverKeyDirectory(config, create); err != nil {
		return err
	}
	for _, file := range []struct {
		path string
		mode os.FileMode
		data []byte
	}{
		{filepath.Join(base, "sshd_config"), 0600, settings},
		{s.filesSyncReceiverAuthorizedKey(config), 0644, authorized},
		{s.filesSyncReceiverUnitPath(config.ID), 0644, unit},
	} {
		if err := s.wafOwnedDirectory(filepath.Dir(file.path), false); err != nil {
			return err
		}
		if info, err := os.Lstat(file.path); create && errors.Is(err, os.ErrNotExist) {
			if err = atomicWrite(file.path, file.data, file.mode); err != nil {
				return err
			}
		} else if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != file.mode || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
			info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return errors.New("接收端文件身份无法核对")
		}
		got, err := apacheWAFReadStableFile(file.path, 8192)
		if err != nil || !bytes.Equal(got, file.data) {
			return errors.New("接收端配置文件已被外部修改")
		}
	}
	return nil
}

func (s *Service) prepareFilesSyncReceiver(ctx context.Context, config core.FilesSyncReceiverConfig) (filesSyncReceiverRecord, error) {
	out := filesSyncReceiverRecord{Config: config}
	existing, err := s.readFilesSyncReceiver(config.ID)
	if err == nil {
		if existing.Config != config {
			return out, errors.New("接收端记录已绑定其他配置，请核对原记录")
		}
		if existing.Prepared {
			return existing, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, err
	} else {
		list, err := s.filesSyncReceiverRecords()
		if err != nil || len(list) >= filesSyncReceiverCapacity {
			return out, errors.New("接收端记录不可核对或已达数量上限")
		}
		for _, item := range list {
			if item.Config.Name == config.Name || item.Config.Address == config.Address && item.Config.Port == config.Port {
				return out, errors.New("已有接收端使用该名称或监听地址")
			}
		}
		if err = s.wafOwnedDirectory(s.filesSyncReceiverRecordsDirectory(), true); err != nil {
			return out, err
		}
		if err = writeJSON(s.filesSyncReceiverRecordPath(config.ID), out); err != nil {
			return out, err
		}
	}
	if err = s.wafOwnedDirectory(s.filesSyncReceiverProfile(config.ID), true); err != nil {
		return out, err
	}
	if _, err = s.filesSyncReceiverKey(config.ID, true); err != nil {
		return out, err
	}
	if err = s.filesSyncReceiverFolders(config, true); err != nil {
		return out, err
	}
	if err = s.filesSyncVerifyReceiverFiles(config, true); err != nil {
		return out, err
	}
	configuration := filepath.Join(s.filesSyncReceiverProfile(config.ID), "sshd_config")
	if _, err = s.Config.Run(ctx, "/usr/sbin/sshd", "-t", "-f", configuration); err != nil {
		return out, errors.New("独立 SFTP 配置未通过 OpenSSH 原生校验")
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return out, errors.New("未确认接收端服务单元加载")
	}
	out.Prepared = true
	err = writeJSON(s.filesSyncReceiverRecordPath(config.ID), out)
	return out, err
}

func checkFilesSyncReceiverListener(ctx context.Context, peer core.RemoteSyncTarget, key ssh.PublicKey) error {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	address := net.JoinHostPort(peer.Address, strconv.Itoa(peer.Port))
	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err = connection.SetDeadline(deadline); err != nil {
		return err
	}
	correctKey := false
	client, _, _, _ := ssh.NewClientConn(connection, address, &ssh.ClientConfig{
		User: peer.Username, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, actual ssh.PublicKey) error {
			correctKey = bytes.Equal(actual.Marshal(), key.Marshal())
			if !correctKey {
				return errors.New("接收端监听公钥不匹配")
			}
			// The health check authenticates only the local server. It holds no client credential.
			return errors.New("接收端公钥已核对")
		},
	})
	if client != nil {
		_ = client.Close()
	}
	if !correctKey {
		return errors.New("接收端监听尚未核对")
	}
	return nil
}

func (s *Service) filesSyncReceiverSessionsClosed(ctx context.Context, config core.FilesSyncReceiverConfig) bool {
	uid, _, err := s.verifyFilesSyncReceiverAccount(config, false)
	if err != nil {
		return false
	}
	_, err = s.Config.Run(ctx, "/usr/bin/pgrep", "-u", strconv.Itoa(uid))
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1
}

func (s *Service) filesSyncReceiverStatus(ctx context.Context, record filesSyncReceiverRecord) core.FilesSyncReceiver {
	config := record.Config
	out := core.FilesSyncReceiver{
		ID: config.ID, Name: config.Name, Source: config.Source, Status: "preparing", ObservedAt: time.Now().UTC(),
		Peer: core.RemoteSyncTarget{Address: config.Address, Port: config.Port, Username: core.FilesSyncReceiverUsername(config.ID),
			Root: core.FilesSyncReceiverRoot, BackupRoot: core.FilesSyncReceiverBackups},
	}
	fields := ""
	if record.Prepared {
		out.Status = "attention"
		if key, err := s.filesSyncReceiverKey(config.ID, false); err == nil {
			out.Peer.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			out.Fingerprint = ssh.FingerprintSHA256(key)
			if s.filesSyncVerifyReceiverFiles(config, false) == nil && s.filesSyncReceiverFolders(config, false) == nil {
				if raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "--all", "--property=LoadState,ActiveState,MainPID,UnitFileState,InvocationID,Job", "--", filesSyncReceiverUnit(config.ID)); err == nil {
					fields = raw
					byName := map[string]string{}
					for _, line := range strings.Split(raw, "\n") {
						if name, value, ok := strings.Cut(line, "="); ok {
							byName[name] = value
						}
					}
					pid, _ := strconv.Atoi(byName["MainPID"])
					switch {
					case byName["LoadState"] == "loaded" && byName["Job"] == "" && byName["ActiveState"] == "active" && byName["UnitFileState"] == "enabled" &&
						pid > 1 && checkFilesSyncReceiverListener(ctx, out.Peer, key) == nil:
						out.Status = "running"
					case byName["LoadState"] == "loaded" && byName["Job"] == "" && (byName["ActiveState"] == "inactive" || byName["ActiveState"] == "failed") && byName["UnitFileState"] == "disabled" && pid == 0 && s.filesSyncReceiverSessionsClosed(ctx, config):
						out.Status = "stopped"
					}
				}
			}
		}
	}
	observed, _ := json.Marshal(record)
	out.Revision = core.Hash(string(observed) + "\n" + fields + "\n" + out.Status)
	return out
}

func (s *Service) changeFilesSyncReceiver(ctx context.Context, record filesSyncReceiverRecord, change core.FilesSyncReceiverChange) (core.FilesSyncReceiver, error) {
	before := s.filesSyncReceiverStatus(ctx, record)
	if !record.Prepared || before.Revision != change.ExpectedRevision || change.Enabled == nil {
		return before, errors.New("接收端状态有变化，请刷新或完成原配置准备")
	}
	want, command := "stopped", "disable"
	if *change.Enabled {
		want, command = "running", "enable"
	}
	if before.Status == want {
		return before, nil
	}
	if command == "enable" && before.Status != "stopped" {
		return before, errors.New("启用前请先停用并核对原接收状态")
	}
	if err := s.filesSyncVerifyReceiverFiles(record.Config, false); err != nil {
		return before, err
	}
	unit := filesSyncReceiverUnit(record.Config.ID)
	_, applyErr := s.Config.Run(ctx, "/usr/bin/systemctl", command, "--now", "--", unit)
	if applyErr == nil && command == "disable" && !s.filesSyncReceiverSessionsClosed(ctx, record.Config) {
		uid, _, err := s.verifyFilesSyncReceiverAccount(record.Config, false)
		if err != nil {
			return before, errors.New("接收账户身份无法核对，暂停结果待确认")
		}
		_, _ = s.Config.Run(ctx, "/usr/bin/loginctl", "terminate-user", strconv.Itoa(uid))
	}
	for applyErr == nil {
		after := s.filesSyncReceiverStatus(ctx, record)
		if after.Status == want {
			return after, nil
		}
		select {
		case <-ctx.Done():
			applyErr = ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return before, errors.New("接收端启停结果未确认，请刷新并核对原服务")
}

func (s *Service) filesSyncReceiverRoutes(m *http.ServeMux) {
	const path = "/v1/app-modules/files-sync/receivers"
	m.HandleFunc("GET "+path+"/{receiver}/inventory", s.filesSyncReceiverInventory)
	m.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "查询参数无效"})
			return
		}
		records, err := s.filesSyncReceiverRecords()
		if err != nil {
			respond(w, 409, map[string]string{"error": "无法读取接收端原记录"})
			return
		}
		out := core.FilesSyncReceiverList{Receivers: make([]core.FilesSyncReceiver, 0, len(records))}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		for _, record := range records {
			out.Receivers = append(out.Receivers, s.filesSyncReceiverStatus(ctx, record))
		}
		respond(w, 200, out)
	})
	m.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var in core.FilesSyncReceiverConfig
		if !readJSON(w, r, &in) {
			return
		}
		in, err := in.Normalize()
		if err != nil || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "接收端名称、地址或公钥无效"})
			return
		}
		lock, err := s.lockFilesSyncReceivers()
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		defer lock.Close()
		if !s.moduleInstalled("files-sync") {
			respond(w, 409, map[string]string{"error": "请先安装文件同步"})
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
		defer cancel()
		record, err := s.prepareFilesSyncReceiver(ctx, in)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, s.filesSyncReceiverStatus(ctx, record))
	})
	m.HandleFunc("PUT "+path+"/{receiver}", func(w http.ResponseWriter, r *http.Request) {
		var in core.FilesSyncReceiverChange
		if !readJSON(w, r, &in) {
			return
		}
		id := r.PathValue("receiver")
		if r.URL.RawQuery != "" || !core.ValidID(id) || !in.Valid() {
			respond(w, 400, map[string]string{"error": "接收端身份、修订或启停动作无效"})
			return
		}
		lock, err := s.lockFilesSyncReceivers()
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		defer lock.Close()
		if (in.ResumePreparation || *in.Enabled) && !s.moduleInstalled("files-sync") {
			respond(w, 409, map[string]string{"error": "请先安装文件同步"})
			return
		}
		record, err := s.readFilesSyncReceiver(id)
		if err != nil {
			respond(w, 404, map[string]string{"error": "接收端原记录无法核对"})
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 35*time.Second)
		defer cancel()
		if in.ResumePreparation {
			if record.Prepared || s.filesSyncReceiverStatus(ctx, record).Revision != in.ExpectedRevision {
				respond(w, 409, map[string]string{"error": "接收端原配置已变化，请刷新"})
				return
			}
			prepared, err := s.prepareFilesSyncReceiver(ctx, record.Config)
			if err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
			respond(w, 200, s.filesSyncReceiverStatus(ctx, prepared))
			return
		}
		out, err := s.changeFilesSyncReceiver(ctx, record, in)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, out)
	})
}

func (s *Service) filesSyncReceiversUninstallReady(ctx context.Context) error {
	records, err := s.filesSyncReceiverRecords()
	if err != nil {
		return err
	}
	for _, record := range records {
		if s.filesSyncReceiverStatus(ctx, record).Status != "stopped" {
			return errors.New("文件同步接收端仍在运行或待核对；请先暂停接收，已接收数据保留")
		}
	}
	return nil
}
