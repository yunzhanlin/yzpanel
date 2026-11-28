//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const sshChangeJournalLimit = 8 * 1024 * 1024
const sshConfirmationSeconds = 300

type sshChangeFile struct {
	Before  sshconfig.File `json:"before"`
	Pending sshconfig.File `json:"pending"`
	Final   sshconfig.File `json:"final"`
}

type sshChangeReceipt struct {
	Format         int                     `json:"format"`
	ID             string                  `json:"id"`
	Actor          string                  `json:"actor"`
	RequestSHA     string                  `json:"request_sha256"`
	SourceRevision string                  `json:"source_revision"`
	Original       sshconfig.Settings      `json:"original"`
	Desired        sshconfig.Settings      `json:"desired"`
	Files          []sshChangeFile         `json:"files"`
	Phase          string                  `json:"phase"`
	Deadline       int64                   `json:"deadline"`
	BootID         string                  `json:"boot_id,omitempty"`
	ArmedBootNS    int64                   `json:"armed_boot_ns,omitempty"`
	AppliedBootNS  int64                   `json:"applied_boot_ns,omitempty"`
	LoginProof     *sshLoginProof          `json:"login_proof,omitempty"`
	Protection     *sshProtection          `json:"protection,omitempty"`
	LocalStages    []sshLocalStageIdentity `json:"local_stages,omitempty"`
	UpdatedAt      string                  `json:"updated_at"`
}

type sshChangeEnvelope struct {
	Receipt json.RawMessage `json:"receipt"`
	SHA256  string          `json:"sha256"`
}

type sshChangeTransaction struct {
	s       *Service
	root    *os.Root
	lock    *os.File
	receipt sshChangeReceipt
}

func sshChangeTerminal(phase string) bool { return phase == "committed" || phase == "rolled_back" }

func sshChangeRequestSHA(actor, revision string, settings sshconfig.Settings) string {
	raw, _ := json.Marshal(struct {
		Actor, Revision string
		Settings        sshconfig.Settings
	}{actor, revision, settings})
	return core.Hash(string(raw))
}

func (s *Service) sshChangeRoot(create bool) (*os.Root, error) {
	fd, err := openSSHTrusted("/", s.Config.StateDir, true)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if create {
		if err = unix.Mkdirat(fd, "ssh-config-changes", 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
		if err = unix.Fsync(fd); err != nil {
			return nil, err
		}
	}
	name := filepath.Join(s.Config.StateDir, "ssh-config-changes")
	if err = archivePrivateDirectory(name); err != nil {
		return nil, err
	}
	return os.OpenRoot(name)
}

func (s *Service) lockSSHChange(create bool) (*sshChangeTransaction, error) {
	r, err := s.sshChangeRoot(create)
	if err != nil {
		return nil, err
	}
	f, err := openSecurityLeaf(r, "operation.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		var st os.FileInfo
		st, err = f.Stat()
		if err == nil {
			err = securityEntry(st, false, true)
		}
	}
	if err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		r.Close()
		return nil, fmt.Errorf("SSH 配置事务正在处理或恢复目录不可信: %w", err)
	}
	return &sshChangeTransaction{s: s, root: r, lock: f}, nil
}

func (t *sshChangeTransaction) close() { t.lock.Close(); t.root.Close() }

func decodeSSHChange(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("SSH 恢复记录尾部异常")
	}
	return nil
}

func (t *sshChangeTransaction) read(name string) (sshChangeReceipt, error) {
	var out sshChangeReceipt
	if name != "current.json" && (!strings.HasSuffix(name, ".json") || !core.ValidID(strings.TrimSuffix(name, ".json"))) {
		return out, errors.New("SSH 恢复记录名称无效")
	}
	f, err := openSecurityLeaf(t.root, name, os.O_RDONLY, 0)
	if err != nil {
		return out, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return out, err
	}
	identity, err := sshIdentity(int(f.Fd()))
	if err != nil || identity.UID != 0 || identity.Mode&unix.S_IFMT != unix.S_IFREG || identity.Mode&0o077 != 0 || identity.Links != 1 || st.Size() > sshChangeJournalLimit {
		return out, errors.New("SSH 恢复记录归属、权限或大小异常")
	}
	raw, err := io.ReadAll(io.LimitReader(f, sshChangeJournalLimit+1))
	if err != nil || len(raw) > sshChangeJournalLimit {
		return out, errors.New("SSH 恢复记录读取超限")
	}
	var envelope sshChangeEnvelope
	if err = decodeSSHChange(raw, &envelope); err != nil || core.Hash(string(envelope.Receipt)) != envelope.SHA256 {
		return out, errors.New("SSH 恢复记录摘要无效")
	}
	if err = decodeSSHChange(envelope.Receipt, &out); err != nil {
		return out, err
	}
	if err = validateSSHChange(out); err != nil {
		return out, err
	}
	if name != "current.json" && name != out.ID+".json" {
		return out, errors.New("SSH 历史记录标识不一致")
	}
	return out, nil
}

func validateSSHChange(r sshChangeReceipt) error {
	if (r.Format != 1 && r.Format != 2) || !core.ValidID(r.ID) || !core.ValidID(r.Actor) || r.SourceRevision == "" || r.Deadline <= 0 || !slices.Contains([]string{"prepared", "applying", "pending_login", "committing", "rolling_back", "rolled_back", "committed", "needs_attention"}, r.Phase) {
		return errors.New("SSH 恢复记录字段无效")
	}
	if err := validateSSHLocalStages(r); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, r.UpdatedAt); err != nil {
		return err
	}
	if r.ArmedBootNS != 0 && (!validSSHBootID(r.BootID) || r.ArmedBootNS < 0) || r.AppliedBootNS != 0 && (r.ArmedBootNS == 0 || r.AppliedBootNS < r.ArmedBootNS) {
		return errors.New("SSH 事务启动时间绑定无效")
	}
	if slices.Contains([]string{"pending_login", "committing", "committed"}, r.Phase) && (r.ArmedBootNS == 0 || r.AppliedBootNS == 0) {
		return errors.New("SSH 事务缺少实际生效时间")
	}
	if r.LoginProof != nil && !validSSHLoginProof(r, *r.LoginProof) || slices.Contains([]string{"committing", "committed"}, r.Phase) && r.LoginProof == nil {
		return errors.New("SSH 新登录证明无效")
	}
	original, err := sshconfig.Normalize(r.Original)
	if err != nil || !reflect.DeepEqual(original, r.Original) {
		return errors.New("SSH 原始认证配置无效")
	}
	desired, err := sshconfig.Normalize(r.Desired)
	if err != nil || !reflect.DeepEqual(desired, r.Desired) || r.RequestSHA != sshChangeRequestSHA(r.Actor, r.SourceRevision, desired) {
		return errors.New("SSH 请求绑定无效")
	}
	before := make([]sshconfig.File, 0, len(r.Files))
	for _, f := range r.Files {
		before = append(before, f.Before)
		for _, image := range []sshconfig.File{f.Before, f.Pending, f.Final} {
			var identity sshFileIdentity
			if err := decodeSSHChange([]byte(image.Identity), &identity); err != nil || image.Name != f.Before.Name || identity.UID != 0 || identity.Mode&unix.S_IFMT != unix.S_IFREG || identity.Mode&0o022 != 0 || identity.Links != 1 || identity.Inode == 0 || int64(len(image.Data)) != identity.Size {
				return errors.New("SSH 受管文件身份无效")
			}
		}
	}
	snapshot, err := sshconfig.FromFiles(before)
	if err != nil || snapshot.Revision() != r.SourceRevision {
		return errors.New("SSH 原始 Include 快照无效")
	}
	pending := desired
	pending.Ports = uniquePorts(append(slices.Clone(original.Ports), desired.Ports...))
	pc, err := snapshot.Candidate(pending, "")
	if err != nil {
		return err
	}
	fc, err := snapshot.Candidate(desired, "")
	if err != nil {
		return err
	}
	for _, file := range r.Files {
		if !bytes.Equal(pc[file.Before.Name], file.Pending.Data) || !bytes.Equal(fc[file.Before.Name], file.Final.Data) {
			return errors.New("SSH 候选文件与受管设置不一致")
		}
	}
	return validateSSHProtection(r)
}

func (t *sshChangeTransaction) save(phase string) error {
	t.receipt.Phase, t.receipt.UpdatedAt = phase, core.Now()
	if err := validateSSHChange(t.receipt); err != nil {
		return err
	}
	raw, _ := json.Marshal(t.receipt)
	data, _ := json.Marshal(sshChangeEnvelope{Receipt: raw, SHA256: core.Hash(string(raw))})
	if len(data) > sshChangeJournalLimit {
		return errors.New("SSH 恢复记录超出限制")
	}
	return securityWrite(t.root, "current.json", data, 0o600, 0)
}

func (t *sshChangeTransaction) archive(r sshChangeReceipt) error {
	name := r.ID + ".json"
	if old, err := t.read(name); err == nil {
		if !reflect.DeepEqual(old, r) {
			return errors.New("SSH 历史记录冲突，保留原文件")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, _ := json.Marshal(r)
	data, _ := json.Marshal(sshChangeEnvelope{Receipt: raw, SHA256: core.Hash(string(raw))})
	tmp := ".ssh-history-" + core.ID()
	f, err := openSecurityLeaf(t.root, tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer t.root.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	dir, err := t.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	// History is immutable, including a file created after the initial check.
	if err = unix.Renameat2(int(dir.Fd()), tmp, int(dir.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return dir.Sync()
}

func (s *Service) sshStageRoot(id string, create bool) (*os.Root, error) {
	if !core.ValidID(id) {
		return nil, errors.New("SSH 变更标识无效")
	}
	parent := s.systemPath("/etc/panel/ssh-config-staging")
	r, err := s.securityParent(parent, create, 0o700)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if err = archivePrivateDirectory(parent); err != nil {
		return nil, err
	}
	if create {
		if err = r.Mkdir(id, 0o700); err != nil {
			return nil, err // An abandoned stage is evidence, never overwritten.
		}
		if err = securitySync(r); err != nil {
			return nil, err
		}
	}
	name := filepath.Join(parent, id)
	if err = archivePrivateDirectory(name); err != nil {
		return nil, err
	}
	return os.OpenRoot(name)
}

func sshStageName(i int, final bool) string {
	if final {
		return strconv.Itoa(i) + "-final"
	}
	return strconv.Itoa(i) + "-pending"
}

func (s *Service) stageSSHFile(root *os.Root, index int, final bool, file sshconfig.File, data []byte) (sshconfig.File, error) {
	var before sshFileIdentity
	if err := decodeSSHChange([]byte(file.Identity), &before); err != nil {
		return sshconfig.File{}, err
	}
	name := sshStageName(index, final)
	if err := securityWrite(root, name, data, os.FileMode(before.Mode&0o777), before.GID); err != nil {
		return sshconfig.File{}, err
	}
	f, err := openSecurityLeaf(root, name, os.O_RDONLY, 0)
	if err != nil {
		return sshconfig.File{}, err
	}
	defer f.Close()
	after, err := sshIdentity(int(f.Fd()))
	if err != nil {
		return sshconfig.File{}, err
	}
	// The central directory is only a prepared copy. The host helper verifies
	// the target mount when publishing its adjacent format-2 staging material.
	identity, _ := json.Marshal(after)
	return sshconfig.File{Name: file.Name, Data: slices.Clone(data), Identity: string(identity)}, nil
}

// prepareSSHChange is internal until the authenticated API and service-profile
// coordinator are complete. It writes only private staging/journal material.
func (s *Service) prepareSSHChange(id, actor string, desired, original sshconfig.Settings, expectedRevision string) (sshChangeReceipt, error) {
	return s.prepareSSHChangeWithProtection(id, actor, desired, original, expectedRevision, nil)
}

func (s *Service) prepareSSHChangeWithProtection(id, actor string, desired, original sshconfig.Settings, expectedRevision string, protection *sshProtection) (sshChangeReceipt, error) {
	var empty sshChangeReceipt
	desired, err := sshconfig.Normalize(desired)
	if err != nil || !core.ValidID(id) || !core.ValidID(actor) || expectedRevision == "" {
		return empty, errors.New("SSH 变更请求无效")
	}
	original, err = sshconfig.Normalize(original)
	if err != nil {
		return empty, err
	}
	t, err := s.lockSSHChange(true)
	if err != nil {
		return empty, err
	}
	defer t.close()
	digest := sshChangeRequestSHA(actor, expectedRevision, desired)
	current, err := t.read("current.json")
	if err == nil {
		if current.ID == id {
			if current.RequestSHA != digest {
				return empty, errors.New("同一 SSH 变更标识不可绑定其他设置")
			}
			return current, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	if history, e := t.read(id + ".json"); e == nil {
		if history.RequestSHA != digest {
			return empty, errors.New("历史 SSH 变更标识不可重新绑定")
		}
		return history, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	}
	if current.ID != "" && !sshChangeTerminal(current.Phase) {
		return empty, errors.New("已有 SSH 变更等待确认或恢复")
	}
	loader := sshConfigurationLoader(s.Config.SystemRoot)
	snapshot, err := sshconfig.Load(loader)
	if err != nil || snapshot.Revision() != expectedRevision {
		return empty, errors.New("SSH 配置已变化，请重新预览")
	}
	pending := desired
	pending.Ports = uniquePorts(append(slices.Clone(original.Ports), desired.Ports...))
	pc, err := snapshot.Candidate(pending, "")
	if err != nil {
		return empty, err
	}
	fc, err := snapshot.Candidate(desired, "")
	if err != nil {
		return empty, err
	}
	stage, err := s.sshStageRoot(id, true)
	if err != nil {
		return empty, err
	}
	defer stage.Close()
	files := snapshot.Files()
	// Include files first, main last; SSH is reloaded only after all exchanges.
	slices.SortFunc(files, func(a, b sshconfig.File) int {
		if a.Name == b.Name {
			return 0
		}
		if a.Name == sshconfig.Main {
			return 1
		}
		if b.Name == sshconfig.Main {
			return -1
		}
		return strings.Compare(a.Name, b.Name)
	})
	images := make([]sshChangeFile, 0, len(files))
	for i, file := range files {
		p, err := s.stageSSHFile(stage, i, false, file, pc[file.Name])
		if err != nil {
			return empty, err
		}
		f, err := s.stageSSHFile(stage, i, true, file, fc[file.Name])
		if err != nil {
			return empty, err
		}
		images = append(images, sshChangeFile{Before: file, Pending: p, Final: f})
	}
	after, err := sshconfig.Load(loader)
	if err != nil || after.Revision() != expectedRevision {
		return empty, errors.New("SSH 暂存期间来源发生变化")
	}
	if current.ID != "" {
		if err := t.archive(current); err != nil {
			return empty, err
		}
	}
	t.receipt = sshChangeReceipt{Format: 1, ID: id, Actor: actor, RequestSHA: digest, SourceRevision: expectedRevision, Original: original, Desired: desired, Files: images, Deadline: time.Now().Add(sshConfirmationSeconds * time.Second).Unix()}
	t.receipt.Protection, err = s.stageSSHProtection(stage, t.receipt, protection)
	if err != nil {
		return empty, err
	}
	if err := t.save("prepared"); err != nil {
		return empty, err
	}
	return t.receipt, nil
}

func sameSSHChangeFile(actual, expected sshconfig.File) bool {
	var a, b sshFileIdentity
	if actual.Name != expected.Name || !bytes.Equal(actual.Data, expected.Data) || decodeSSHChange([]byte(actual.Identity), &a) != nil || decodeSSHChange([]byte(expected.Identity), &b) != nil {
		return false
	}
	// renameat2 changes ctime. Device/inode, ownership, mode, size, mtime and
	// complete bytes remain mandatory; a foreign replacement is never accepted.
	a.Changed, b.Changed = unix.Timespec{}, unix.Timespec{}
	return a == b
}

func (t *sshChangeTransaction) image(name string) (sshconfig.File, error) {
	return sshConfigurationLoader(t.s.Config.SystemRoot).Read(name)
}

func (t *sshChangeTransaction) exchange(stage *os.Root, index int, final bool, expected, replacement sshconfig.File) error {
	actual, err := t.image(expected.Name)
	if err != nil || !sameSSHChangeFile(actual, expected) {
		return errors.New("SSH 活动文件已被外部修改，保留现场")
	}
	parentFD, err := openSSHTrusted(t.s.Config.SystemRoot, filepath.Dir(expected.Name), true)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	if t.receipt.Format == 2 {
		local, err := t.localSSHStage(expected.Name)
		if err != nil {
			return err
		}
		defer local.Close()
		stage = local
	}
	dir, err := stage.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	name := sshStageName(index, final)
	slot := filepath.Join("/etc/panel/ssh-config-staging", t.receipt.ID, name)
	if t.receipt.Format == 2 {
		slot = filepath.Join(sshLocalStagePath(filepath.Dir(expected.Name), t.receipt.ID), name)
	}
	stored, err := t.image(slot)
	stored.Name = expected.Name
	if err != nil || !sameSSHChangeFile(stored, replacement) {
		return errors.New("SSH 暂存文件身份不匹配，保留现场")
	}
	if err := sshSameMount(int(dir.Fd()), parentFD); err != nil {
		return err
	}
	if err := unix.Renameat2(int(dir.Fd()), name, parentFD, filepath.Base(expected.Name), unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	return errors.Join(unix.Fsync(parentFD), dir.Sync())
}

func (t *sshChangeTransaction) verifyMembership() error {
	graph, err := sshconfig.Load(sshConfigurationLoader(t.s.Config.SystemRoot))
	if err != nil {
		return err
	}
	files := graph.Files()
	if len(files) != len(t.receipt.Files) {
		return errors.New("SSH Include 文件集合已变化")
	}
	for _, actual := range files {
		matched := false
		for _, file := range t.receipt.Files {
			if sameSSHChangeFile(actual, file.Before) || sameSSHChangeFile(actual, file.Pending) || sameSSHChangeFile(actual, file.Final) {
				matched = true
				break
			}
		}
		if !matched {
			return errors.New("SSH 来源包含外部修改，保留现场")
		}
	}
	return nil
}

func (t *sshChangeTransaction) checkEffective(ctx context.Context, expected sshconfig.Settings) error {
	if _, err := t.s.Config.Run(ctx, "/usr/sbin/sshd", "-t"); err != nil {
		return errors.New("SSH 活动配置语法验证失败")
	}
	out, err := t.s.Config.Run(ctx, "/usr/sbin/sshd", "-T")
	if err != nil {
		return errors.New("SSH 有效配置不可读取")
	}
	status := parseSSHD(out)
	actual, err := sshconfig.Normalize(sshconfig.Settings{Ports: status.Ports, PasswordAuthentication: status.PasswordAuthentication, PermitRootLogin: status.PermitRootLogin, PubkeyAuthentication: status.PubkeyAuthentication, MaxAuthTries: status.MaxAuthTries})
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.New("SSH 有效值与事务目标不一致")
	}
	return nil
}

func (t *sshChangeTransaction) reload(ctx context.Context, expected sshconfig.Settings) error {
	if err := t.checkEffective(ctx, expected); err != nil {
		return err
	}
	if _, err := t.s.Config.Run(ctx, "/usr/bin/systemctl", "reload", "ssh.service"); err != nil {
		return errors.New("SSH 重载失败")
	}
	return t.s.waitSSHListeners(ctx, expected.Ports)
}

func (t *sshChangeTransaction) timer(ctx context.Context, start bool) error {
	op := "stop"
	if start {
		op = "start"
	}
	_, err := t.s.Config.Run(ctx, "/usr/bin/systemctl", op, "panel-ssh-rollback@"+t.receipt.ID+".timer")
	if err != nil || !start {
		return err
	}
	state, err := t.s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-ssh-rollback@"+t.receipt.ID+".timer")
	if err != nil || strings.TrimSpace(state) != "active" {
		return errors.New("SSH 独立回滚计时器未运行")
	}
	return nil
}

func (t *sshChangeTransaction) restoreSSHFiles() error {
	if sshChangeTerminal(t.receipt.Phase) {
		return nil
	}
	if err := t.verifyMembership(); err != nil {
		_ = t.save("needs_attention")
		return err
	}
	stage, err := t.s.sshStageRoot(t.receipt.ID, false)
	if err != nil {
		return err
	}
	defer stage.Close()
	if err := t.save("rolling_back"); err != nil {
		return err
	}
	for i, file := range t.receipt.Files {
		actual, err := t.image(file.Before.Name)
		if err != nil {
			return err
		}
		if sameSSHChangeFile(actual, file.Before) {
			continue
		}
		if !sameSSHChangeFile(actual, file.Pending) && !sameSSHChangeFile(actual, file.Final) {
			return errors.New("SSH 回滚遇到外部文件，保留现场")
		}
		if err := t.exchange(stage, i, false, actual, file.Before); err != nil {
			return err
		}
	}
	return nil
}

func (t *sshChangeTransaction) rollback(ctx context.Context) error {
	if sshChangeTerminal(t.receipt.Phase) {
		return nil
	}
	if err := t.verifySSHProtection(ctx, false); err != nil {
		_ = t.save("needs_attention")
		return err
	}
	if err := t.restoreSSHFiles(); err != nil {
		return err
	}
	stage, err := t.s.sshStageRoot(t.receipt.ID, false)
	if err != nil {
		return err
	}
	defer stage.Close()
	if err := t.exchangeSSHProtection(stage, "before"); err != nil {
		return err
	}
	if err := t.reload(ctx, t.receipt.Original); err != nil {
		return err
	}
	if err := t.reloadSSHProtection(ctx, t.receipt.Original.Ports, false); err != nil {
		return err
	}
	if err := t.save("rolled_back"); err != nil {
		return err
	}
	_ = t.timer(ctx, false)
	return nil
}

func (s *Service) applyPreparedSSHChange(ctx context.Context, id string) (sshChangeReceipt, error) {
	t, err := s.lockSSHChange(false)
	if err != nil {
		return sshChangeReceipt{}, err
	}
	defer t.close()
	r, err := t.read("current.json")
	if err != nil || r.ID != id {
		return r, errors.New("SSH 变更记录不存在或不匹配")
	}
	t.receipt = r
	if r.Phase == "pending_login" || sshChangeTerminal(r.Phase) {
		return r, nil
	}
	if r.Phase != "prepared" || time.Now().Unix() >= r.Deadline {
		return r, errors.New("SSH 原变更须先恢复，不能重放应用")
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
	if err := t.checkEffective(ctx, r.Original); err != nil {
		return r, err
	}
	t.receipt.Deadline = time.Now().Add(sshConfirmationSeconds * time.Second).Unix()
	t.receipt.BootID, t.receipt.ArmedBootNS, err = sshBootStamp()
	if err != nil {
		return r, err
	}
	if err := t.save("prepared"); err != nil {
		return r, err
	}
	// The timer must be independently running before the first live rename.
	if err := t.timer(ctx, true); err != nil {
		return r, err
	}
	if err := t.save("applying"); err != nil {
		return r, err
	}
	stage, err := s.sshStageRoot(id, false)
	if err != nil {
		return r, err
	}
	defer stage.Close()
	applyErr := func() error {
		if err := t.materializeSSHLocalStages(); err != nil {
			return err
		}
		if err := t.exchangeSSHProtection(stage, "pending"); err != nil {
			return err
		}
		if err := t.reloadSSHProtection(ctx, sshPendingPorts(t.receipt), false); err != nil {
			return err
		}
		for i, file := range t.receipt.Files {
			if err := t.exchange(stage, i, false, file.Before, file.Pending); err != nil {
				return err
			}
		}
		pending := r.Desired
		pending.Ports = uniquePorts(append(slices.Clone(r.Original.Ports), r.Desired.Ports...))
		pending, _ = sshconfig.Normalize(pending)
		if err := t.reload(ctx, pending); err != nil {
			return err
		}
		boot, stamp, err := sshBootStamp()
		if err != nil || boot != t.receipt.BootID {
			return errors.New("SSH 生效时无法核对系统启动标识")
		}
		t.receipt.AppliedBootNS = stamp
		return t.save("pending_login")
	}()
	if applyErr != nil {
		// Request cancellation cannot cancel compensation. The independent timer
		// and original receipt remain available if compensation itself fails.
		recoverCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := t.rollback(recoverCtx); err != nil {
			return t.receipt, errors.Join(applyErr, err)
		}
		return t.receipt, applyErr
	}
	return t.receipt, nil
}

func (s *Service) rollbackSSHChange(ctx context.Context, id string) (sshChangeReceipt, error) {
	t, err := s.lockSSHChange(false)
	if err != nil {
		return sshChangeReceipt{}, err
	}
	defer t.close()
	r, err := t.read("current.json")
	if err != nil || r.ID != id {
		return r, errors.New("SSH 恢复记录不存在或不匹配")
	}
	t.receipt = r
	err = t.rollback(ctx)
	return t.receipt, err
}

// No public apply/confirm route is registered here. Publication requires the
// service/firewall/Fail2ban coordinator and actual new-login proof, not merely
// this filesystem transaction's tests.
