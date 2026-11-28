//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The receipt contains no executable command or destination path. Both the
// ordinary writer and the independent root helper derive three fixed paths.
// A terminal decision is durable before an API response; recovery never rolls
// back a committed decision, even if Core did not receive that response.
type securityFileImage struct {
	Exists bool   `json:"exists"`
	Data   []byte `json:"data,omitempty"`
	Mode   uint32 `json:"mode"`
	GID    uint32 `json:"gid"`
	Device uint64 `json:"device,omitempty"`
	Inode  uint64 `json:"inode,omitempty"`
}
type securityReceipt struct {
	Format       int                 `json:"format"`
	ID           string              `json:"id"`
	App          string              `json:"app"`
	Action       string              `json:"action"`
	Phase        string              `json:"phase"`
	Before       []securityFileImage `json:"before"`
	After        []securityFileImage `json:"after"`
	KernelBefore map[string]string   `json:"kernel_before,omitempty"`
	KernelAfter  map[string]string   `json:"kernel_after,omitempty"`
	Active       string              `json:"active,omitempty"`
	Enabled      string              `json:"enabled,omitempty"`
	UpdatedAt    string              `json:"updated_at"`
}
type securityEnvelope struct {
	Receipt json.RawMessage `json:"receipt"`
	SHA256  string          `json:"sha256"`
}
type securityTransaction struct {
	s       *Service
	root    *os.Root
	lock    *os.File
	receipt securityReceipt
}

func securityApp(id string) bool { return id == "system-hardening" || id == "intrusion-prevention" }
func (s *Service) securityPaths(id string) []string {
	if id == "system-hardening" {
		return []string{s.systemPath("/etc/sysctl.d/99-zz-panel-hardening.conf"), s.systemPath("/etc/sysctl.d/90-panel-hardening.conf"), s.softwareManifestPath(id)}
	}
	return []string{s.intrusionJailPath(intrusionJailFile), s.intrusionJailPath(intrusionLegacyJailFile), s.softwareManifestPath(id)}
}

func securityEntry(info os.FileInfo, dir, private bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	if !ok || st.Uid != 0 || info.IsDir() != dir || info.Mode().Perm()&mask != 0 || info.Mode()&os.ModeSymlink != 0 || !dir && (!info.Mode().IsRegular() || st.Nlink != 1 || info.Size() > 1024*1024) {
		return errors.New("安全恢复路径归属、类型、权限或大小异常")
	}
	return nil
}

// Check each component below the real system root (or the isolated test root)
// without following links. os.Root keeps subsequent reads and renames confined.
func (s *Service) securityParent(path string, create bool, mode os.FileMode) (*os.Root, error) {
	boundary := filepath.Clean(s.Config.SystemRoot)
	if boundary != "/" && !strings.HasPrefix(path, boundary+string(os.PathSeparator)) {
		// StateDir is a separate trusted harness directory in command-adapter tests.
		boundary = filepath.Clean(s.Config.StateDir)
	}
	missing := []string{}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if create && errors.Is(err, os.ErrNotExist) && p != boundary && p != "/" {
			missing = append(missing, p)
			continue
		}
		if err != nil {
			return nil, err
		}
		if err = securityEntry(info, true, false); err != nil {
			return nil, err
		}
		if p == boundary || p == "/" {
			break
		}
		// Legacy tests use independent temporary StateDir and SecurityDir trees.
		if s.Config.SystemRoot != "/" && p == filepath.Clean(s.Config.StateDir) {
			break
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		p := missing[i]
		parent, err := os.OpenRoot(filepath.Dir(p))
		if err != nil {
			return nil, err
		}
		err = parent.Mkdir(filepath.Base(p), mode)
		if err == nil {
			err = securitySync(parent)
		}
		parent.Close()
		if err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(path)
}

func (s *Service) securityRecoveryRoot(create bool) (*os.Root, error) {
	path := filepath.Join(s.Config.StateDir, "security-recovery")
	parent, err := s.securityParent(s.Config.StateDir, false, 0)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if create {
		if err = parent.Mkdir("security-recovery", 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err = securitySync(parent); err != nil {
			return nil, err
		}
	}
	info, err := parent.Lstat("security-recovery")
	if err != nil {
		return nil, err
	}
	if err = securityEntry(info, true, true); err != nil {
		return nil, err
	}
	return os.OpenRoot(path)
}

// A fixed leaf must reach openat with O_NOFOLLOW. os.Root.OpenFile confines a
// link's target but can resolve a contained link before opening it, which is
// too permissive for journals, locks and fixed configuration identities.
func openSecurityLeaf(root *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, errors.New("安全文件名称无效")
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func readSecurityImage(root *os.Root, name string) (securityFileImage, error) {
	var image securityFileImage
	f, err := openSecurityLeaf(root, name, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return image, nil
	}
	if err != nil {
		return image, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return image, err
	}
	if err = securityEntry(info, false, false); err != nil {
		return image, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if err != nil || len(data) > 1024*1024 {
		return image, errors.Join(err, errors.New("安全配置读取超限"))
	}
	st := info.Sys().(*syscall.Stat_t)
	image = securityFileImage{true, data, uint32(info.Mode().Perm()), st.Gid, uint64(st.Dev), st.Ino}
	return image, nil
}
func (s *Service) securityImages(id string) ([]securityFileImage, error) {
	images := make([]securityFileImage, 3)
	for i, path := range s.securityPaths(id) {
		mode := os.FileMode(0755)
		if i == 2 {
			mode = 0700
		}
		root, err := s.securityParent(filepath.Dir(path), true, mode)
		if err != nil {
			return nil, err
		}
		images[i], err = readSecurityImage(root, filepath.Base(path))
		root.Close()
		if err != nil {
			return nil, err
		}
	}
	return images, nil
}
func sameSecurityImage(a, b securityFileImage) bool {
	return a.Exists == b.Exists && (!a.Exists || a.Mode == b.Mode && a.GID == b.GID && bytes.Equal(a.Data, b.Data))
}
func securityTarget(data []byte, mode uint32) securityFileImage {
	return securityFileImage{Exists: true, Data: data, Mode: mode, GID: uint32(os.Getegid())}
}
func (s *Service) removeSecurityFile(path string) error {
	r, err := s.securityParent(filepath.Dir(path), false, 0)
	if err != nil {
		return err
	}
	defer r.Close()
	image, err := readSecurityImage(r, filepath.Base(path))
	if err != nil || !image.Exists {
		return err
	}
	if err = r.Remove(filepath.Base(path)); err != nil {
		return err
	}
	return securitySync(r)
}

func securitySync(root *os.Root) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func securityWrite(root *os.Root, name string, data []byte, mode os.FileMode, gid uint32) error {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := ".security-" + hex.EncodeToString(nonce[:])
	f, err := openSecurityLeaf(root, tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if err = f.Chown(0, int(gid)); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = root.Rename(tmp, name); err != nil {
		return err
	}
	return securitySync(root)
}
func validSecurityReceipt(j securityReceipt) bool {
	if j.Format != 1 || !securityApp(j.App) || len(j.ID) != 32 || len(j.Before) != 3 || len(j.After) != 3 {
		return false
	}
	if _, e := hex.DecodeString(j.ID); e != nil {
		return false
	}
	if j.Action != "install" && j.Action != "configure" && j.Action != "uninstall" {
		return false
	}
	if j.Phase != "prepared" && j.Phase != "restored" && j.Phase != "committed" {
		return false
	}
	if _, e := time.Parse(time.RFC3339Nano, j.UpdatedAt); e != nil {
		return false
	}
	total := 0
	for _, images := range [][]securityFileImage{j.Before, j.After} {
		for _, v := range images {
			total += len(v.Data)
			if len(v.Data) > 128*1024 || total > 256*1024 || v.Mode & ^uint32(0777) != 0 || v.Mode&0022 != 0 || !v.Exists && (len(v.Data) != 0 || v.Mode != 0 || v.GID != 0 || v.Device != 0 || v.Inode != 0) {
				return false
			}
		}
	}
	if j.App == "intrusion-prevention" {
		return len(j.KernelBefore) == 0 && len(j.KernelAfter) == 0 && (j.Active == "active" || j.Active == "inactive") && (j.Enabled == "enabled" || j.Enabled == "disabled")
	}
	if j.Active != "" || j.Enabled != "" || len(j.KernelBefore) != len(j.KernelAfter) || len(j.KernelBefore) != 13 && len(j.KernelBefore) != 15 {
		return false
	}
	allowed := hardeningValues("strict")
	for key := range hardeningValues("baseline") {
		if _, ok := j.KernelBefore[key]; !ok {
			return false
		}
	}
	for k, before := range j.KernelBefore {
		after, ok := j.KernelAfter[k]
		if _, exists := allowed[k]; !exists || !ok {
			return false
		}
		if _, e := strconv.ParseUint(before, 10, 32); e != nil {
			return false
		}
		if _, e := strconv.ParseUint(after, 10, 32); e != nil {
			return false
		}
		if k == "kernel.unprivileged_bpf_disabled" && before != after && (before == "1" || after == "1") {
			return false
		}
	}
	return true
}
func readSecurityReceipt(root *os.Root) (securityReceipt, error) {
	return readNamedSecurityReceipt(root, "journal.json")
}
func readNamedSecurityReceipt(root *os.Root, name string) (securityReceipt, error) {
	var j securityReceipt
	if name != "journal.json" && !securityHistoryName(name) {
		return j, errors.New("恢复记录名称无效")
	}
	f, err := openSecurityLeaf(root, name, os.O_RDONLY, 0)
	if err != nil {
		return j, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return j, err
	}
	if err = securityEntry(info, false, true); err != nil {
		return j, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if err != nil || len(raw) > 1024*1024 {
		return j, errors.New("安全恢复记录超限")
	}
	var envelope securityEnvelope
	decode := func(raw []byte, target any) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if e := d.Decode(target); e != nil {
			return e
		}
		if d.Decode(new(any)) != io.EOF {
			return errors.New("恢复记录尾部异常")
		}
		return nil
	}
	if err = decode(raw, &envelope); err != nil {
		return j, err
	}
	sum := sha256.Sum256(envelope.Receipt)
	if envelope.SHA256 != hex.EncodeToString(sum[:]) {
		return j, errors.New("安全恢复记录摘要不一致")
	}
	if err = decode(envelope.Receipt, &j); err != nil {
		return j, err
	}
	if !validSecurityReceipt(j) {
		return j, errors.New("安全恢复记录身份或固定操作范围无效")
	}
	return j, nil
}

func securityHistoryName(name string) bool {
	if len(name) != 37 || !strings.HasSuffix(name, ".json") {
		return false
	}
	_, err := hex.DecodeString(name[:32])
	return err == nil && name[:32] == strings.ToLower(name[:32])
}
func publicSecurityReceipt(j securityReceipt) core.SecurityRecoveryRecord {
	return core.SecurityRecoveryRecord{ID: j.ID, App: j.App, Action: j.Action, Phase: j.Phase, UpdatedAt: j.UpdatedAt}
}

// Read-only observer: never creates a lock, journal, directory or recovery job.
// A live writer is distinct from an orphaned prepared record. A malformed
// current record fails closed without exposing private decoding errors.
func (s *Service) securityRecoveryPage() (p core.SecurityRecoveryPage) {
	p = core.SecurityRecoveryPage{State: "ready", Detail: "当前没有待恢复的安全软件修改", Records: []core.SecurityRecoveryRecord{}}
	defer func() { s.applyHardeningPendingPage(&p); s.applyIntrusionPendingPage(&p) }()
	unavailable := func() core.SecurityRecoveryPage {
		return core.SecurityRecoveryPage{State: "unavailable", Blocked: true, Detail: "安全软件恢复记录未通过核对，请管理员检查恢复服务日志", Records: []core.SecurityRecoveryRecord{}}
	}
	root, err := s.securityRecoveryRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return p
	}
	if err != nil {
		return unavailable()
	}
	defer root.Close()
	lock, err := openSecurityLeaf(root, "mutation.lock", os.O_RDONLY, 0)
	writer := false
	if err == nil {
		defer lock.Close()
		info, e := lock.Stat()
		if e != nil || securityEntry(info, false, true) != nil {
			return unavailable()
		}
		e = syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		writer = errors.Is(e, syscall.EWOULDBLOCK)
		if e != nil && !writer {
			return unavailable()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return unavailable()
	}
	j, err := readSecurityReceipt(root)
	if err == nil {
		if lock == nil {
			return unavailable()
		}
		record := publicSecurityReceipt(j)
		p.Current = &record
		p.Records = append(p.Records, record)
		if j.Phase == "prepared" {
			p.State = "pending"
			p.Blocked = true
			p.Detail = "安全软件修改尚未恢复完成；此时暂停新的修改，请检查独立恢复服务"
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return unavailable()
	}
	if writer {
		p.State = "applying"
		p.Blocked = true
		p.Detail = "安全软件修改或恢复正在处理，请等待处理结束后刷新"
	}
	// Historical corruption must not be presented as a successful record, nor
	// turn a verified terminal current record into a replay request.
	f, err := root.Open(".")
	if err != nil {
		p.HistoryDetail = "较早恢复记录读取失败"
		return p
	}
	entries, err := f.ReadDir(257)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		p.HistoryDetail = "较早恢复记录读取失败"
		return p
	}
	if len(entries) > 256 {
		p.HasMore = true
		p.HistoryDetail = "历史超过当前读取上限；这里只显示已核对的当前记录"
		return p
	}
	total := int64(0)
	for _, entry := range entries {
		if !securityHistoryName(entry.Name()) {
			continue
		}
		info, e := root.Lstat(entry.Name())
		if e != nil || securityEntry(info, false, true) != nil {
			p.HistoryDetail = "部分较早恢复记录未通过核对，未显示这些记录"
			continue
		}
		total += info.Size()
		if total > 16*1024*1024 {
			p.HasMore = true
			p.HistoryDetail = "历史超过当前读取上限"
			break
		}
		old, e := readNamedSecurityReceipt(root, entry.Name())
		if e != nil || old.ID+".json" != entry.Name() || old.Phase == "prepared" {
			p.HistoryDetail = "部分较早恢复记录未通过核对，未显示这些记录"
			continue
		}
		p.Records = append(p.Records, publicSecurityReceipt(old))
	}
	sort.Slice(p.Records, func(i, k int) bool {
		a, _ := time.Parse(time.RFC3339Nano, p.Records[i].UpdatedAt)
		b, _ := time.Parse(time.RFC3339Nano, p.Records[k].UpdatedAt)
		if a.Equal(b) {
			return p.Records[i].ID > p.Records[k].ID
		}
		return a.After(b)
	})
	if len(p.Records) > 32 {
		p.Records = p.Records[:32]
		p.HasMore = true
	}
	return p
}
func applySecurityRecoveryStatus(out *core.SoftwareAppStatus, p core.SecurityRecoveryPage) {
	if !securityApp(out.ID) {
		return
	}
	r := &core.SecurityRecoveryStatus{State: "ready", Detail: "当前没有待恢复的安全软件修改"}
	for i := range p.Records {
		if p.Records[i].App != out.ID {
			continue
		}
		r.Record = &p.Records[i]
		r.State = r.Record.Phase
		if r.State == "restored" {
			r.Detail = "修改未完成，已恢复原状态；原任务仍保留实际结果"
		} else {
			r.Detail = "安全软件修改已提交并完成"
		}
		break
	}
	// The current journal is the last durable decision even if the wall clock
	// moved backwards; a timestamp-sorted historical row cannot supersede it.
	if p.Current != nil && p.Current.App == out.ID {
		r.Record = p.Current
		r.State = p.Current.Phase
		if r.State == "restored" {
			r.Detail = "修改未完成，已恢复原状态；原任务仍保留实际结果"
		} else {
			r.Detail = "安全软件修改已提交并完成"
		}
	}
	if p.Blocked {
		r.State = p.State
		r.Blocked = true
		r.Detail = p.Detail
		r.Record = p.Current
		out.Healthy = false
		out.Detail = p.Detail
	}
	out.Recovery = r
}
func (t *securityTransaction) save(phase string) error {
	t.receipt.Phase = phase
	t.receipt.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if !validSecurityReceipt(t.receipt) {
		return errors.New("安全恢复记录尚未通过校验")
	}
	raw, err := json.Marshal(t.receipt)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	data, err := json.Marshal(securityEnvelope{raw, hex.EncodeToString(sum[:])})
	if err != nil {
		return err
	}
	return securityWrite(t.root, "journal.json", data, 0600, 0)
}
func (t *securityTransaction) close() {
	if t.lock != nil {
		t.lock.Close()
	}
	if t.root != nil {
		t.root.Close()
	}
}
func (s *Service) lockSecurityRecovery(create bool) (*securityTransaction, error) {
	root, err := s.securityRecoveryRoot(create)
	if err != nil {
		return nil, err
	}
	f, err := openSecurityLeaf(root, "mutation.lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		root.Close()
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = securityEntry(info, false, true)
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		f.Close()
		root.Close()
		return nil, err
	}
	// Capture paths/command adapter now; a failed caller cannot redirect recovery.
	copy := New(s.Config)
	return &securityTransaction{s: copy, root: root, lock: f}, nil
}
func (t *securityTransaction) admission() error {
	if err := t.s.intrusionPendingAdmission(); err != nil {
		return err
	}
	if err := t.s.sshPendingAdmission(); err != nil {
		return err
	}
	if err := t.legacyAdmission(); err != nil {
		return err
	}
	return t.s.hardeningPendingAdmission()
}

func (t *securityTransaction) legacyAdmission() error {
	j, err := readSecurityReceipt(t.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("安全恢复记录不可核对，拒绝新修改: %w", err)
	}
	if j.Phase == "prepared" {
		return errors.New("安全软件上次修改尚待独立恢复，拒绝新修改")
	}
	return nil
}
func (t *securityTransaction) prepare(id, action string, before, after []securityFileImage, live, target map[string]string, state intrusionServiceState) error {
	if err := t.admission(); err != nil {
		return err
	}
	old, err := readSecurityReceipt(t.root)
	if err == nil {
		// Retain the original decision rather than replacing its audit identity.
		name := old.ID + ".json"
		if _, e := t.root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
			return errors.New("安全恢复历史记录冲突")
		}
		if err = t.root.Rename("journal.json", name); err != nil {
			return err
		}
		if err = securitySync(t.root); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	t.receipt = securityReceipt{Format: 1, ID: hex.EncodeToString(nonce[:]), App: id, Action: action, Before: before, After: after, KernelBefore: live, KernelAfter: target, Active: state.active, Enabled: state.enabled}
	return t.save("prepared")
}

func (t *securityTransaction) recover(ctx context.Context) error {
	if err := t.s.intrusionPendingAdmission(); err != nil {
		return err
	}
	j, err := readSecurityReceipt(t.root)
	if err != nil {
		return err
	}
	if j.Phase != "prepared" {
		return nil
	}
	t.receipt = j
	paths := t.s.securityPaths(j.App)
	roots := make([]*os.Root, 3)
	defer func() {
		for _, r := range roots {
			if r != nil {
				r.Close()
			}
		}
	}()
	actual := make([]securityFileImage, 3)
	for i, path := range paths {
		roots[i], err = t.s.securityParent(filepath.Dir(path), false, 0)
		if err != nil {
			return err
		}
		actual[i], err = readSecurityImage(roots[i], filepath.Base(path))
		if err != nil {
			return err
		}
		if !sameSecurityImage(actual[i], j.Before[i]) && !sameSecurityImage(actual[i], j.After[i]) {
			return errors.New("安全配置存在外部修改，恢复记录保留；请管理员核对")
		}
	}
	if j.App == "system-hardening" {
		live, e := t.s.readHardeningValues(ctx, j.KernelBefore)
		if e != nil {
			return e
		}
		for key, value := range live {
			if value != j.KernelBefore[key] && value != j.KernelAfter[key] {
				return errors.New("内核参数存在外部修改，拒绝覆盖；恢复记录保留")
			}
		}
		if e = irreversibleHardeningChange(live, j.KernelBefore); e != nil {
			return e
		}
	} else {
		// A failed start is recoverable; an activating/deactivating or masked
		// service is an unresolved shared writer and must be left untouched.
		active, ae := t.s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "fail2ban")
		enabled, ee := t.s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "fail2ban")
		a, en := strings.TrimSpace(active), strings.TrimSpace(enabled)
		if a != "active" && a != "inactive" && a != "failed" || en != "enabled" && en != "disabled" || a == "active" && ae != nil || en == "enabled" && ee != nil {
			return errors.New("Fail2ban 当前共享状态不明确，恢复记录保留")
		}
	}
	// All conflicts are checked before the first compensation write. Each
	// restored file/value remains a valid before image on the next retry.
	for _, i := range []int{0, 1, 2} {
		if sameSecurityImage(actual[i], j.Before[i]) {
			continue
		}
		path := filepath.Base(paths[i])
		b := j.Before[i]
		if b.Exists {
			err = securityWrite(roots[i], path, b.Data, os.FileMode(b.Mode), b.GID)
		} else {
			err = roots[i].Remove(path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
			if err == nil {
				err = securitySync(roots[i])
			}
		}
		if err != nil {
			return err
		}
	}
	if j.App == "system-hardening" {
		for _, key := range hardeningKeys(j.KernelBefore) {
			value, e := t.s.sysctlValue(ctx, key)
			if e != nil {
				return e
			}
			if value == j.KernelBefore[key] {
				continue
			}
			if value != j.KernelAfter[key] {
				return errors.New("恢复期间内核参数又发生外部修改")
			}
			if _, e = t.s.Config.Run(ctx, "/usr/sbin/sysctl", "-w", key+"="+j.KernelBefore[key]); e != nil {
				return e
			}
		}
		err = t.s.verifyHardeningValues(ctx, j.KernelBefore)
	} else {
		if _, err = t.s.Config.Run(ctx, "/usr/bin/fail2ban-client", "-t"); err != nil {
			return err
		}
		operation := "stop"
		if j.Active == "active" {
			operation = "restart"
		}
		if _, err = t.s.Config.Run(ctx, "/usr/bin/systemctl", operation, "fail2ban"); err != nil {
			return err
		}
		operation = "disable"
		if j.Enabled == "enabled" {
			operation = "enable"
		}
		if _, err = t.s.Config.Run(ctx, "/usr/bin/systemctl", operation, "fail2ban"); err != nil {
			return err
		}
		if j.Active == "active" {
			if err = t.s.waitFail2banReady(ctx, "ping"); err != nil {
				return err
			}
		}
		state, e := t.s.intrusionServiceState(ctx)
		if e != nil || state.active != j.Active || state.enabled != j.Enabled {
			return errors.Join(e, errors.New("Fail2ban 原服务意图未恢复"))
		}
	}
	if err != nil {
		return err
	}
	return t.save("restored")
}
func (t *securityTransaction) rollback(cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := t.recover(ctx); err != nil {
		return errors.Join(cause, fmt.Errorf("安全软件回滚尚未完成，持久记录保留供独立恢复: %w", err))
	}
	return cause
}

func RecoverSecurityApps() error {
	if os.Geteuid() != 0 {
		return errors.New("security recovery requires root")
	}
	s := New(Config{StateDir: "/var/lib/panel-executor"})
	t, err := s.lockSecurityRecovery(false)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.EWOULDBLOCK) {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil
		}
		return s.securityJournalsPendingAdmission()
	}
	if err != nil {
		return err
	}
	defer t.close()
	if _, err = readSecurityReceipt(t.root); errors.Is(err, os.ErrNotExist) {
		return s.securityJournalsPendingAdmission()
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := t.recover(ctx); err != nil {
		return err
	}
	return s.securityJournalsPendingAdmission()
}
func CheckSecurityAppsRecovery() error {
	if os.Geteuid() != 0 {
		return errors.New("security recovery check requires root")
	}
	s := New(Config{StateDir: "/var/lib/panel-executor"})
	return s.checkSecurityAppsRecovery()
}

func (s *Service) checkSecurityAppsRecovery() error {
	if err := s.securityJournalsPendingAdmission(); err != nil {
		return err
	}
	t, err := s.lockSecurityRecoveryForInspection()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer t.close()
	if err = t.admission(); err != nil {
		return err
	}
	return t.inspectionLockCurrent()
}

// Upgrade admission never creates or repairs a missing coordination lock. A
// directory left without that identity is unfinished/unknown, not an empty
// queue. Runtime recovery retains its original, separate creation semantics.
func (s *Service) lockSecurityRecoveryForInspection() (*securityTransaction, error) {
	root, err := s.securityRecoveryRoot(false)
	if err != nil {
		return nil, err
	}
	f, err := openSecurityLeaf(root, "mutation.lock", os.O_RDONLY, 0)
	if err != nil {
		root.Close()
		// Do not preserve ENOENT here: the caller permits a missing legacy
		// directory, but a missing lock inside an existing directory is unknown.
		return nil, errors.New("安全恢复协调锁缺失或不可核对，未补建")
	}
	info, err := f.Stat()
	if err == nil {
		err = securityEntry(info, false, true)
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		f.Close()
		root.Close()
		return nil, err
	}
	t := &securityTransaction{s: New(s.Config), root: root, lock: f}
	if err = t.inspectionLockCurrent(); err != nil {
		t.close()
		return nil, err
	}
	return t, nil
}

func (t *securityTransaction) inspectionLockCurrent() error {
	opened, err := t.lock.Stat()
	visible, visibleErr := t.root.Lstat("mutation.lock")
	if err != nil || visibleErr != nil || securityEntry(opened, false, true) != nil || securityEntry(visible, false, true) != nil || !os.SameFile(opened, visible) {
		return errors.New("安全恢复原检查锁的命名身份改变，未开放程序替换")
	}
	current, err := t.s.securityRecoveryRoot(false)
	if err != nil {
		return errors.New("安全恢复原检查目录无法重读")
	}
	defer current.Close()
	before, beforeErr := t.root.Stat(".")
	after, afterErr := current.Stat(".")
	if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) {
		return errors.New("安全恢复原检查目录的命名身份改变")
	}
	return nil
}
func (s *Service) securityRecoveryPending() error {
	if err := s.intrusionPendingAdmission(); err != nil {
		return err
	}
	root, err := s.securityRecoveryRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	j, err := readSecurityReceipt(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if j.Phase == "prepared" {
		return errors.New("安全软件修改尚待独立恢复")
	}
	return nil
}
