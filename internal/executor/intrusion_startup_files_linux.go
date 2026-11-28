//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionStartupFileDirectory = "intrusion-startup-files"

// A files-only retraction is not the complete startup/loaded-service closure.
// Retain the latch until that terminal protocol is implemented and qualified.
func (s *Service) intrusionStartupFilesRequireClosed() error {
	if err := s.intrusionStartupActiveFilesAbsent(); err != nil {
		return err
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range []string{intrusionStartupRetiredDirectory, intrusionStartupArchiveDirectory, intrusionStartupTerminals} {
		if _, err = root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return s.intrusionBackendClosedHistoryAdmission()
		}
	}
	return nil
}

func (s *Service) intrusionStartupActiveFilesAbsent() error {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	if _, e := root.Lstat(intrusionStartupProtectionDirectory); !errors.Is(e, os.ErrNotExist) {
		return errors.New("原Startup内核保护记录尚须恢复与整体闭合")
	}
	if _, e := root.Lstat(intrusionStartupGateDirectory); !errors.Is(e, os.ErrNotExist) {
		return errors.New("启动协调原记录尚须完整服务终态与归档闭合")
	}
	if _, err = root.Lstat(intrusionStartupFileDirectory); !errors.Is(err, os.ErrNotExist) {
		return errors.New("启动文件原控制仍须完整服务终态与归档闭合；未因文件撤回开放修改")
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return errors.New("启动文件缺失观察祖先改变")
	}
	if _, e := root.Lstat(intrusionStartupProtectionDirectory); !errors.Is(e, os.ErrNotExist) {
		return errors.New("原Startup内核保护缺失观察改变")
	}
	if _, e := root.Lstat(intrusionStartupGateDirectory); !errors.Is(e, os.ErrNotExist) {
		return errors.New("启动协调原记录尚须完整服务终态与归档闭合")
	}
	if _, err = root.Lstat(intrusionStartupFileDirectory); !errors.Is(err, os.ErrNotExist) {
		return errors.New("启动文件缺失观察期间改变")
	}
	return nil
}

type intrusionStartupFileSpec struct {
	Format      int                  `json:"format"`
	ID          string               `json:"id"`
	Attempt     string               `json:"attempt"`
	GuardSHA256 string               `json:"guard_sha256"`
	TrashPins   []intrusionRejoinPin `json:"trash_pins"`
}
type intrusionStartupFileClaim struct {
	Format     int                `json:"format"`
	Name       string             `json:"name"`
	SpecSHA256 string             `json:"spec_sha256"`
	Inode      intrusionRejoinPin `json:"inode"`
}
type intrusionStartupFileReceipt struct {
	Format      int                `json:"format"`
	Name        string             `json:"name"`
	ClaimSHA256 string             `json:"claim_sha256"`
	Inode       intrusionRejoinPin `json:"inode"`
}
type intrusionStartupFilesRollback struct {
	Format                int    `json:"format"`
	SpecSHA256            string `json:"spec_sha256"`
	OriginalRecordsSHA256 string `json:"original_records_sha256"`
	State                 string `json:"state"`
}

type intrusionStartupFileControl struct {
	s          *Service
	lock       *os.File
	g          intrusionBackendGuard
	guard      []byte
	root       *os.Root
	spec       []byte
	trashPins  []intrusionRejoinPin
	mayPublish bool
	boundary   func(context.Context) error
	executable *intrusionStartupExecutable
}

func intrusionStartupTrash(name string) string {
	if name == "launcher" {
		return "etc/panel/security-apps/.startup-trash"
	}
	return "etc/systemd/system/.panel-intrusion-startup-trash"
}
func (c *intrusionStartupFileControl) trash(name string) (*os.Root, error) {
	path := c.s.systemPath("/" + intrusionStartupTrash(name))
	root, err := intrusionBackendProgramParent(path)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !hardeningJournalDirectoryInfo(info) {
		root.Close()
		return nil, errors.New("启动隔离目录不是私有原容器")
	}
	pin, err := intrusionRejoinPinFor(name+"-trash/", info, nil)
	if err != nil {
		root.Close()
		return nil, err
	}
	pin.Size, pin.Modified, pin.Changed = 0, 0, 0
	for _, p := range c.trashPins {
		if p.Label == pin.Label && p == pin {
			return root, nil
		}
	}
	root.Close()
	return nil, errors.New("启动隔离目录身份改变")
}
func (c *intrusionStartupFileControl) trashLeaf(name string) string {
	return c.g.ID + "-" + c.g.Attempt + "-" + name
}

func (c *intrusionStartupFileControl) Close() error { return c.root.Close() }

func intrusionStartupFileTarget(g intrusionBackendGuard, name string) (string, hardeningJournalFile, error) {
	if g.Startup == nil {
		return "", hardeningJournalFile{}, errors.New("启动文件缺原子计划")
	}
	for i, key := range []string{"launcher", "service-dropin"} {
		if name == key {
			return []string{intrusionStartupLauncher, intrusionStartupDropIn}[i], g.Startup.Files[i].After, nil
		}
	}
	return "", hardeningJournalFile{}, errors.New("启动文件不是固定二项")
}

func (s *Service) intrusionStartupFileRoot(g intrusionBackendGuard, create bool) (*os.Root, bool, error) {
	anchor, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, false, err
	}
	defer anchor.Close()
	parent, _, err := intrusionBackendOpenPrivate(anchor, intrusionStartupFileDirectory, create)
	if err != nil {
		return nil, false, err
	}
	defer parent.Close()
	f, err := parent.Open(".")
	if err != nil {
		return nil, false, err
	}
	entries, err := f.ReadDir(129)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 128 {
		return nil, false, errors.New("启动文件原控制库存超过128件")
	}
	for _, entry := range entries {
		name := entry.Name()
		info, e := parent.Lstat(name)
		if len(name) != 65 || name[32] != '-' || !core.ValidID(name[:32]) || !core.ValidID(name[33:]) || e != nil || !hardeningJournalDirectoryInfo(info) || name[:32] == g.ID && name != intrusionBackendOperationName(g) {
			return nil, false, errors.New("启动文件库存含未知或不同尝试")
		}
	}
	if create && len(entries) >= 128 {
		return nil, false, errors.New("启动文件库存已满，保留历史")
	}
	root, created, err := intrusionBackendOpenPrivate(parent, intrusionBackendOperationName(g), create)
	if err != nil {
		return nil, false, err
	}
	visible, ve := parent.Lstat(intrusionBackendOperationName(g))
	opened, oe := root.Stat(".")
	base, be := anchor.Lstat(intrusionStartupFileDirectory)
	baseOpened, boe := parent.Stat(".")
	if ve != nil || oe != nil || be != nil || boe != nil || !os.SameFile(visible, opened) || !os.SameFile(base, baseOpened) || !s.intrusionManifestAnchorCurrent(anchor) {
		root.Close()
		return nil, false, errors.New("启动文件控制祖先改变")
	}
	return root, created, nil
}

// Normal entry verifies the original live BEFORE and independent timer. The
// lower fixed-file mechanism has no API, caller path or service command.
func (s *Service) beginIntrusionStartupFiles(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte) (*intrusionStartupFileControl, error) {
	if g.Format != 1 || g.Protection != nil {
		return nil, errors.New("受保护启动文件只允许原活租期联合发布")
	}
	if g.Startup == nil {
		return nil, errors.New("启动文件发布缺原子计划")
	}
	if err := s.intrusionBackendGuardRequire(lock, g, guard); err != nil {
		return nil, err
	}
	arm, err := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
	if err != nil || arm.GuardSHA256 != hardeningJournalDigest(guard) {
		return nil, errors.New("启动文件发布缺原独立观察arm")
	}
	if err = s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
		return nil, err
	}
	c, err := s.openIntrusionStartupFileControl(lock, g, guard, true)
	if err != nil {
		return nil, err
	}
	c.boundary = func(ctx context.Context) error { return c.requireCurrent(ctx) }
	if err = c.boundary(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (s *Service) openIntrusionStartupFileControl(lock *os.File, g intrusionBackendGuard, guard []byte, create bool) (*intrusionStartupFileControl, error) {
	return s.openIntrusionStartupFileControlWithRoot(lock, g, guard, func() (*os.Root, bool, error) {
		return s.intrusionStartupFileRoot(g, create)
	})
}

func (s *Service) openIntrusionStartupFileControlWithRoot(lock *os.File, g intrusionBackendGuard, guard []byte, open func() (*os.Root, bool, error)) (*intrusionStartupFileControl, error) {
	if err := s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return nil, err
	}
	return s.loadIntrusionStartupFileControl(lock, g, guard, open)
}

// The archive observer supplies a non-creating opener and no write lock.
func (s *Service) loadIntrusionStartupFileControl(lock *os.File, g intrusionBackendGuard, guard []byte, open func() (*os.Root, bool, error)) (*intrusionStartupFileControl, error) {
	if g.Startup == nil {
		return nil, errors.New("启动文件控制缺原计划")
	}
	// Parent directory provisioning belongs to the normal installer layout.
	// No mkdir in public paths and no unknown directory-creation death window.
	for _, name := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		label := filepath.ToSlash(filepath.Dir(name)) + "/"
		found := false
		for _, p := range g.Startup.Before.Pins {
			if p.Label == label && p.Exists {
				found = true
			}
		}
		if !found {
			return nil, errors.New("启动发布父目录须先由安装布局准备并纳入BEFORE，未临时创建")
		}
	}
	root, created, err := open()
	if err != nil {
		return nil, err
	}
	c := &intrusionStartupFileControl{s: s, lock: lock, g: g, guard: bytes.Clone(guard), root: root, mayPublish: created}
	if created && lock == nil {
		c.Close()
		return nil, errors.New("启动观察不能初始化原文件控制")
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		trash, e := intrusionBackendProgramParent(s.systemPath("/" + intrusionStartupTrash(name)))
		if e != nil {
			c.Close()
			return nil, e
		}
		info, e := trash.Stat(".")
		trash.Close()
		if e != nil || !hardeningJournalDirectoryInfo(info) {
			c.Close()
			return nil, errors.New("启动隔离容器未由安装布局准备")
		}
		pin, e := intrusionRejoinPinFor(name+"-trash/", info, nil)
		if e != nil {
			c.Close()
			return nil, e
		}
		pin.Size, pin.Modified, pin.Changed = 0, 0, 0
		c.trashPins = append(c.trashPins, pin)
	}
	want, err := intrusionBackendGuardEncode(intrusionStartupFileSpec{1, g.ID, g.Attempt, hardeningJournalDigest(guard), c.trashPins})
	if err != nil {
		c.Close()
		return nil, err
	}
	if created {
		if err = intrusionBackendExclusiveWrite(root, "spec.json", want); err != nil {
			c.Close()
			return nil, err
		}
	}
	stored, pin, err := intrusionRejoinRead(root, "spec.json", "spec", 4096)
	if err != nil || !pin.Exists || !bytes.Equal(stored, want) {
		c.Close()
		return nil, errors.New("启动控制已有未知或不完整原spec，未修复")
	}
	c.spec = stored
	if _, _, err = c.records(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *intrusionStartupFileControl) records() (map[string][]byte, map[string]intrusionRejoinPin, error) {
	data := map[string][]byte{}
	pins := map[string]intrusionRejoinPin{}
	f, err := c.root.Open(".")
	if err != nil {
		return nil, nil, err
	}
	entries, err := f.ReadDir(10)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 8 {
		return nil, nil, errors.New("启动控制含未知额外记录")
	}
	allowed := []string{"spec.json", "launcher.intent.json", "launcher.receipt.json", "service-dropin.intent.json", "service-dropin.receipt.json", "rollback.intent.json", "rollback.receipt.json"}
	for _, entry := range entries {
		if entry.Name() == intrusionStartupDefinitionDirectory && c.g.Format == 2 && c.g.Protection != nil {
			info, e := c.root.Lstat(entry.Name())
			if e != nil || !hardeningJournalDirectoryInfo(info) {
				return nil, nil, errors.New("启动定义原记录目录身份异常")
			}
			continue
		}
		if !slices.Contains(allowed, entry.Name()) {
			return nil, nil, errors.New("启动控制文件名未知")
		}
	}
	for _, name := range allowed {
		raw, p, err := intrusionRejoinRead(c.root, name, name, 64<<10)
		if err != nil {
			return nil, nil, err
		}
		if p.Exists {
			data[name], pins[name] = raw, p
		}
	}
	if !bytes.Equal(data["spec.json"], c.spec) {
		return nil, nil, errors.New("启动控制原spec改变")
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		iraw, iok := data[name+".intent.json"]
		rraw, rok := data[name+".receipt.json"]
		if !iok {
			if rok {
				return nil, nil, errors.New("启动回执缺原发布意图")
			}
			continue
		}
		var intent intrusionStartupFileClaim
		_, after, e := intrusionStartupFileTarget(c.g, name)
		if e != nil || decodeIntrusionV2JSON(iraw, &intent) != nil || intent.Format != 1 || intent.Name != name || intent.SpecSHA256 != hardeningJournalDigest(c.spec) || !intrusionStartupOwnedPin(intent.Inode, after) {
			return nil, nil, errors.New("启动发布意图不完整或未绑定原inode")
		}
		canonical, _ := intrusionBackendGuardEncode(intent)
		if !bytes.Equal(canonical, iraw) {
			return nil, nil, errors.New("启动发布意图不是原规范字节")
		}
		if rok {
			var receipt intrusionStartupFileReceipt
			if decodeIntrusionV2JSON(rraw, &receipt) != nil || receipt.Format != 1 || receipt.Name != name || receipt.ClaimSHA256 != hardeningJournalDigest(iraw) || !intrusionStartupOwnedPin(receipt.Inode, after) || !intrusionStartupSameOwned(intent.Inode, receipt.Inode) {
				return nil, nil, errors.New("启动文件回执未绑定原发布")
			}
			canonical, _ = intrusionBackendGuardEncode(receipt)
			if !bytes.Equal(canonical, rraw) {
				return nil, nil, errors.New("启动回执非规范")
			}
		}
	}
	if _, exists := data["service-dropin.intent.json"]; exists {
		if _, ok := data["launcher.receipt.json"]; !ok {
			return nil, nil, errors.New("启动drop-in早于源码完整发布")
		}
	}
	for _, leaf := range []string{"rollback.intent.json", "rollback.receipt.json"} {
		if raw, ok := data[leaf]; ok {
			var v intrusionStartupFilesRollback
			state := "retracting"
			if leaf == "rollback.receipt.json" {
				state = "files_retracted_not_service_switch"
			}
			if decodeIntrusionV2JSON(raw, &v) != nil || v.Format != 1 || v.SpecSHA256 != hardeningJournalDigest(c.spec) || v.State != state || v.OriginalRecordsSHA256 != intrusionStartupOriginalRecords(data) {
				return nil, nil, errors.New("启动撤回记录缺原完整发布库存")
			}
			canonical, _ := intrusionBackendGuardEncode(v)
			if !bytes.Equal(canonical, raw) {
				return nil, nil, errors.New("启动撤回记录不是规范原件")
			}
		}
	}
	if _, ok := data["rollback.receipt.json"]; ok {
		if _, ok = data["rollback.intent.json"]; !ok {
			return nil, nil, errors.New("启动撤回回执缺意图")
		}
	}
	return data, pins, nil
}

func intrusionStartupOriginalRecords(data map[string][]byte) string {
	v := map[string][]byte{}
	for k, raw := range data {
		if !strings.HasPrefix(k, "rollback.") {
			v[k] = raw
		}
	}
	raw, _ := json.Marshal(v)
	return hardeningJournalDigest(raw)
}
func intrusionStartupOwnedPin(p intrusionRejoinPin, after hardeningJournalFile) bool {
	return p.Label == "owned" && p.Exists && p.Inode != 0 && p.UID == 0 && p.GID == 0 && p.Mode == after.Mode && p.Size == int64(len(after.Data)) && p.SHA256 == hardeningJournalDigest(after.Data)
}
func intrusionStartupSameOwned(a, b intrusionRejoinPin) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.Size == b.Size && a.Modified == b.Modified && a.SHA256 == b.SHA256
}

func intrusionStartupReadTarget(root *os.Root, leaf string) ([]byte, intrusionRejoinPin, error) {
	missing := intrusionRejoinPin{Label: "owned"}
	info, err := root.Lstat(leaf)
	if errors.Is(err, os.ErrNotExist) {
		anchor, ae := root.Stat(".")
		named, ne := os.Lstat(root.Name())
		if ae != nil || ne != nil || !os.SameFile(anchor, named) || !intrusionAdmissionDirectory(named) {
			return nil, missing, errors.New("启动目标缺失观察的目录改变")
		}
		return nil, missing, nil
	}
	if err != nil || !hardeningFileInfo(info, false) || info.Size() < 1 || info.Size() > 64<<10 {
		return nil, missing, errors.New("启动目标文件类型或容量未知")
	}
	f, err := openRootPathNoLinks(root, leaf, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, missing, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !intrusionUpgradeSame(info, opened) {
		return nil, missing, errors.New("启动目标打开期间改变")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	after, ae := f.Stat()
	named, ne := root.Lstat(leaf)
	anchor, re := root.Stat(".")
	visible, ve := os.Lstat(root.Name())
	if err != nil || ae != nil || ne != nil || re != nil || ve != nil || !os.SameFile(anchor, visible) || !intrusionAdmissionDirectory(visible) || !intrusionUpgradeSame(info, after) || !intrusionUpgradeSame(info, named) || int64(len(raw)) != info.Size() {
		return nil, missing, errors.New("启动目标读取期间改变")
	}
	pin, err := intrusionStartupPin("owned", info, hardeningJournalDigest(raw))
	return raw, pin, err
}

// Publication has not reloaded or restarted the service. Only the selected
// owned disk entries may differ, and systemd's reload-needed observation may
// change because of those entries. All running identities stay original.
func (s *Service) intrusionStartupPublicationRuntime(ctx context.Context, g intrusionBackendGuard) error {
	view, err := s.readIntrusionStartupDefinitionRuntime(ctx, g)
	if err != nil {
		return err
	}
	if view.Kind != "stock" || !view.OriginalExec {
		return errors.New("启动发布期间加载定义已经切换")
	}
	return nil
}

func (s *Service) readIntrusionStartupDefinitionRuntime(ctx context.Context, g intrusionBackendGuard) (intrusionStartupDefinitionView, error) {
	var view intrusionStartupDefinitionView
	if g.Startup == nil || s.Config.Inspect == nil {
		return view, errors.New("启动发布缺原运行观察")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return view, err
	}
	manager, err := s.readIntrusionRejoinManager(ctx, p.Observation)
	if err != nil || manager != g.Startup.Manager {
		return view, errors.New("启动发布期间原管理器改变")
	}
	raw, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--all", intrusionStartupProperties)
	if err != nil {
		return view, err
	}
	view, err = intrusionStartupDecodePlanDefinition(raw, g.Startup)
	if err != nil {
		return view, err
	}
	cmdline, err := os.ReadFile(s.systemPath("/proc/" + manager.PID + "/cmdline"))
	if err != nil || !bytes.Equal(cmdline, []byte("/usr/bin/python3\x00/usr/bin/fail2ban-server\x00-xf\x00start\x00")) {
		return view, errors.New("启动发布期间运行参数改变")
	}
	executable, err := os.Stat(s.systemPath("/proc/" + manager.PID + "/exe"))
	if err != nil {
		return view, err
	}
	st, ok := executable.Sys().(*syscall.Stat_t)
	matched := false
	for _, pin := range g.Startup.Before.Pins {
		if pin.Label == intrusionStartupPrograms[0] && ok && uint64(st.Dev) == pin.Device && st.Ino == pin.Inode {
			matched = true
		}
	}
	if !matched {
		return view, errors.New("启动发布期间实际解释器改变")
	}
	return view, ctx.Err()
}

// Only a current original control may project its OWN two file inodes out of
// the disk observation. Every other file and parent must equal the old image.
func (c *intrusionStartupFileControl) projection() (intrusionStartupImage, error) {
	return c.projectStartupFiles(false, nil, 0)
}

func (c *intrusionStartupFileControl) projectionForPublication() (intrusionStartupImage, error) {
	return c.projectStartupFiles(true, nil, 0)
}

func (c *intrusionStartupFileControl) projectStartupFiles(publishing bool, steady *intrusionStartupSteadyIntent, position int) (intrusionStartupImage, error) {
	data, _, err := c.records()
	if err != nil {
		return intrusionStartupImage{}, err
	}
	if publishing && (data["rollback.intent.json"] != nil || data["rollback.receipt.json"] != nil) {
		return intrusionStartupImage{}, errors.New("启动文件已进入撤回，未继续发布")
	}
	image, err := c.s.readIntrusionStartupImage()
	if err != nil {
		return image, err
	}
	for slot, name := range intrusionStartupSteadyNames {
		path, _, _ := intrusionStartupFileTarget(c.g, name)
		index := -1
		for i, p := range image.Pins {
			if p.Label == path {
				index = i
			}
		}
		if index < 0 {
			return image, errors.New("启动文件完整观察缺固定叶")
		}
		pin := image.Pins[index]
		if steady != nil && slot < position {
			pin.Label = "owned"
			if !intrusionStartupSameOwned(pin, steady.Files[slot].Staged) {
				return image, errors.New("持久启动公开文件不属于原交换inode")
			}
			image.Pins[index] = intrusionRejoinPin{Label: path}
			delete(image.Data, path)
			continue
		}
		if !pin.Exists {
			if publishing && data[name+".receipt.json"] != nil {
				return image, errors.New("启动文件在原发布回执后缺失")
			}
			continue
		}
		var claim intrusionStartupFileClaim
		if decodeIntrusionV2JSON(data[name+".intent.json"], &claim) != nil {
			return image, errors.New("启动目标存在但无原inode意图")
		}
		pin.Label = "owned"
		if !intrusionStartupSameOwned(pin, claim.Inode) {
			return image, errors.New("启动目标inode或内容不属于原发布")
		}
		if raw, ok := data[name+".receipt.json"]; ok {
			var receipt intrusionStartupFileReceipt
			_ = json.Unmarshal(raw, &receipt)
			if pin != receipt.Inode {
				return image, errors.New("启动目标在原回执后改变")
			}
		}
		image.Pins[index] = intrusionRejoinPin{Label: path}
		delete(image.Data, path)
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		trash, e := c.trash(name)
		if e != nil {
			return image, e
		}
		_, pin, e := intrusionStartupReadTarget(trash, c.trashLeaf(name))
		trash.Close()
		if e != nil {
			return image, e
		}
		if pin.Exists {
			if publishing {
				return image, errors.New("启动隔离项已存在，未继续发布")
			}
			var claim intrusionStartupFileClaim
			if decodeIntrusionV2JSON(data[name+".intent.json"], &claim) != nil || !intrusionStartupSameOwned(pin, claim.Inode) {
				return image, errors.New("启动隔离项不是原文件，保留未知内容")
			}
		}
	}
	if !reflect.DeepEqual(image, c.g.Startup.Before) {
		return image, errors.New("启动发布的其他源码、程序或路径改变")
	}
	return image, nil
}

func (c *intrusionStartupFileControl) requireCurrent(ctx context.Context) error {
	if err := c.s.intrusionBackendGuardIdentity(c.lock, c.g, c.guard); err != nil {
		return err
	}
	if _, err := c.projection(); err != nil {
		return err
	}
	return c.s.intrusionStartupPublicationRuntime(ctx, c.g)
}

func (c *intrusionStartupFileControl) Publish(ctx context.Context, name string) error {
	if !c.mayPublish || c.boundary == nil {
		return errors.New("原启动发布已存在或没有当前边界；只观察，未重发")
	}
	if _, err := c.root.Lstat(intrusionStartupDefinitionDirectory); !errors.Is(err, os.ErrNotExist) {
		return errors.New("已有定义加载原记录，未再次发布文件")
	}
	if err := c.s.intrusionBackendGuardIdentity(c.lock, c.g, c.guard); err != nil {
		return err
	}
	if err := c.s.intrusionBackendObserverDispatchWithExecutable(c.g, c.guard, c.executable); err != nil {
		return err
	}
	data, _, err := c.records()
	if err != nil {
		return err
	}
	if _, ok := data["rollback.intent.json"]; ok {
		return errors.New("启动文件已经进入撤回，不能晚到发布")
	}
	if _, ok := data[name+".intent.json"]; ok {
		return errors.New("原文件已有派发意图，不能重放")
	}
	if name == "service-dropin" {
		if _, ok := data["launcher.receipt.json"]; !ok {
			return errors.New("源码未完成发布，未选择启动器")
		}
	}
	path, after, err := intrusionStartupFileTarget(c.g, name)
	if err != nil {
		return err
	}
	if err = c.boundary(ctx); err != nil {
		return err
	}
	parent, err := intrusionBackendProgramParent(filepath.Dir(c.s.systemPath("/" + path)))
	if err != nil {
		return err
	}
	defer parent.Close()
	dir, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, uint32(after.Mode))
	if err != nil {
		return errors.New("启动发布文件系统不支持安全匿名暂存")
	}
	f := os.NewFile(uintptr(fd), "anonymous-owned-startup")
	defer f.Close()
	if err = f.Chmod(os.FileMode(after.Mode)); err != nil {
		return err
	}
	if err = f.Chown(0, 0); err != nil {
		return err
	}
	if _, err = f.Write(after.Data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 0 {
		return errors.New("启动匿名inode已有名称")
	}
	pin := intrusionRejoinPin{Label: "owned", Exists: true, Device: uint64(st.Dev), Inode: st.Ino, Mode: uint32(info.Mode()), UID: st.Uid, GID: st.Gid, Size: info.Size(), Modified: info.ModTime().UnixNano(), Changed: st.Ctim.Nano(), SHA256: hardeningJournalDigest(after.Data)}
	if !intrusionStartupOwnedPin(pin, after) {
		return errors.New("启动匿名inode图像不符")
	}
	claim := intrusionStartupFileClaim{1, name, hardeningJournalDigest(c.spec), pin}
	raw, _ := intrusionBackendGuardEncode(claim)
	if err = intrusionBackendExclusiveWrite(c.root, name+".intent.json", raw); err != nil {
		return err
	}
	if err = c.boundary(ctx); err != nil {
		return err
	}
	if err = c.s.intrusionBackendObserverDispatchWithExecutable(c.g, c.guard, c.executable); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Follow only our still-open numeric descriptor in verified procfs. This
	// is the documented O_TMPFILE publication alternative that does not need
	// CAP_DAC_READ_SEARCH; no caller path or named partial is involved.
	proc, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	var actual, referenced unix.Stat_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC || unix.Fstat(fd, &actual) != nil || unix.Fstatat(proc, strconv.Itoa(fd), &referenced, 0) != nil || actual.Dev != referenced.Dev || actual.Ino != referenced.Ino || actual.Nlink != 0 || actual.Uid != 0 || actual.Gid != 0 || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Mode&07777 != after.Mode || uint64(actual.Dev) != pin.Device || actual.Ino != pin.Inode || actual.Size != pin.Size || actual.Mtim.Nano() != pin.Modified {
		return errors.New("启动匿名inode或本进程proc描述符身份异常")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = unix.Linkat(proc, strconv.Itoa(fd), int(dir.Fd()), filepath.Base(path), unix.AT_SYMLINK_FOLLOW); err != nil {
		return err
	}
	if err = dir.Sync(); err != nil {
		return err
	}
	if err = c.boundary(ctx); err != nil {
		return err
	}
	_, current, err := intrusionStartupReadTarget(parent, filepath.Base(path))
	if err != nil || !intrusionStartupSameOwned(pin, current) {
		return errors.New("启动发布目标与原匿名inode不同")
	}
	receipt := intrusionStartupFileReceipt{1, name, hardeningJournalDigest(raw), current}
	body, _ := intrusionBackendGuardEncode(receipt)
	return intrusionBackendExclusiveWrite(c.root, name+".receipt.json", body)
}

// Explicit recovery under the same EX. It retracts only the claimed inode,
// and NEVER reloads/stops/starts a service, rebuilds bans or closes the guard.
func (c *intrusionStartupFileControl) Retract(ctx context.Context) error {
	return c.retractStartupFileStage(ctx, []string{"service-dropin", "launcher"}, true)
}

// A loaded definition must be restored before its launcher is removed. The
// independent observer uses a drop-in-only stage and then the ordinary final
// stage once the manager no longer references that launcher.
func (c *intrusionStartupFileControl) retractStartupFileStage(ctx context.Context, names []string, finish bool) error {
	if c.boundary == nil {
		return errors.New("启动撤回缺独立当前边界")
	}
	if err := c.s.intrusionBackendGuardIdentity(c.lock, c.g, c.guard); err != nil {
		return err
	}
	data, _, err := c.records()
	if err != nil {
		return err
	}
	if _, ok := data["rollback.receipt.json"]; ok {
		return nil
	}
	if err = c.boundary(ctx); err != nil {
		return err
	}
	digest := intrusionStartupOriginalRecords(data)
	if _, ok := data["rollback.intent.json"]; !ok {
		raw, _ := intrusionBackendGuardEncode(intrusionStartupFilesRollback{1, hardeningJournalDigest(c.spec), digest, "retracting"})
		if err = intrusionBackendExclusiveWrite(c.root, "rollback.intent.json", raw); err != nil {
			return err
		}
	}
	for _, name := range names {
		if err = c.boundary(ctx); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		path, _, _ := intrusionStartupFileTarget(c.g, name)
		parent, err := intrusionBackendProgramParent(filepath.Dir(c.s.systemPath("/" + path)))
		if err != nil {
			return err
		}
		err = func() error {
			defer parent.Close()
			trash, e := c.trash(name)
			if e != nil {
				return e
			}
			defer trash.Close()
			targetDir, e := parent.Open(".")
			if e != nil {
				return e
			}
			defer targetDir.Close()
			trashDir, e := trash.Open(".")
			if e != nil {
				return e
			}
			defer trashDir.Close()
			ti, e := targetDir.Stat()
			qi, qe := trashDir.Stat()
			if e != nil || qe != nil || ti.Sys().(*syscall.Stat_t).Dev != qi.Sys().(*syscall.Stat_t).Dev {
				return errors.New("启动隔离容器不在原目标文件系统")
			}
			_, quarantine, e := intrusionStartupReadTarget(trash, c.trashLeaf(name))
			if e != nil {
				return e
			}
			_, pin, e := intrusionStartupReadTarget(parent, filepath.Base(path))
			if e != nil {
				return e
			}
			var claim intrusionStartupFileClaim
			if !pin.Exists && !quarantine.Exists {
				return nil
			}
			if decodeIntrusionV2JSON(data[name+".intent.json"], &claim) != nil || pin.Exists && !intrusionStartupSameOwned(pin, claim.Inode) || quarantine.Exists && !intrusionStartupSameOwned(quarantine, claim.Inode) || pin.Exists && quarantine.Exists {
				return errors.New("启动撤回目标不是原inode，保留管理员文件")
			}
			if pin.Exists {
				if e = c.boundary(ctx); e != nil {
					return e
				}
				if e = unix.Renameat2(int(targetDir.Fd()), filepath.Base(path), int(trashDir.Fd()), c.trashLeaf(name), unix.RENAME_NOREPLACE); e != nil {
					return e
				}
				if e = targetDir.Sync(); e != nil {
					return e
				}
				if e = trashDir.Sync(); e != nil {
					return e
				}
			}
			_, moved, e := intrusionStartupReadTarget(trash, c.trashLeaf(name))
			if e != nil {
				return e
			}
			if !intrusionStartupSameOwned(moved, claim.Inode) {
				return errors.New("检查后被替换的启动文件已隔离，内容未删除")
			}
			if e = trash.Remove(c.trashLeaf(name)); e != nil {
				return e
			}
			return trashDir.Sync()
		}()
		if err != nil {
			return err
		}
	}
	if err = c.boundary(ctx); err != nil {
		return err
	}
	if !finish {
		return nil
	}
	raw, _ := intrusionBackendGuardEncode(intrusionStartupFilesRollback{1, hardeningJournalDigest(c.spec), digest, "files_retracted_not_service_switch"})
	return intrusionBackendExclusiveWrite(c.root, "rollback.receipt.json", raw)
}
