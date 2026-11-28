//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Logical archive names, never live /etc or StateDir restore destinations.
const systemIntrusionHistoryPrefix = "etc/panel/recovery-history/intrusion/"
const systemIntrusionHistoryScope = "inert-source-machine-history-not-native-authority"
const systemIntrusionHistoryPinMax = 4096

type systemIntrusionHistory struct {
	Format        string                        `json:"format"`
	Scope         string                        `json:"scope"`
	CaptureBootID string                        `json:"capture_boot_id"`
	Pins          map[string]intrusionRejoinPin `json:"pins"`
}
type systemIntrusionHistorySnapshot struct {
	History *systemIntrusionHistory
	Sources []systemSource
}

// Format-1 roots are frozen. Extending the producer/reader scope requires a
// new explicit history version; a future live directory must not invalidate
// an already authenticated old archive by changing a shared global slice.
func systemIntrusionHistoryRoots() []string {
	roots := []string{
		"security/intrusion.pending.json", "security/intrusion-configuration.lock",
		"security/intrusion-transactions", "security/intrusion-backend-plans",
		"security/intrusion-backend-operations", "security/intrusion-backend-ticket-actions",
		"security/intrusion-backend-recovery", "security/intrusion-legacy-rejoin",
		"security/intrusion-legacy-current", "security/intrusion-backend-terminals",
		"security/intrusion-startup-archives", "security/intrusion-startup-retired",
		"security/intrusion-startup-terminals", "security/intrusion-startup-closures",
		"security/intrusion-startup-files", "security/intrusion-startup-current",
		"security/intrusion-startup-protection", "state/intrusion-migration-factory",
		"state/intrusion-factory-retired", "state/intrusion-migration-workers",
	}
	sort.Strings(roots)
	return roots
}

func systemIntrusionHistoryRootFile(key string) bool {
	return key == "security/intrusion.pending.json" || key == "security/intrusion-configuration.lock"
}
func systemIntrusionHistoryRootKey(key string) string {
	if systemIntrusionHistoryRootFile(key) {
		return key
	}
	return key + "/"
}

func systemIntrusionHistoryKey(key string) bool {
	if key == "" || len(key) > 1024 || strings.ContainsAny(key, "\\\x00\r\n") {
		return false
	}
	clean := strings.TrimSuffix(key, "/")
	if path.Clean(clean) != clean {
		return false
	}
	for _, r := range systemIntrusionHistoryRoots() {
		if clean == r || strings.HasPrefix(clean, r+"/") {
			return true
		}
	}
	return false
}

func openSystemIntrusionHistoryNode(r *os.Root, n string) (*os.File, error) {
	f, e := r.Open(".")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fd, e := unix.Openat2(int(f.Fd()), n, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), n), nil
}

func (s *Service) systemIntrusionHistoryParent(ctx context.Context, base string) (*os.Root, *intrusionUpgradeReader, error) {
	boundary := filepath.Clean(s.Config.SystemRoot)
	if boundary != "/" && !strings.HasPrefix(base, boundary+"/") {
		boundary = filepath.Clean(s.Config.StateDir)
	}
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || !filepath.IsAbs(boundary) || (base != boundary && !strings.HasPrefix(base, strings.TrimSuffix(boundary, "/")+"/")) {
		return nil, nil, errors.New("历史源目录不在固定可信范围")
	}
	r, e := os.OpenRoot(boundary)
	if e != nil {
		return nil, nil, e
	}
	reader := &intrusionUpgradeReader{ctx: ctx, root: boundary}
	info, e := r.Stat(".")
	if e != nil || !intrusionAdmissionDirectory(info) {
		r.Close()
		return nil, nil, errors.New("历史源祖先不可信")
	}
	reader.snapshots = append(reader.snapshots, intrusionUpgradeSnapshot{path: boundary, info: info})
	rel, e := filepath.Rel(boundary, base)
	if e != nil {
		r.Close()
		return nil, nil, e
	}
	current := boundary
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			current = filepath.Join(current, part)
			info, e = r.Lstat(part)
			if errors.Is(e, os.ErrNotExist) {
				reader.snapshots = append(reader.snapshots, intrusionUpgradeSnapshot{path: current})
				r.Close()
				return nil, reader, reader.unchanged()
			}
			if e != nil || !intrusionAdmissionDirectory(info) {
				r.Close()
				return nil, nil, errors.New("历史源父目录不是可信普通目录")
			}
			next, e := r.OpenRoot(part)
			if e != nil {
				r.Close()
				return nil, nil, e
			}
			opened, e := next.Stat(".")
			if e != nil || !intrusionUpgradeSame(info, opened) {
				next.Close()
				r.Close()
				return nil, nil, errors.New("历史源父目录在打开时改变")
			}
			reader.snapshots = append(reader.snapshots, intrusionUpgradeSnapshot{path: current, info: info})
			r.Close()
			r = next
		}
	}
	if e = reader.unchanged(); e != nil {
		r.Close()
		return nil, nil, e
	}
	return r, reader, nil
}

// No mutation or native/manager command. Unknown JSON is preserved as inert
// bytes, never repaired or called a closed operation. Special files, links,
// child mounts and unsafe ownership/modes are rejected before content reads.
func (s *Service) captureSystemIntrusionHistory(ctx context.Context) (out systemIntrusionHistorySnapshot, err error) {
	boot, err := s.intrusionJournalBoot()
	if err != nil {
		return out, err
	}
	h := &systemIntrusionHistory{Format: "panel-intrusion-history-v1", Scope: systemIntrusionHistoryScope, CaptureBootID: boot, Pins: map[string]intrusionRejoinPin{}}
	parents := map[string]*os.Root{}
	checks := []*intrusionUpgradeReader{}
	defer func() {
		for _, r := range parents {
			if r != nil {
				r.Close()
			}
		}
	}()
	for _, v := range []struct{ key, base string }{{"security", s.Config.SecurityDir}, {"state", s.Config.StateDir}} {
		r, check, e := s.systemIntrusionHistoryParent(ctx, v.base)
		if e != nil {
			return out, e
		}
		parents[v.key] = r
		checks = append(checks, check)
	}
	var total int64
	var walk func(*os.Root, string, string, string, int) error
	walk = func(parent *os.Root, n, key, source string, depth int) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if depth > 10 || len(h.Pins) >= systemIntrusionHistoryPinMax {
			return errors.New("防入侵历史目录数量或深度超限")
		}
		f, e := openSystemIntrusionHistoryNode(parent, n)
		if errors.Is(e, os.ErrNotExist) && depth == 0 {
			label := systemIntrusionHistoryRootKey(key)
			h.Pins[label] = intrusionRejoinPin{Label: label}
			return nil
		}
		if e != nil {
			return e
		}
		defer f.Close()
		before, e := f.Stat()
		if e != nil {
			return e
		}
		st, ok := before.Sys().(*syscall.Stat_t)
		if depth == 0 && before.IsDir() == systemIntrusionHistoryRootFile(key) {
			return errors.New("历史原范围的文件或目录类型改变")
		}
		if !ok || st.Uid != 0 || st.Gid != 0 || before.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Mode().Perm()&0077 != 0 || before.Mode().Perm()&0400 == 0 {
			return errors.New("防入侵历史对象属主或私有权限不可信")
		}
		label := key
		if before.IsDir() {
			label += "/"
		} else if !before.Mode().IsRegular() || st.Nlink != 1 {
			return errors.New("防入侵历史拒绝链接或特殊文件")
		}
		pin := intrusionRejoinPin{Label: label, Exists: true, Mode: uint32(before.Mode()), UID: st.Uid, GID: st.Gid, Device: uint64(st.Dev), Inode: st.Ino, Size: before.Size(), Modified: before.ModTime().UnixNano(), Changed: st.Ctim.Nano()}
		if before.IsDir() {
			if before.Mode().Perm() != 0700 {
				return errors.New("防入侵历史目录必须私有")
			}
			h.Pins[label] = pin
			r, e := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
			if e != nil {
				return e
			}
			defer r.Close()
			names, e := f.Readdirnames(129)
			if e != nil && !errors.Is(e, io.EOF) || len(names) > 128 {
				return errors.New("防入侵历史单目录超限")
			}
			sort.Strings(names)
			for _, child := range names {
				if !systemIntrusionHistoryKey(key + "/" + child) {
					return errors.New("防入侵历史名称超出归档范围")
				}
				if e = walk(r, child, key+"/"+child, filepath.Join(source, child), depth+1); e != nil {
					return e
				}
			}
		} else {
			if pin.Size < 0 || pin.Size > 64<<20 || total > systemRestorePlainMax-pin.Size {
				return errors.New("防入侵历史大小超过备份上限")
			}
			digest := sha256.New()
			n, e := io.Copy(digest, io.LimitReader(f, pin.Size+1))
			if e != nil || n != pin.Size {
				return errors.New("防入侵历史读取不完整")
			}
			pin.SHA256 = hex.EncodeToString(digest.Sum(nil))
			h.Pins[label] = pin
			total += pin.Size
			out.Sources = append(out.Sources, systemSource{systemIntrusionHistoryPrefix + key, source})
		}
		after, e := f.Stat()
		if e != nil || !intrusionCleanupRecordSame(before, after) {
			return errors.New("防入侵历史读取期间原对象改变")
		}
		named, e := openSystemIntrusionHistoryNode(parent, n)
		if e != nil {
			return e
		}
		info, e := named.Stat()
		named.Close()
		if e != nil || !intrusionCleanupRecordSame(before, info) {
			return errors.New("防入侵历史命名对象被替换")
		}
		return ctx.Err()
	}
	for _, name := range systemIntrusionHistoryRoots() {
		kind, leaf, _ := strings.Cut(name, "/")
		r := parents[kind]
		if r == nil {
			label := systemIntrusionHistoryRootKey(name)
			h.Pins[label] = intrusionRejoinPin{Label: label}
			continue
		}
		base := s.Config.SecurityDir
		if kind == "state" {
			base = s.Config.StateDir
		}
		if err = walk(r, leaf, name, filepath.Join(base, leaf), 0); err != nil {
			return out, err
		}
	}
	actual, err := s.intrusionJournalBoot()
	if err != nil || actual != boot {
		return out, errors.New("防入侵历史捕获期间实际启动身份改变")
	}
	for _, check := range checks {
		if err = check.unchanged(); err != nil {
			return out, err
		}
	}
	for _, p := range h.Pins {
		if p.Exists {
			out.History = h
			break
		}
	}
	sort.Slice(out.Sources, func(i, j int) bool { return out.Sources[i].archive < out.Sources[j].archive })
	return out, ctx.Err()
}

// Replace live security-history archive names with inert aliases; keep source
// paths exact. Existing user files in the reserved alias namespace conflict.
func appendSystemIntrusionHistorySources(sources []systemSource, h systemIntrusionHistorySnapshot) ([]systemSource, error) {
	out := make([]systemSource, 0, len(sources)+len(h.Sources))
	for _, v := range sources {
		if strings.HasPrefix(v.archive, systemIntrusionHistoryPrefix) {
			return nil, errors.New("历史专用归档名称与现有配置冲突，未覆盖")
		}
		retained := false
		for _, r := range systemIntrusionHistoryRoots() {
			prefix := "etc/panel/security-apps/" + strings.TrimPrefix(r, "security/")
			if strings.HasPrefix(r, "security/") && (v.archive == prefix || strings.HasPrefix(v.archive, prefix+"/")) {
				retained = true
				break
			}
		}
		if retained {
			matched := false
			for _, saved := range h.Sources {
				if saved.path == v.path {
					matched = true
					break
				}
			}
			if !matched {
				return nil, errors.New("防入侵历史在原目录扫描后缺失，未省略原文件")
			}
		} else {
			out = append(out, v)
		}
	}
	out = append(out, h.Sources...)
	if e := validateSystemSourcePaths(out); e != nil {
		return nil, e
	}
	return out, nil
}

// A source-machine manifest is provenance, not permission to replay its old
// boot, inode, scripts or native handles on this machine.
func validateSystemIntrusionHistory(h *systemIntrusionHistory, files map[string][]byte, modes map[string]uint32) error {
	aliases := map[string]bool{}
	for n := range files {
		if strings.HasPrefix(n, systemIntrusionHistoryPrefix) {
			aliases[n] = true
		}
	}
	if h == nil {
		if len(aliases) > 0 {
			return errors.New("历史文件缺完整来源清单")
		}
		return nil
	}
	if h.Format != "panel-intrusion-history-v1" || h.Scope != systemIntrusionHistoryScope || !hardeningBootID.MatchString(h.CaptureBootID) || len(h.Pins) == 0 || len(h.Pins) > systemIntrusionHistoryPinMax {
		return errors.New("防入侵历史来源清单无效")
	}
	for _, r := range systemIntrusionHistoryRoots() {
		if _, ok := h.Pins[systemIntrusionHistoryRootKey(r)]; !ok {
			return errors.New("防入侵历史缺原范围的存在或缺失记录")
		}
	}
	present := false
	for key, p := range h.Pins {
		if !systemIntrusionHistoryKey(key) || p.Label != key {
			return errors.New("历史来源路径不规范")
		}
		isDir := strings.HasSuffix(key, "/")
		root := slices.Contains(systemIntrusionHistoryRoots(), strings.TrimSuffix(key, "/"))
		if root && key != systemIntrusionHistoryRootKey(strings.TrimSuffix(key, "/")) {
			return errors.New("历史根对象的规范类型不同")
		}
		if !p.Exists {
			if !root || p != (intrusionRejoinPin{Label: key}) {
				return errors.New("历史缺失记录含伪造身份")
			}
			continue
		}
		present = true
		if p.UID != 0 || p.GID != 0 || p.Device == 0 || p.Inode == 0 || p.Modified <= 0 || p.Changed <= 0 || p.Size < 0 {
			return errors.New("历史来源身份不完整")
		}
		if !root {
			parent := path.Dir(strings.TrimSuffix(key, "/")) + "/"
			v, ok := h.Pins[parent]
			if !ok || !v.Exists || v.Mode != uint32(os.ModeDir|0700) {
				return errors.New("历史来源缺原父目录")
			}
		}
		if isDir {
			if p.Mode != uint32(os.ModeDir|0700) || p.SHA256 != "" {
				return errors.New("历史目录元数据无效")
			}
			continue
		}
		if root && !systemIntrusionHistoryRootFile(key) || p.Mode != 0400 && p.Mode != 0500 && p.Mode != 0600 && p.Mode != 0700 {
			return errors.New("历史文件私有模式无效")
		}
		n := systemIntrusionHistoryPrefix + key
		b, ok := files[n]
		if !ok || !aliases[n] || int64(len(b)) != p.Size || p.Size > 64<<20 || hardeningJournalDigest(b) != p.SHA256 || modes[n] != p.Mode {
			return errors.New("历史清单与归档字节或模式不一致")
		}
		delete(aliases, n)
	}
	if !present || len(aliases) != 0 {
		return errors.New("历史归档含未登记文件或空来源声明")
	}
	return nil
}

func sameSystemIntrusionHistory(a, b systemIntrusionHistorySnapshot) bool {
	return reflect.DeepEqual(a.History, b.History) && reflect.DeepEqual(a.Sources, b.Sources)
}
