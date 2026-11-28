//go:build linux

package executor

import (
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const sshLocalStageBase = ".panel-ssh-staging"

type sshLocalStageIdentity struct {
	Parent string `json:"parent"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

func sshAllChangeFiles(r sshChangeReceipt) []sshChangeFile {
	files := slices.Clone(r.Files)
	if r.Protection != nil {
		files = append(files, r.Protection.Files...)
	}
	return files
}

func sshLocalStagePath(parent, id string) string { return filepath.Join(parent, sshLocalStageBase, id) }

func validateSSHLocalStages(r sshChangeReceipt) error {
	if r.Format == 1 {
		if len(r.LocalStages) != 0 {
			return errors.New("legacy SSH record cannot name local stages")
		}
		return nil
	}
	if r.Format != 2 || r.Phase == "prepared" || len(r.LocalStages) == 0 || len(r.LocalStages) > sshconfig.MaxFiles+2 {
		return errors.New("invalid local SSH stage format")
	}
	parents := map[string]bool{}
	for _, f := range sshAllChangeFiles(r) {
		parents[filepath.Dir(f.Before.Name)] = true
	}
	if len(parents) != len(r.LocalStages) {
		return errors.New("SSH local stage set differs from targets")
	}
	for _, dir := range r.LocalStages {
		if !parents[dir.Parent] || dir.Inode == 0 || dir.Mode != unix.S_IFDIR|0700 || dir.UID != 0 || dir.GID != 0 {
			return errors.New("SSH local stage identity or target binding differs")
		}
		delete(parents, dir.Parent)
	}
	return nil
}

func sshSameMount(a, b int) error {
	var x, y unix.Statx_t
	if unix.Statx(a, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &x) != nil || unix.Statx(b, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &y) != nil || x.Mask&unix.STATX_MNT_ID == 0 || y.Mask&unix.STATX_MNT_ID == 0 || x.Mnt_id != y.Mnt_id {
		return errors.New("SSH 暂存与目标不在同一受限挂载，拒绝跨挂载替换")
	}
	return nil
}

func sshLocalDirIdentity(fd int, parent string) (sshLocalStageIdentity, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != 0 || st.Gid != 0 {
		return sshLocalStageIdentity{}, errors.New("SSH 同挂载暂存目录不可信")
	}
	return sshLocalStageIdentity{parent, uint64(st.Dev), st.Ino, st.Mode, st.Uid, st.Gid}, nil
}

// The long-lived executor prepares only the central snapshot. Only the fixed
// short host helper has write access to these reviewed configuration parents.
func (s *Service) createSSHLocalStage(parent, id string) (*os.Root, sshLocalStageIdentity, error) {
	var none sshLocalStageIdentity
	if !core.ValidID(id) || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || slices.Contains(strings.Split(parent, "/"), sshLocalStageBase) || !(parent == "/etc/ssh" || strings.HasPrefix(parent, "/etc/ssh/") || parent == "/etc/panel" || parent == "/etc/fail2ban/jail.d") {
		return nil, none, errors.New("SSH Include 或防护文件不在已审核的可写目录")
	}
	fd, err := openSSHTrusted(s.Config.SystemRoot, parent, true)
	if err != nil {
		return nil, none, err
	}
	defer unix.Close(fd)
	if err = unix.Mkdirat(fd, sshLocalStageBase, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, none, err
	}
	base, err := unix.Openat(fd, sshLocalStageBase, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, none, err
	}
	defer unix.Close(base)
	if _, err = sshLocalDirIdentity(base, parent); err != nil {
		return nil, none, err
	}
	if err = unix.Fsync(fd); err != nil {
		return nil, none, err
	}
	// A directory left by a writer killed before journal publication is evidence,
	// never adopted. At that boundary the live files still have their old inodes.
	if err = unix.Mkdirat(base, id, 0700); err != nil {
		return nil, none, fmt.Errorf("SSH 本地暂存已存在或无法建立，保留原请求: %w", err)
	}
	if err = unix.Fsync(base); err != nil {
		return nil, none, err
	}
	path := sshLocalStagePath(parent, id)
	child, err := openSSHTrusted(s.Config.SystemRoot, path, true)
	if err != nil {
		return nil, none, err
	}
	identity, err := sshLocalDirIdentity(child, parent)
	if err == nil {
		err = sshSameMount(fd, child)
	}
	unix.Close(child)
	if err != nil {
		return nil, none, err
	}
	r, err := os.OpenRoot(s.systemPath(path))
	return r, identity, err
}

func (t *sshChangeTransaction) localSSHStage(file string) (*os.Root, error) {
	parent := filepath.Dir(file)
	for _, want := range t.receipt.LocalStages {
		if want.Parent != parent {
			continue
		}
		if err := archivePrivateDirectory(t.s.systemPath(filepath.Join(parent, sshLocalStageBase))); err != nil {
			return nil, err
		}
		path := sshLocalStagePath(parent, t.receipt.ID)
		fd, err := openSSHTrusted(t.s.Config.SystemRoot, path, true)
		if err != nil {
			return nil, err
		}
		got, err := sshLocalDirIdentity(fd, parent)
		unix.Close(fd)
		if err != nil || got != want {
			return nil, errors.New("SSH 同挂载暂存目录被替换，保留现场")
		}
		r, err := os.OpenRoot(t.s.systemPath(path))
		if err != nil {
			return nil, err
		}
		d, err := r.Open(".")
		if err != nil {
			r.Close()
			return nil, err
		}
		wanted := map[string]bool{}
		for i, f := range sshAllChangeFiles(t.receipt) {
			if filepath.Dir(f.Before.Name) == parent {
				wanted[sshStageName(i, false)] = true
				wanted[sshStageName(i, true)] = true
			}
		}
		entries, e := d.ReadDir(len(wanted) + 1)
		d.Close()
		if e != nil && !errors.Is(e, io.EOF) || len(entries) != len(wanted) {
			r.Close()
			return nil, errors.New("SSH 同挂载暂存文件集合不完整")
		}
		for _, entry := range entries {
			if !wanted[entry.Name()] || !entry.Type().IsRegular() {
				r.Close()
				return nil, errors.New("SSH 暂存存在未知文件，保留现场")
			}
		}
		return r, nil
	}
	return nil, errors.New("SSH 暂存没有绑定目标目录")
}

// Publish all new identities in one durable format-2 record before a live
// exchange. A crash before that publication leaves format 1 with every live
// file unchanged; its original recovery can close it without adopting copies.
func (t *sshChangeTransaction) materializeSSHLocalStages() (err error) {
	if t.receipt.Format == 2 {
		return validateSSHLocalStages(t.receipt)
	}
	if t.receipt.Format != 1 || t.receipt.Phase != "applying" {
		return errors.New("SSH 暂存交接阶段无效")
	}
	all := sshAllChangeFiles(t.receipt)
	for _, file := range all {
		actual, e := t.image(file.Before.Name)
		if e != nil || !sameSSHChangeFile(actual, file.Before) {
			return errors.New("SSH 本地暂存前已有活动文件变化，保留原集合")
		}
	}
	staged := t.receipt
	staged.Files = slices.Clone(staged.Files)
	if staged.Protection != nil {
		copy := *staged.Protection
		copy.Files = slices.Clone(copy.Files)
		staged.Protection = &copy
	}
	roots := map[string]*os.Root{}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
	}()
	for i, file := range all {
		parent := filepath.Dir(file.Before.Name)
		local := roots[parent]
		if local == nil {
			var identity sshLocalStageIdentity
			local, identity, err = t.s.createSSHLocalStage(parent, t.receipt.ID)
			if err != nil {
				return err
			}
			roots[parent] = local
			staged.LocalStages = append(staged.LocalStages, identity)
		}
		images := []sshconfig.File{file.Pending, file.Final}
		for j, image := range images {
			slot := filepath.Join("/etc/panel/ssh-config-staging", t.receipt.ID, sshStageName(i, j == 1))
			actual, e := t.image(slot)
			actual.Name = file.Before.Name
			if e != nil || !sameSSHChangeFile(actual, image) {
				return errors.New("SSH 中央准备快照发生变化，拒绝交接")
			}
			images[j], err = t.s.stageSSHFile(local, i, j == 1, file.Before, image.Data)
			if err != nil {
				return err
			}
		}
		file.Pending, file.Final = images[0], images[1]
		if i < len(staged.Files) {
			staged.Files[i] = file
		} else {
			staged.Protection.Files[i-len(staged.Files)] = file
		}
		// Both the directory and the actual existing file must share this mount;
		// separately bind-mounted target files cannot be atomically exchanged.
		d, e := local.Open(".")
		if e != nil {
			return e
		}
		fd, e := openSSHTrusted(t.s.Config.SystemRoot, file.Before.Name, false)
		if e == nil {
			e = sshSameMount(int(d.Fd()), fd)
			unix.Close(fd)
		}
		d.Close()
		if e != nil {
			return e
		}
	}
	staged.Format = 2
	old := t.receipt
	t.receipt = staged
	if err = t.save("applying"); err != nil {
		t.receipt = old
		return err
	}
	return nil
}
