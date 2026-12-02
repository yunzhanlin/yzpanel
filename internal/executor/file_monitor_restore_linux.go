//go:build linux

package executor

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"local/panel/internal/appcatalog"
	"local/panel/internal/core"
)

// The token changes if the parent, target, or signed baseline observed in the
// preview changes. It contains only metadata, never the backed-up file.
type fileMonitorRestoreWitness struct {
	Device uint64
	Inode  uint64
	Change syscall.Timespec
}

func fileMonitorWitness(info os.FileInfo) fileMonitorRestoreWitness {
	stat := info.Sys().(*syscall.Stat_t)
	return fileMonitorRestoreWitness{Device: uint64(stat.Dev), Inode: stat.Ino, Change: stat.Ctim}
}

func fileMonitorCurrentFile(root *os.File, path string, uid, gid int) (*moduleFile, []byte, fileMonitorRestoreWitness, error) {
	file, err := openModuleRegular(root, path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fileMonitorRestoreWitness{}, nil
	}
	if err != nil {
		return nil, nil, fileMonitorRestoreWitness{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, fileMonitorRestoreWitness{}, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Nlink != 1 || int(stat.Uid) != uid || int(stat.Gid) != gid ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, nil, fileMonitorRestoreWitness{}, errors.New("目标必须是网站账户拥有的普通单链接文件，且没有特殊权限")
	}
	// The signed baseline records bytes and mode only. Replacing an inode
	// with other metadata could silently discard an ACL or security label.
	attributesSize, err := unix.Flistxattr(int(file.Fd()), nil)
	if err != nil && !errors.Is(err, unix.ENOTSUP) {
		return nil, nil, fileMonitorRestoreWitness{}, errors.New("无法核对目标文件的扩展属性")
	}
	if attributesSize > 0 {
		return nil, nil, fileMonitorRestoreWitness{}, errors.New("目标含扩展属性或访问控制列表，签名基线无法安全恢复这些属性")
	}
	body, err := readModuleFileContents(file)
	if err != nil {
		return nil, nil, fileMonitorRestoreWitness{}, err
	}
	now, err := moduleMountInfo(root, path)
	if err != nil || !now.Mode().IsRegular() || fileMonitorWitness(info) != fileMonitorWitness(now) || int64(len(body)) != now.Size() {
		return nil, nil, fileMonitorRestoreWitness{}, errors.New("读取期间目标文件已变化，请重新核对")
	}
	return &moduleFile{SHA: core.Hash(string(body)), Size: int64(len(body)), Mode: uint32(info.Mode().Perm())},
		body, fileMonitorWitness(info), nil
}

func (s *Service) fileMonitorBackupDirectory(site string) (*modulePrivateDirectory, error) {
	d, err := s.moduleRecordDirectory("file-monitor")
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"baselines", site, "blobs"} {
		info, err := d.Root.Lstat(name)
		if err != nil || !moduleRecordInfo(info, true, false) {
			d.Close()
			return nil, errors.New("签名备份的私有目录无法核对")
		}
		child, err := d.Root.OpenRoot(name)
		if err != nil {
			d.Close()
			return nil, err
		}
		opened, err := child.Stat(".")
		if err != nil || !os.SameFile(info, opened) || !moduleRecordInfo(opened, true, false) {
			child.Close()
			d.Close()
			return nil, errors.New("签名备份目录在读取期间变化")
		}
		d.Root = child
		d.roots = append(d.roots, child)
		d.paths = append(d.paths, filepath.Join(d.paths[len(d.paths)-1], name))
	}
	if !d.current() {
		d.Close()
		return nil, errors.New("签名备份目录已变化")
	}
	return d, nil
}

func readFileMonitorBackup(directory *modulePrivateDirectory, meta moduleFile) ([]byte, error) {
	if hash, err := hex.DecodeString(meta.SHA); err != nil || len(hash) != 32 || meta.Size < 0 || meta.Size > 8<<20 || meta.Mode > 0777 {
		return nil, errors.New("备份文件元数据无效")
	}
	blob, err := openRootPathNoLinks(directory.Root, meta.SHA, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	info, err := blob.Stat()
	if err != nil || !moduleRecordInfo(info, false, false) || info.Size() != meta.Size {
		return nil, errors.New("备份长度或类型无法核对")
	}
	body, err := readModuleFileContents(blob)
	if err != nil || int64(len(body)) != meta.Size || core.Hash(string(body)) != meta.SHA {
		return nil, errors.New("备份摘要无法核对")
	}
	return body, nil
}

func retainFileMonitorPrevious(directory *modulePrivateDirectory, meta moduleFile, body []byte) error {
	if _, err := readFileMonitorBackup(directory, meta); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary := ".restore-copy-" + core.Token()
	out, err := directory.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer directory.Remove(temporary)
	if _, err = out.Write(body); err == nil {
		err = out.Sync()
	}
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	if !directory.current() {
		return errors.New("私有备份目录已变化，未恢复文件")
	}
	fd, err := directory.Open(".")
	if err != nil {
		return err
	}
	defer fd.Close()
	if err := unix.Renameat2(int(fd.Fd()), temporary, int(fd.Fd()), meta.SHA, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return fd.Sync()
}

func (s *Service) restoreFileMonitorBaseline(ctx context.Context, in core.FileMonitorRestoreInput, restore, undo, undoSupported bool) (core.FileMonitorRestoreReport, error) {
	out := core.FileMonitorRestoreReport{SiteID: in.SiteID, Path: in.Path, Undo: undo}
	if err := core.ValidateFileMonitorRestoreInput(in, restore); err != nil {
		return out, err
	}
	site, err := s.openFiles(in.SiteID)
	if err != nil {
		return out, err
	}
	defer site.Close()
	root, err := moduleSitePublic(site)
	if err != nil {
		return out, err
	}
	defer root.Close()
	parent, err := moduleMountInfo(root, filepath.Dir(in.Path))
	if err != nil || !parent.IsDir() {
		return out, errors.New("目标的原父目录无法核对，请先检查该目录")
	}
	dir, err := s.fileMonitorBackupDirectory(in.SiteID)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	baseline, err := s.readIntegrityBaseline("file-monitor", in.SiteID)
	if err != nil {
		return out, err
	}
	meta, valid := baseline.Files[in.Path]
	if !valid {
		return out, errors.New("该路径没有签名基线备份")
	}
	current, previous, target, err := fileMonitorCurrentFile(root, in.Path, site.uid, site.gid)
	if err != nil {
		return out, err
	}
	// Other activity in the same directory need not invalidate a file preview.
	parentIdentity := fileMonitorWitness(parent)
	parentIdentity.Change = syscall.Timespec{}
	authority := baseline.Signature
	if undo {
		record, err := s.readFileMonitorCheckpoint(dir, in.SiteID, in.Path)
		if err != nil {
			return out, err
		}
		if record.Baseline != baseline.Signature || record.Parent != parentIdentity ||
			record.Target != target || current == nil || record.After != *current {
			return out, errors.New("上次恢复后文件或基线已变化，无法撤销")
		}
		meta = record.Before
		authority = record.Signature
	}
	backup, err := readFileMonitorBackup(dir, meta)
	if err != nil {
		return out, err
	}
	out.Baseline = core.FileMonitorRestoreFile(meta)
	if current != nil {
		value := core.FileMonitorRestoreFile(*current)
		out.Current = &value
	}
	witness, _ := json.Marshal(struct {
		Site, Path, Signature string
		Undo                  bool
		Parent, Target        fileMonitorRestoreWitness
		Current               *moduleFile
	}{in.SiteID, in.Path, authority, undo, parentIdentity, target, current})
	out.ExpectedSHA = core.Hash(string(witness))
	out.State = "ready"
	if current != nil && *current == meta {
		out.State = "matches"
	}
	if !dir.current() {
		return out, errors.New("签名备份目录已变化，请重新核对")
	}
	if !restore {
		return out, nil
	}
	if out.ExpectedSHA != in.ExpectedSHA {
		return out, errors.New("文件、父目录或签名备份已变化，请重新核对")
	}
	if out.State == "matches" {
		return out, nil
	}
	if current != nil {
		if err := retainFileMonitorPrevious(dir, *current, previous); err != nil {
			return out, err
		}
		out.PreviousSHA = current.SHA
	}
	guard := func(openRoot *os.File, actualParent os.FileInfo) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !dir.current() {
			return errors.New("签名备份目录已变化，请重新核对")
		}
		if !os.SameFile(parent, actualParent) {
			return errors.New("目标目录已变化，请重新核对")
		}
		if current != nil {
			actual, err := moduleMountInfo(openRoot, in.Path)
			if err != nil || fileMonitorWitness(actual) != target {
				return errors.New("目标文件身份已变化，请重新核对")
			}
		}
		return nil
	}
	var staged os.FileInfo
	if err := moduleWriteSiteFileRequest(site, in.Path, backup, os.FileMode(meta.Mode), current, true, guard, &staged); err != nil {
		return out, err
	}
	actual, _, applied, err := fileMonitorCurrentFile(root, in.Path, site.uid, site.gid)
	stagedIdentity := fileMonitorWitness(staged)
	if err != nil || actual == nil || *actual != meta || applied.Device != stagedIdentity.Device || applied.Inode != stagedIdentity.Inode {
		return out, errors.New("写入后的文件无法核对，请重新读取当前状态")
	}
	if undoSupported && !undo && current != nil {
		saved := s.saveFileMonitorCheckpoint(dir, fileMonitorCheckpoint{
			SiteID: in.SiteID, Path: in.Path, Baseline: baseline.Signature, Before: *current,
			After: meta, Parent: parentIdentity, Target: applied,
		}) == nil
		out.UndoSaved = &saved
	}
	out.State = "restored"
	return out, nil
}

func (s *Service) fileMonitorRestoreRoutes(m *http.ServeMux) {
	for _, action := range []string{"restore-preview", "restore-file", "undo-preview", "undo-file"} {
		m.HandleFunc("POST /v1/app-modules/file-monitor/"+action, func(w http.ResponseWriter, r *http.Request) {
			var in core.FileMonitorRestoreInput
			if !readJSON(w, r, &in) {
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			record, err := s.moduleInstalledRecord("file-monitor")
			version, _ := record["version"].(string)
			undo := action == "undo-preview" || action == "undo-file"
			undoSupported := version == appcatalog.FileMonitorUndoVersion
			if err != nil || !appcatalog.FileMonitorRestoreSupported(version) || undo && !undoSupported {
				respond(w, http.StatusConflict, map[string]string{"error": "文件监控签名版本尚未支持此恢复操作"})
				return
			}
			restore := action == "restore-file" || action == "undo-file"
			out, err := s.restoreFileMonitorBaseline(r.Context(), in, restore, undo, undoSupported)
			if err != nil {
				respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			respond(w, http.StatusOK, out)
		})
	}
}
