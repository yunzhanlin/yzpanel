//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type recoveryImportStageJournal struct {
	Format          string                            `json:"format"`
	Status          core.RecoveryImportStage          `json:"status"`
	CipherSHA256    string                            `json:"cipher_sha256"`
	CipherIdentity  recoveryImportIdentity            `json:"cipher_identity"`
	Directory       recoveryWAFDirectory              `json:"directory"`
	StagedDirectory *recoveryWAFDirectory             `json:"staged_directory,omitempty"`
	Workspace       *recoveryWAFDirectory             `json:"workspace,omitempty"`
	ScratchName     string                            `json:"scratch_name,omitempty"`
	Scratch         *recoveryWAFDirectory             `json:"scratch,omitempty"`
	Files           map[string]recoveryImportIdentity `json:"files,omitempty"`
}

func (w *recoveryImportWork) stageLock() (*os.File, error) {
	f, err := openRootPathNoLinks(w.root, "stage.lock", os.O_RDWR|os.O_CREATE|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("invalid stage lock")
	}
	return f, nil
}
func (w *recoveryImportWork) saveStage(j recoveryImportStageJournal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("/proc/self/fd/"+strconv.Itoa(int(w.anchor.Fd())), ".stage-journal-")
	if err != nil {
		return err
	}
	name := filepath.Base(f.Name())
	defer unix.Unlinkat(int(w.anchor.Fd()), name, 0)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = unix.Renameat(int(w.anchor.Fd()), name, int(w.anchor.Fd()), "stage.json"); err != nil {
		return err
	}
	return w.anchor.Sync()
}
func (w *recoveryImportWork) readStage(in recoveryImportJournal) (recoveryImportStageJournal, error) {
	return w.readStageAttempt(in, 0)
}
func (w *recoveryImportWork) readStageAttempt(in recoveryImportJournal, attempt int) (recoveryImportStageJournal, error) {
	var j recoveryImportStageJournal
	f, err := openRootPathNoLinks(w.root, "stage.json", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return j, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() > 2*1024*1024 {
		var st unix.Stat_t
		if attempt < 2 && err == nil && unix.Fstat(int(f.Fd()), &st) == nil && st.Nlink == 0 {
			return w.readStageAttempt(in, attempt+1)
		}
		return j, errors.New("invalid stage receipt")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 2*1024*1024+1))
	if err != nil {
		return j, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-recovery-import-stage-v1" || j.Status.ID != in.Status.ID || in.Completed == nil || j.CipherSHA256 != in.Status.SHA256 || j.CipherIdentity != *in.Completed || j.Directory != w.identity || j.Status.DestinationApplied {
		return j, errors.New("stage source identity changed")
	}
	if !core.ValidRecoveryImportStage(j.Status) {
		return j, errors.New("invalid stage status")
	}
	if (j.Scratch == nil) != (j.ScratchName == "") || j.Scratch != nil && (!strings.HasPrefix(j.ScratchName, ".recovery-stage-") || !core.ValidID(strings.TrimPrefix(j.ScratchName, ".recovery-stage-")) || j.Workspace == nil) {
		return j, errors.New("invalid scratch identity")
	}
	switch j.Status.State {
	case "running", "interrupted", "failed":
		if j.StagedDirectory != nil {
			return j, errors.New("unfinished stage with completion identity")
		}
	case "verified":
		if j.StagedDirectory == nil || len(j.Files) != j.Status.StagedFiles || !core.ValidID(j.Status.CollectionID) || !wafLogDigestValid(j.Status.SnapshotSHA256) || j.Status.StagedFiles != j.Status.Members+j.Status.NativeWAFComponents+2 {
			return j, errors.New("invalid completed stage")
		}
	default:
		return j, errors.New("invalid stage state")
	}
	return j, nil
}
func (s *Service) startRecoveryImportStage(id, password string) (core.RecoveryImportStage, error) {
	var empty core.RecoveryImportStage
	if validateBackupPassphrase(password) != nil {
		return empty, errors.New("invalid passphrase")
	}
	w, err := s.openRecoveryImport(id, false)
	if err != nil {
		return empty, err
	}
	defer func() {
		if w != nil {
			w.close()
		}
	}()
	in, err := w.read()
	if err != nil || in.Status.State != "uploaded" {
		return empty, errors.New("collection not fully uploaded")
	}
	if err = w.checkDirectory(); err != nil {
		return empty, err
	}
	f, err := w.file(in)
	if err != nil {
		return empty, err
	}
	f.Close()
	lock, err := w.stageLock()
	if err != nil {
		return empty, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return empty, errors.New("original authentication task active")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(w.path))
	if err != nil {
		lock.Close()
		return empty, err
	}
	global, err := openRootPathNoLinksRootFile(parent, "authenticate.lock")
	parent.Close()
	if err != nil {
		lock.Close()
		return empty, err
	}
	if err = syscall.Flock(int(global.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		global.Close()
		lock.Close()
		return empty, errors.New("another collection is authenticating")
	}
	keepGlobal := false
	defer func() {
		if !keepGlobal {
			global.Close()
		}
	}()
	j, err := w.readStage(in)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		lock.Close()
		return empty, err
	}
	if err != nil {
		j = recoveryImportStageJournal{Format: "panel-recovery-import-stage-v1", Status: core.RecoveryImportStage{ID: id}, CipherSHA256: in.Status.SHA256, CipherIdentity: *in.Completed, Directory: w.identity}
	}
	if len(j.Files) > 0 {
		actual, e := importStagedFiles(filepath.Join(w.path, "stage-work/staged"))
		if e != nil || len(actual) != len(j.Files) {
			lock.Close()
			return empty, errors.New("original staged files changed")
		}
		for p, identity := range j.Files {
			if actual[p] != identity {
				lock.Close()
				return empty, errors.New("original staged file replaced")
			}
		}
	}
	// A verified result is authenticated again with the supplied password; never
	// return cached success when the password is incorrect.
	j.Status.State, j.Status.Phase, j.Status.Error, j.Status.UpdatedAt = "running", "authenticate", "", core.Now()
	j.StagedDirectory = nil
	if err = w.saveStage(j); err != nil {
		lock.Close()
		return empty, err
	}
	status := j.Status
	w.lock.Close()
	w.lock = nil
	work := w
	w = nil
	keepGlobal = true
	go func() {
		defer work.close()
		defer lock.Close()
		defer global.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		err := work.executeImportStage(ctx, in, &j, password)
		password = ""
		if err != nil {
			j.Status.State, j.Status.Error, j.Status.UpdatedAt = "failed", "认证或暂存未完成，原材料已保留；请核对原密码与文件", core.Now()
			j.StagedDirectory = nil
			_ = work.saveStage(j)
		}
	}()
	return status, nil
}

func openRootPathNoLinksRootFile(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("invalid authentication resource lock")
	}
	return f, nil
}
func (w *recoveryImportWork) executeImportStage(ctx context.Context, in recoveryImportJournal, j *recoveryImportStageJournal, password string) error {
	source := filepath.Join(w.path, "collection.prset.age")
	f, err := w.file(in)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, in.Status.Bytes+1)})
	f.Close()
	if err != nil || n != in.Status.Bytes || hex.EncodeToString(h.Sum(nil)) != in.Status.SHA256 {
		return errors.New("original ciphertext differs")
	}
	report, err := inspectRecoverySetPassword(ctx, source, password)
	if err != nil {
		return err
	}
	if report.CipherSHA256 != in.Status.SHA256 || report.CipherBytes != in.Status.Bytes {
		return errors.New("authenticated source differs")
	}
	j.Status.Phase = "staging"
	j.Status.UpdatedAt = core.Now()
	if err = w.saveStage(*j); err != nil {
		return err
	}
	workspace := filepath.Join(w.path, "stage-work")
	if j.Workspace == nil {
		if err = unix.Mkdirat(int(w.anchor.Fd()), "stage-work", 0700); err != nil {
			return errors.New("unknown stage workspace retained")
		}
		fd, e := unix.Openat(int(w.anchor.Fd()), "stage-work", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		d := os.NewFile(uintptr(fd), "stage-work")
		identity, e := nativeLogDirectoryIdentity(d)
		d.Close()
		if e != nil {
			return e
		}
		j.Workspace = &identity
		if err = w.saveStage(*j); err != nil {
			return err
		}
	}
	workspaceAnchor, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return err
	}
	workspaceIdentity, err := nativeLogDirectoryIdentity(workspaceAnchor)
	workspaceAnchor.Close()
	if err != nil || workspaceIdentity != *j.Workspace {
		return errors.New("stage workspace replaced")
	}
	output := filepath.Join(workspace, "staged")
	var staged RecoverySetStageReport
	if _, e := os.Lstat(output); e == nil {
		staged, err = verifyExistingRecoveryStage(ctx, source, password, output)
	} else if errors.Is(e, os.ErrNotExist) {
		if j.Scratch != nil {
			scratch := filepath.Join(workspace, j.ScratchName)
			d, e := openPrivateBackupRoot(scratch)
			if e != nil {
				return errors.New("original scratch absent or invalid; retained")
			}
			id, e := nativeLogDirectoryIdentity(d)
			d.Close()
			if e != nil || id != *j.Scratch {
				return errors.New("original scratch replaced")
			}
			staged, err = resumeRecoveryStage(ctx, source, password, scratch)
			if err != nil {
				return errors.New("interrupted scratch cannot be authenticated; original materials retained")
			}
			parent, e := openPrivateBackupRoot(workspace)
			if e != nil {
				return e
			}
			e = unix.Renameat2(int(parent.Fd()), j.ScratchName, int(parent.Fd()), "staged", unix.RENAME_NOREPLACE)
			if e == nil {
				e = parent.Sync()
			}
			parent.Close()
			if e != nil {
				return e
			}
			staged.StagingDirectory = output
		} else {
			staged, err = stageRecoverySetPasswordCheckpoint(ctx, source, password, output, func(name string, id recoveryWAFDirectory) error {
				if strings.HasPrefix(name, "before_publish:") {
					return nil
				}
				j.ScratchName = name
				j.Scratch = &id
				return w.saveStage(*j)
			})
		}
	} else {
		err = e
	}
	if err != nil {
		return err
	}
	if staged.CipherSHA256 != in.Status.SHA256 || staged.CipherBytes != in.Status.Bytes || !staged.StagingPublished || staged.RestoreDestinationWritten || staged.WholeMachineRestored {
		return errors.New("staged collection differs")
	}
	anchor, err := openPrivateBackupRoot(output)
	if err != nil {
		return err
	}
	identity, err := nativeLogDirectoryIdentity(anchor)
	anchor.Close()
	if err != nil {
		return err
	}
	j.StagedDirectory = &identity
	j.Files, err = importStagedFiles(output)
	if err != nil {
		return err
	}
	j.Scratch, j.ScratchName = nil, ""
	j.Status = core.RecoveryImportStage{ID: in.Status.ID, State: "verified", Phase: "complete", CollectionID: staged.ID, SnapshotSHA256: staged.SnapshotSHA256, Schema: staged.Schema, Architecture: staged.Architecture, Members: staged.Members, NativeWAFComponents: staged.NativeWAFComponents, StagedFiles: staged.StagedFiles, UpdatedAt: core.Now()}
	return w.saveStage(*j)
}
func (s *Service) importStageStatus(id string) (core.RecoveryImportStage, error) {
	w, err := s.openRecoveryImportLock(id, false, false)
	if err != nil {
		return core.RecoveryImportStage{}, err
	}
	defer w.close()
	in, err := w.read()
	if err != nil {
		return core.RecoveryImportStage{}, err
	}
	j, err := w.readStage(in)
	if err != nil {
		return j.Status, err
	}
	lock, err := w.stageLock()
	if err != nil {
		return j.Status, err
	}
	defer lock.Close()
	locked := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
	if !locked {
		v := j.Status
		v.State, v.Phase = "running", "staging"
		v.Error = ""
		return v, nil
	}
	if locked {
		j, err = w.readStage(in)
		if err != nil {
			return j.Status, err
		}
		if err = w.checkDirectory(); err != nil {
			return j.Status, err
		}
	}
	if j.Status.State == "running" && locked {
		j.Status.State, j.Status.Error, j.Status.UpdatedAt = "interrupted", "执行服务曾中断，请按原编号重新输入恢复密码", core.Now()
		if err = w.saveStage(j); err != nil {
			return j.Status, err
		}
	}
	if j.Status.State == "verified" {
		dir, err := openPrivateBackupRoot(filepath.Join(w.path, "stage-work", "staged"))
		if err != nil {
			return j.Status, err
		}
		id, err := nativeLogDirectoryIdentity(dir)
		dir.Close()
		if err != nil || id != *j.StagedDirectory {
			return j.Status, errors.New("staged directory replaced")
		}
		actual, e := importStagedFiles(filepath.Join(w.path, "stage-work/staged"))
		if e != nil || len(actual) != len(j.Files) {
			return j.Status, errors.New("staged files changed")
		}
		for p, identity := range j.Files {
			if actual[p] != identity {
				return j.Status, errors.New("staged file identity changed")
			}
		}
	}
	return j.Status, nil
}

func importStagedFiles(path string) (map[string]recoveryImportIdentity, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files := map[string]recoveryImportIdentity{}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if d.IsDir() {
			if privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
				return errors.New("unsafe staged directory")
			}
			return nil
		}
		if privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || len(files) > 1004 {
			return errors.New("unsafe staged file")
		}
		f, e := openRootPathNoLinks(root, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &st)
		f.Close()
		if e != nil {
			return e
		}
		files[name] = importIdentity(st)
		return nil
	})
	return files, err
}

func (w *recoveryImportWork) checkDirectoryUnlessStaging() error {
	v, e := openRootPathNoLinks(w.root, "verify.lock", os.O_RDWR|unix.O_NONBLOCK, 0)
	if e == nil {
		defer v.Close()
		info, e := v.Stat()
		if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
			return errors.New("invalid verification lock")
		}
		if e = syscall.Flock(int(v.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(e, syscall.EWOULDBLOCK) {
			return nil
		}
		if e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, err := openRootPathNoLinks(w.root, "stage.lock", os.O_RDWR|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return w.checkDirectory()
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		return errors.New("invalid stage lock")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	}
	if err != nil {
		return err
	}
	return w.checkDirectory()
}
func (s *Service) recoveryImportStageStart(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "unexpected query"})
		return
	}
	var in struct {
		Passphrase string `json:"passphrase"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	v, err := s.startRecoveryImportStage(r.PathValue("id"), in.Passphrase)
	in.Passphrase = ""
	if err != nil {
		respond(w, 409, map[string]string{"error": "原认证任务不可启动，请核对同一编号"})
		return
	}
	respond(w, 202, v)
}
func (s *Service) recoveryImportStageStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "unexpected query"})
		return
	}
	v, err := s.importStageStatus(r.PathValue("id"))
	if err != nil {
		respond(w, 409, map[string]string{"error": "原认证任务回执不可核对"})
		return
	}
	respond(w, 200, v)
}
