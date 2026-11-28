//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type recoveryImportPrecheckJournal struct {
	Format          string                            `json:"format"`
	Status          core.RecoveryImportPrecheck       `json:"status"`
	CipherSHA256    string                            `json:"cipher_sha256"`
	CipherIdentity  recoveryImportIdentity            `json:"cipher_identity"`
	Directory       recoveryWAFDirectory              `json:"directory"`
	StagedDirectory recoveryWAFDirectory              `json:"staged_directory"`
	Files           map[string]recoveryImportIdentity `json:"files"`
}

func (w *recoveryImportWork) savePrecheck(j recoveryImportPrecheckJournal) error {
	raw, e := json.Marshal(j)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp("/proc/self/fd/"+strconv.Itoa(int(w.anchor.Fd())), ".precheck-journal-")
	if e != nil {
		return e
	}
	name := filepath.Base(f.Name())
	defer unix.Unlinkat(int(w.anchor.Fd()), name, 0)
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = unix.Renameat(int(w.anchor.Fd()), name, int(w.anchor.Fd()), "precheck.json"); e != nil {
		return e
	}
	return w.anchor.Sync()
}
func (w *recoveryImportWork) readPrecheck(in recoveryImportJournal) (recoveryImportPrecheckJournal, error) {
	var j recoveryImportPrecheckJournal
	f, e := openRootPathNoLinks(w.root, "precheck.json", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return j, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() > 2*1024*1024 {
		return j, errors.New("invalid precheck receipt")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 2*1024*1024+1))
	if e != nil {
		return j, e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-recovery-import-precheck-v1" || !core.ValidRecoveryImportPrecheck(j.Status) || in.Completed == nil || j.Status.ID != in.Status.ID || j.CipherSHA256 != in.Status.SHA256 || j.CipherIdentity != *in.Completed || j.Directory != w.identity || len(j.Files) < 2 || len(j.Files) > 1004 {
		return j, errors.New("precheck source identity differs")
	}
	return j, nil
}
func (w *recoveryImportWork) validatePrecheckSource(j recoveryImportPrecheckJournal) error {
	p := filepath.Join(w.path, "stage-work/staged")
	d, e := openPrivateBackupRoot(p)
	if e != nil {
		return e
	}
	actual, e := nativeLogDirectoryIdentity(d)
	d.Close()
	if e != nil || actual != j.StagedDirectory {
		return errors.New("precheck staged directory replaced")
	}
	files, e := importStagedFiles(p)
	if e != nil || len(files) != len(j.Files) {
		return errors.New("precheck files changed")
	}
	for n, v := range j.Files {
		if files[n] != v {
			return errors.New("precheck original file changed")
		}
	}
	return nil
}
func (s *Service) startRecoveryImportPrecheck(id, password string) (core.RecoveryImportPrecheck, error) {
	var empty core.RecoveryImportPrecheck
	if validateBackupPassphrase(password) != nil {
		return empty, errors.New("invalid password")
	}
	w, e := s.openRecoveryImport(id, false)
	if e != nil {
		return empty, e
	}
	defer func() {
		if w != nil {
			w.close()
		}
	}()
	in, e := w.read()
	if e != nil || in.Status.State != "uploaded" {
		return empty, errors.New("original import incomplete")
	}
	f, e := w.file(in)
	if e != nil {
		return empty, e
	}
	f.Close()
	lock, e := w.stageLock()
	if e != nil {
		return empty, e
	}
	keep := false
	defer func() {
		if !keep {
			lock.Close()
		}
	}()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, errors.New("original task active")
	}
	if e = w.checkDirectory(); e != nil {
		return empty, e
	}
	stage, e := w.readStage(in)
	if e != nil || stage.Status.State != "verified" || stage.StagedDirectory == nil {
		return empty, errors.New("original stage not verified")
	}
	j := recoveryImportPrecheckJournal{Format: "panel-recovery-import-precheck-v1", Status: core.RecoveryImportPrecheck{ID: id, State: "running", UpdatedAt: core.Now()}, CipherSHA256: in.Status.SHA256, CipherIdentity: *in.Completed, Directory: w.identity, StagedDirectory: *stage.StagedDirectory, Files: stage.Files}
	if e = w.validatePrecheckSource(j); e != nil {
		return empty, e
	}
	prior, e := w.readPrecheck(in)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return empty, e
	}
	if e == nil {
		if e = w.validatePrecheckSource(prior); e != nil {
			return empty, e
		}
	}
	parent, e := openPrivateBackupRoot(filepath.Dir(w.path))
	if e != nil {
		return empty, e
	}
	global, e := openRootPathNoLinksRootFile(parent, "authenticate.lock")
	parent.Close()
	if e != nil {
		return empty, e
	}
	keepGlobal := false
	defer func() {
		if !keepGlobal {
			global.Close()
		}
	}()
	if e = syscall.Flock(int(global.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, errors.New("collection authentication busy")
	}
	if e = w.savePrecheck(j); e != nil {
		return empty, e
	}
	status := j.Status
	w.lock.Close()
	w.lock = nil
	work := w
	w = nil
	keep, keepGlobal = true, true
	go func() {
		defer work.close()
		defer lock.Close()
		defer global.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		e := work.executeImportPrecheck(ctx, s, in, &j, password)
		password = ""
		if e != nil {
			j.Status = core.RecoveryImportPrecheck{ID: id, State: "failed", UpdatedAt: core.Now(), Error: "预检未完成，原材料已保留；请核对原密码、暂存材料与目标"}
			_ = work.savePrecheck(j)
		}
	}()
	return status, nil
}
func (w *recoveryImportWork) executeImportPrecheck(ctx context.Context, s *Service, in recoveryImportJournal, j *recoveryImportPrecheckJournal, password string) error {
	if e := w.validatePrecheckSource(*j); e != nil {
		return e
	}
	verified, e := verifyExistingRecoveryStage(ctx, filepath.Join(w.path, "collection.prset.age"), password, filepath.Join(w.path, "stage-work/staged"))
	if e != nil {
		return e
	}
	if verified.CipherSHA256 != in.Status.SHA256 || verified.CipherBytes != in.Status.Bytes {
		return errors.New("original cipher differs")
	}
	out, e := s.buildImportPrecheck(ctx, in.Status.ID, filepath.Join(w.path, "stage-work/staged"), password)
	if e != nil {
		return e
	}
	if e = w.validatePrecheckSource(*j); e != nil {
		return e
	}
	j.Status = out
	return w.savePrecheck(*j)
}
func (s *Service) importPrecheckStatus(id string) (core.RecoveryImportPrecheck, error) {
	w, e := s.openRecoveryImportLock(id, false, false)
	if e != nil {
		return core.RecoveryImportPrecheck{}, e
	}
	defer w.close()
	in, e := w.read()
	if e != nil {
		return core.RecoveryImportPrecheck{}, e
	}
	f, e := w.file(in)
	if e != nil {
		return core.RecoveryImportPrecheck{}, e
	}
	f.Close()
	lock, e := w.stageLock()
	if e != nil {
		return core.RecoveryImportPrecheck{}, e
	}
	defer lock.Close()
	locked := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
	// Avoid reading an atomically replaced journal while a live worker owns it.
	if !locked {
		return core.RecoveryImportPrecheck{ID: id, State: "running", UpdatedAt: core.Now()}, nil
	}
	if e = w.checkDirectory(); e != nil {
		return core.RecoveryImportPrecheck{}, e
	}
	j, e := w.readPrecheck(in)
	if e != nil {
		return j.Status, e
	}
	if e = w.validatePrecheckSource(j); e != nil {
		return j.Status, e
	}
	if j.Status.State == "running" {
		j.Status = core.RecoveryImportPrecheck{ID: id, State: "interrupted", UpdatedAt: core.Now(), Error: "执行服务曾中断，请按原编号重新输入原密码继续预检"}
		if e = w.savePrecheck(j); e != nil {
			return j.Status, e
		}
	}
	return j.Status, nil
}
func (s *Service) recoveryImportPrecheckStart(w http.ResponseWriter, r *http.Request) {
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
	v, e := s.startRecoveryImportPrecheck(r.PathValue("id"), in.Passphrase)
	in.Passphrase = ""
	if e != nil {
		respond(w, 409, map[string]string{"error": "原导入预检不可启动，请核对原编号和已认证暂存"})
		return
	}
	respond(w, 202, v)
}
func (s *Service) recoveryImportPrecheckStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "unexpected query"})
		return
	}
	v, e := s.importPrecheckStatus(r.PathValue("id"))
	if e != nil {
		respond(w, 409, map[string]string{"error": "原预检回执或材料不可核对"})
		return
	}
	respond(w, 200, v)
}
