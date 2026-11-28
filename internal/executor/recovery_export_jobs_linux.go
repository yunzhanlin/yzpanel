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

const recoveryExportBase = "/var/backups/panel/recovery-exports"

type recoveryExportJournal struct {
	Format     string                            `json:"format"`
	Status     core.RecoveryExport               `json:"status"`
	Directory  recoveryWAFDirectory              `json:"directory"`
	ControlSHA string                            `json:"control_sha256"`
	Artifacts  map[string]recoveryExportArtifact `json:"artifacts"`
}
type recoveryExportArtifact struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type recoveryExportWork struct {
	root       *os.Root
	anchor     *os.File
	lock       *os.File
	globalLock *os.File
	path       string
	identity   recoveryWAFDirectory
}

func (w *recoveryExportWork) close() {
	if w.globalLock != nil {
		w.globalLock.Close()
	}
	if w.lock != nil {
		w.lock.Close()
	}
	if w.anchor != nil {
		w.anchor.Close()
	}
	if w.root != nil {
		w.root.Close()
	}
}

func (w *recoveryExportWork) lockGlobal() (bool, error) {
	parent, err := os.OpenRoot(filepath.Dir(w.path))
	if err != nil {
		return false, err
	}
	defer parent.Close()
	f, err := openRootPathNoLinks(parent, "export.lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return false, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		f.Close()
		return false, errors.New("invalid export resource lock")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return false, nil
		}
		return false, err
	}
	w.globalLock = f
	return true, nil
}
func (s *Service) recoveryExportBasePath() string {
	return filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(recoveryExportBase, "/"))
}

func (s *Service) openRecoveryExportWork(id string, create bool) (w *recoveryExportWork, err error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return nil, errors.New("invalid recovery export identity")
	}
	base := s.recoveryExportBasePath()
	all, e := os.OpenRoot("/")
	if e != nil {
		return nil, e
	}
	defer all.Close()
	if create {
		backupParent, e := openRootPathNoLinks(all, strings.TrimPrefix(filepath.Dir(base), "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return nil, e
		}
		var st unix.Stat_t
		if e = unix.Fstat(int(backupParent.Fd()), &st); e != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			backupParent.Close()
			return nil, errors.New("recovery backup parent is foreign or writable")
		}
		backupParent.Close()
		if e = mkdirRootPathNoLinks(all, strings.TrimPrefix(base, "/"), 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
	}
	parent, e := openPrivateBackupRoot(base)
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	if create {
		e = unix.Mkdirat(int(parent.Fd()), id, 0700)
		if e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if e = parent.Sync(); e != nil {
			return nil, e
		}
	}
	fd, e := unix.Openat(int(parent.Fd()), id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	w = &recoveryExportWork{anchor: os.NewFile(uintptr(fd), "recovery export work"), path: filepath.Join(base, id)}
	defer func() {
		if err != nil {
			w.close()
			w = nil
		}
	}()
	info, e := w.anchor.Stat()
	if e != nil || privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
		return w, errors.New("recovery workspace must be private root-owned directory")
	}
	w.identity, e = nativeLogDirectoryIdentity(w.anchor)
	if e != nil {
		return w, e
	}
	w.root, e = os.OpenRoot(w.path)
	if e != nil {
		return w, e
	}
	check, e := openRootPathNoLinks(w.root, ".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return w, e
	}
	identity, e := nativeLogDirectoryIdentity(check)
	check.Close()
	if e != nil || identity != w.identity {
		return w, errors.New("recovery workspace path changed")
	}
	return w, nil
}
func (w *recoveryExportWork) lockExclusive() (bool, error) {
	f, err := openRootPathNoLinks(w.root, "lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return false, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		f.Close()
		return false, errors.New("recovery lock identity invalid")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return false, nil
		}
		return false, err
	}
	w.lock = f
	return true, nil
}
func (w *recoveryExportWork) read() (recoveryExportJournal, error) {
	return w.readAttempt(0)
}
func (w *recoveryExportWork) readAttempt(attempt int) (recoveryExportJournal, error) {
	var j recoveryExportJournal
	f, err := openRootPathNoLinks(w.root, "journal.json", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return j, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 32<<10 {
		var st unix.Stat_t
		if attempt < 2 && err == nil && unix.Fstat(int(f.Fd()), &st) == nil && st.Nlink == 0 && st.Uid == 0 && st.Mode&07777 == 0600 && st.Mode&unix.S_IFMT == unix.S_IFREG {
			// Our atomic journal replacement unlinks the previous opened leaf.
			// Reopen the current named receipt, never adopt the unlinked one.
			return w.readAttempt(attempt + 1)
		}
		return j, errors.New("invalid recovery export receipt")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (32<<10)+1))
	if err != nil {
		return j, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-recovery-export-job-v1" || j.Directory != w.identity || j.ControlSHA != j.Status.Backup.SHA256 || !core.ValidID(j.Status.ID) || filepath.Base(w.path) != j.Status.ID || !validRecoveryExportJournal(j) {
		return j, errors.New("recovery receipt identity changed")
	}
	return j, nil
}

func validRecoveryExportJournal(j recoveryExportJournal) bool {
	v := j.Status
	if !validRecoverySystemBackup(v.Backup) || j.Artifacts == nil || len(j.Artifacts) > 4 || len(v.Error) > 500 {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.CreatedAt); err != nil {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.UpdatedAt); err != nil {
		return false
	}
	if v.Phase != "control" && v.Phase != "native_engine" && v.Phase != "native_logs" && v.Phase != "set" && v.Phase != "verify" && v.Phase != "complete" {
		return false
	}
	for name, a := range j.Artifacts {
		if name != "control.pbackup" && name != "full.prset.age" && (!v.NativeWAF || (name != "engine.pwaf" && name != "history.pwaflogs.age")) {
			return false
		}
		if a.Bytes < 1 || a.Bytes > recoverySetCipherMax || !wafLogDigestValid(a.SHA256) || a.Inode == 0 {
			return false
		}
	}
	if v.State == "succeeded" {
		a, ok := j.Artifacts["full.prset.age"]
		return ok && v.Phase == "complete" && a.Bytes == v.Bytes && a.SHA256 == v.SHA256 && v.Members >= 0 && v.Members <= 1000 && v.Error == "" && ((v.NativeWAF && v.Format == recoverySetNativeFormat && v.Components == 2) || (!v.NativeWAF && v.Format == recoverySetFormat && v.Components == 0))
	}
	return (v.State == "running" || v.State == "interrupted" || v.State == "failed") && v.Bytes == 0 && v.SHA256 == "" && v.Format == "" && v.Members == 0 && v.Components == 0
}
func (w *recoveryExportWork) save(j recoveryExportJournal) error {
	if j.Directory != w.identity {
		return errors.New("recovery workspace identity changed")
	}
	f, err := openRootPathNoLinks(w.root, ".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	identity, err := nativeLogDirectoryIdentity(f)
	f.Close()
	if err != nil || identity != w.identity {
		return errors.New("recovery workspace identity changed")
	}
	if j.Artifacts == nil {
		j.Artifacts = map[string]recoveryExportArtifact{}
	}
	raw, err := json.Marshal(j)
	if err != nil || len(raw) > 32<<10 {
		return errors.New("recovery receipt exceeds bounds")
	}
	return securityWrite(w.root, "journal.json", raw, 0600, 0)
}

func (s *Service) recoveryExportStatus(id string) (core.RecoveryExport, error) {
	w, err := s.openRecoveryExportWork(id, false)
	if err != nil {
		return core.RecoveryExport{}, err
	}
	defer w.close()
	j, err := w.read()
	if err != nil {
		return j.Status, err
	}
	if j.Status.State == "running" {
		locked, e := w.lockExclusive()
		if e != nil {
			return j.Status, e
		}
		if locked {
			j, err = w.read()
			if err != nil {
				return j.Status, err
			}
			if j.Status.State == "running" {
				j.Status.State = "interrupted"
				j.Status.Error = "执行服务曾中断，请重新输入原恢复密码核对并继续"
				j.Status.UpdatedAt = core.Now()
				err = w.save(j)
			}
		}
	}
	return j.Status, err
}

func (s *Service) startRecoveryExport(in core.RecoveryExportRequest) (core.RecoveryExport, error) {
	var empty core.RecoveryExport
	if !core.ValidID(in.ID) || !validRecoverySystemBackup(in.Backup) || validateBackupPassphrase(in.Passphrase) != nil {
		return empty, errors.New("恢复集合请求无效")
	}
	w, err := s.openRecoveryExportWork(in.ID, true)
	if err != nil {
		return empty, err
	}
	locked, err := w.lockExclusive()
	if err != nil {
		w.close()
		return empty, err
	}
	if !locked {
		j, e := w.read()
		w.close()
		if e != nil || j.Status.Backup != in.Backup || j.Status.NativeWAF != in.NativeWAF {
			return empty, errors.New("恢复集合已有不同执行来源")
		}
		return j.Status, nil
	}
	j, err := w.read()
	if errors.Is(err, os.ErrNotExist) {
		// A pre-existing unknown file cannot be adopted as this job's product.
		f, e := w.root.Open(".")
		if e != nil {
			w.close()
			return empty, e
		}
		entries, e := f.ReadDir(-1)
		f.Close()
		if e != nil {
			w.close()
			return empty, e
		}
		for _, entry := range entries {
			if entry.Name() != "lock" {
				w.close()
				return empty, errors.New("恢复工作目录含未知材料，已保留")
			}
		}
		now := core.Now()
		j = recoveryExportJournal{Format: "panel-recovery-export-job-v1", Directory: w.identity, ControlSHA: in.Backup.SHA256, Status: core.RecoveryExport{ID: in.ID, Backup: in.Backup, NativeWAF: in.NativeWAF, State: "running", Phase: "control", CreatedAt: now, UpdatedAt: now}}
	} else if err != nil || j.Status.Backup != in.Backup || j.Status.NativeWAF != in.NativeWAF {
		w.close()
		return empty, errors.New("恢复集合回执与请求不同")
	}
	if j.Status.State == "succeeded" || j.Status.State == "failed" {
		w.close()
		return j.Status, nil
	}
	if err = w.validateContents(j); err != nil {
		w.close()
		return empty, err
	}
	global, err := w.lockGlobal()
	if err != nil || !global {
		w.close()
		return empty, errors.New("另一恢复集合正在生成，请保留原任务稍后继续")
	}
	// Keep observation/replay of an already completed job available even when
	// memory is low, but never dispatch a new KDF in an insufficient cgroup.
	// No new task state or artifact has been published by this call yet.
	if err = checkRecoverySetKDFMemory(); err != nil {
		w.close()
		return empty, err
	}
	j.Status.State = "running"
	j.Status.Error = ""
	j.Status.UpdatedAt = core.Now()
	if err = w.save(j); err != nil {
		w.close()
		return empty, err
	}
	status := j.Status
	// The lock and transient password remain with this one operation. Browser
	// disconnect/Core restart does not cancel or duplicate it; process death
	// releases flock and GET reports interruption instead of assuming success.
	go func() {
		defer w.close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		_ = s.executeRecoveryExport(ctx, w, j, in.Passphrase)
		in.Passphrase = ""
	}()
	return status, nil
}

func (w *recoveryExportWork) validateContents(j recoveryExportJournal) error {
	allowed := map[string]bool{"lock": true, "journal.json": true, "control.pbackup": true, "full.prset.age": true}
	if j.Status.NativeWAF {
		allowed["engine.pwaf"], allowed["history.pwaflogs.age"] = true, true
	}
	f, err := w.root.Open(".")
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return err
	}
	phaseFile := map[string]string{"control": "control.pbackup", "native_engine": "engine.pwaf", "native_logs": "history.pwaflogs.age", "set": "full.prset.age"}[j.Status.Phase]
	for _, entry := range entries {
		name := entry.Name()
		if !allowed[name] {
			return errors.New("恢复工作目录包含未知文件，已保留")
		}
		if name == "lock" || name == "journal.json" {
			continue
		}
		if _, ok := j.Artifacts[name]; !ok && name != phaseFile {
			return errors.New("恢复材料没有对应发布回执，已保留")
		}
	}
	return nil
}

func (s *Service) recoveryExportRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/recovery-exports/{id}/preview", s.recoveryExportPreview)
	m.HandleFunc("POST /v1/recovery-exports", func(w http.ResponseWriter, r *http.Request) {
		var in core.RecoveryExportRequest
		if !readJSON(w, r, &in) {
			return
		}
		v, err := s.startRecoveryExport(in)
		in.Passphrase = ""
		if err != nil {
			if errors.Is(err, errRecoverySetMemory) {
				respond(w, 409, map[string]string{"error": err.Error(), "code": core.RecoveryExportMemoryRejectionCode, "operation_id": in.ID})
				return
			}
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 202, v)
	})
	m.HandleFunc("GET /v1/recovery-exports/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "unexpected query"})
			return
		}
		v, err := s.recoveryExportStatus(r.PathValue("id"))
		if err != nil {
			respond(w, 409, map[string]string{"error": "恢复集合状态不可核对"})
			return
		}
		respond(w, 200, v)
	})
	m.HandleFunc("GET /v1/recovery-exports/{id}/download", s.downloadRecoveryExport)
}

func (s *Service) downloadRecoveryExport(w http.ResponseWriter, r *http.Request) {
	v, err := s.recoveryExportStatus(r.PathValue("id"))
	if err != nil || v.State != "succeeded" {
		respond(w, 409, map[string]string{"error": "恢复集合尚未完整核验"})
		return
	}
	q := r.URL.Query()
	size, e := strconv.ParseInt(q.Get("bytes"), 10, 64)
	if e != nil || len(q) != 2 || len(q["bytes"]) != 1 || len(q["sha256"]) != 1 || size != v.Bytes || q.Get("sha256") != v.SHA256 {
		respond(w, 409, map[string]string{"error": "恢复集合下载身份无效"})
		return
	}
	work, err := s.openRecoveryExportWork(v.ID, false)
	if err != nil {
		respond(w, 409, map[string]string{"error": "恢复集合路径不可核对"})
		return
	}
	defer work.close()
	journal, err := work.read()
	if err != nil || journal.Status != v {
		respond(w, 409, map[string]string{"error": "恢复集合回执已变化"})
		return
	}
	f, err := openRootPathNoLinks(work.root, "full.prset.age", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		respond(w, 409, map[string]string{"error": "恢复集合不存在"})
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() != v.Bytes {
		respond(w, 409, map[string]string{"error": "恢复集合权限或大小变化"})
		return
	}
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		respond(w, 409, map[string]string{"error": "恢复集合身份不可核对"})
		return
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextReader{ctx: r.Context(), r: io.LimitReader(f, v.Bytes+1)})
	if e = unix.Fstat(int(f.Fd()), &after); e != nil {
		respond(w, 409, map[string]string{"error": "恢复集合身份不可核对"})
		return
	}
	if err != nil || n != v.Bytes || hex.EncodeToString(h.Sum(nil)) != v.SHA256 || !sameRecoveryStageSource(before, after) {
		respond(w, 409, map[string]string{"error": "恢复集合摘要或身份变化"})
		return
	}
	expected, ok := journal.Artifacts["full.prset.age"]
	if !ok || expected != (recoveryExportArtifact{Bytes: n, SHA256: v.SHA256, Device: uint64(before.Dev), Inode: before.Ino}) {
		respond(w, 409, map[string]string{"error": "恢复集合已被替换，原文件已保留"})
		return
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		respond(w, 409, map[string]string{"error": "恢复集合读取失败"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+v.ID+`.prset.age"`)
	w.Header().Set("Content-Length", strconv.FormatInt(v.Bytes, 10))
	w.Header().Set("X-Content-SHA256", v.SHA256)
	_, _ = io.Copy(w, &contextReader{ctx: r.Context(), r: f})
}
