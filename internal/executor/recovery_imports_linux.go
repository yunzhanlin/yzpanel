//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const recoveryImportBase = "/var/lib/panel-executor/recovery-imports"

type recoveryImportJournal struct {
	Format            string                  `json:"format"`
	Status            core.RecoveryImport     `json:"status"`
	Directory         recoveryWAFDirectory    `json:"directory"`
	File              recoveryExportArtifact  `json:"file"`
	Chunks            []recoveryImportChunk   `json:"chunks"`
	Completed         *recoveryImportIdentity `json:"completed,omitempty"`
	VerificationInput *recoveryImportIdentity `json:"verification_input,omitempty"`
}
type recoveryImportIdentity struct {
	Device uint64        `json:"device"`
	Inode  uint64        `json:"inode"`
	Size   int64         `json:"size"`
	Mtime  unix.Timespec `json:"mtime"`
	Ctime  unix.Timespec `json:"ctime"`
}

func importIdentity(st unix.Stat_t) recoveryImportIdentity {
	return recoveryImportIdentity{uint64(st.Dev), st.Ino, st.Size, st.Mtim, st.Ctim}
}

type recoveryImportChunk struct {
	Offset int64  `json:"offset"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type recoveryImportWork struct {
	root         *os.Root
	anchor, lock *os.File
	path         string
	identity     recoveryWAFDirectory
}

func (w *recoveryImportWork) close() {
	if w.lock != nil {
		w.lock.Close()
	}
	if w.root != nil {
		w.root.Close()
	}
	if w.anchor != nil {
		w.anchor.Close()
	}
}
func (s *Service) openRecoveryImport(id string, create bool) (w *recoveryImportWork, err error) {
	return s.openRecoveryImportLock(id, create, true)
}
func (s *Service) openRecoveryImportLock(id string, create, lock bool) (w *recoveryImportWork, err error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return nil, errors.New("invalid import identity")
	}
	base := filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(recoveryImportBase, "/"))
	all, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer all.Close()
	if create {
		p, e := openRootPathNoLinks(all, strings.TrimPrefix(filepath.Dir(base), "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return nil, e
		}
		var ps unix.Stat_t
		if e = unix.Fstat(int(p.Fd()), &ps); e != nil || ps.Uid != 0 || ps.Mode&0022 != 0 {
			p.Close()
			return nil, errors.New("import parent is foreign or writable")
		}
		e = unix.Mkdirat(int(p.Fd()), filepath.Base(base), 0700)
		p.Close()
		if e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
	}
	parent, err := openPrivateBackupRoot(base)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if create {
		inventoryLock, e := openRootPathNoLinksRootFile(parent, "inventory.lock")
		if e != nil {
			return nil, e
		}
		defer inventoryLock.Close()
		if e = syscall.Flock(int(inventoryLock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
			return nil, errors.New("import inventory is busy")
		}

		var existing unix.Stat_t
		if e := unix.Fstatat(int(parent.Fd()), id, &existing, unix.AT_SYMLINK_NOFOLLOW); errors.Is(e, unix.ENOENT) {
			entries, e := parent.ReadDir(102)
			if e != nil && e != io.EOF {
				return nil, e
			}
			tasks := 0
			for _, entry := range entries {
				if core.ValidID(entry.Name()) {
					tasks++
				}
			}
			if tasks >= 100 {
				return nil, errors.New("recovery import inventory full; preserve existing operations")
			}
		} else if e != nil {
			return nil, e
		}
		if e := unix.Mkdirat(int(parent.Fd()), id, 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if e := parent.Sync(); e != nil {
			return nil, e
		}
	}
	fd, err := unix.Openat(int(parent.Fd()), id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	w = &recoveryImportWork{anchor: os.NewFile(uintptr(fd), "recovery import"), path: filepath.Join(base, id)}
	defer func() {
		if err != nil {
			w.close()
			w = nil
		}
	}()
	info, e := w.anchor.Stat()
	if e != nil || privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
		return w, errors.New("import directory must be root private")
	}
	w.identity, err = nativeLogDirectoryIdentity(w.anchor)
	if err != nil {
		return w, err
	}
	w.root, err = os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return w, err
	}
	w.lock, err = openRootPathNoLinks(w.root, "lock", os.O_RDWR|os.O_CREATE|unix.O_NONBLOCK, 0600)
	if err != nil {
		return w, err
	}
	info, err = w.lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		return w, errors.New("invalid import lock")
	}
	if lock {
		if err = syscall.Flock(int(w.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return w, errors.New("import operation is busy")
		}
	}
	return w, nil
}
func (w *recoveryImportWork) save(j recoveryImportJournal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("/proc/self/fd/"+strconv.Itoa(int(w.anchor.Fd())), ".journal-")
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
	if err = unix.Renameat(int(w.anchor.Fd()), name, int(w.anchor.Fd()), "journal.json"); err != nil {
		return err
	}
	return w.anchor.Sync()
}
func (w *recoveryImportWork) read() (recoveryImportJournal, error) {
	return w.readAttempt(0)
}
func (w *recoveryImportWork) readAttempt(attempt int) (recoveryImportJournal, error) {
	var j recoveryImportJournal
	f, err := openRootPathNoLinks(w.root, "journal.json", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return j, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 2*1024*1024 {
		var st unix.Stat_t
		if attempt < 2 && err == nil && unix.Fstat(int(f.Fd()), &st) == nil && st.Nlink == 0 {
			return w.readAttempt(attempt + 1)
		}
		return j, errors.New("invalid import receipt")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 2*1024*1024+1))
	if err != nil {
		return j, err
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-recovery-import-v1" || !core.ValidRecoveryImport(j.Status) || j.Directory != w.identity || j.Status.ID != filepath.Base(w.path) || j.File.Bytes != j.Status.Received || j.File.Inode == 0 {
		return j, errors.New("import receipt identity invalid")
	}
	var received int64
	for _, c := range j.Chunks {
		if c.Offset != received || c.Bytes < 1 || c.Bytes > core.RecoveryImportChunkMax || !wafLogDigestValid(c.SHA256) || c.Bytes > j.Status.Bytes-received {
			return j, errors.New("invalid chunk receipt")
		}
		received += c.Bytes
	}
	if received != j.Status.Received || len(j.Chunks) > 8192 {
		return j, errors.New("chunk receipt progress differs")
	}
	if j.Status.State == "uploaded" && (j.Completed == nil || j.Completed.Inode != j.File.Inode || j.Completed.Device != j.File.Device || j.Completed.Size != j.Status.Bytes || j.File.SHA256 != j.Status.SHA256) || j.Status.State == "receiving" && j.Completed != nil {
		return j, errors.New("completion receipt invalid")
	}
	if j.Status.State != "receiving" && (j.VerificationInput == nil || j.VerificationInput.Inode != j.File.Inode || j.VerificationInput.Device != j.File.Device || j.VerificationInput.Size != j.Status.Bytes) {
		return j, errors.New("verification identity missing")
	}
	for _, name := range []string{j.Status.CreatedAt, j.Status.UpdatedAt} {
		if _, e := parseRecoveryImportTime(name); e != nil {
			return j, e
		}
	}
	return j, nil
}
func (w *recoveryImportWork) checkDirectory() error {
	all, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer all.Close()
	named, err := openRootPathNoLinks(all, strings.TrimPrefix(w.path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer named.Close()
	id, err := nativeLogDirectoryIdentity(named)
	if err != nil || id != w.identity {
		return errors.New("import directory name changed")
	}
	d, err := w.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	entries, err := d.ReadDir(9)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 8 {
		return errors.New("unknown import entries retained")
	}
	for _, e := range entries {
		if e.Name() != "lock" && e.Name() != "journal.json" && e.Name() != "collection.prset.age" && e.Name() != "stage.json" && e.Name() != "stage.lock" && e.Name() != "stage-work" && e.Name() != "verify.lock" && e.Name() != "precheck.json" {
			return errors.New("unknown import material retained")
		}
	}
	return nil
}
func parseRecoveryImportTime(s string) (string, error) {
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		return "", errors.New("invalid import time")
	}
	return s, nil
}
func (w *recoveryImportWork) file(j recoveryImportJournal) (*os.File, error) {
	f, err := openRootPathNoLinks(w.root, "collection.prset.age", os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	info, e := f.Stat()
	if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || unix.Fstat(int(f.Fd()), &st) != nil || st.Size < j.File.Bytes || st.Size > j.Status.Bytes || st.Size-j.File.Bytes > core.RecoveryImportChunkMax || st.Ino != j.File.Inode || uint64(st.Dev) != j.File.Device {
		f.Close()
		return nil, errors.New("import ciphertext identity or length changed")
	}
	if j.Completed != nil && importIdentity(st) != *j.Completed {
		f.Close()
		return nil, errors.New("completed import ciphertext changed")
	}
	if j.VerificationInput != nil && importIdentity(st) != *j.VerificationInput {
		f.Close()
		return nil, errors.New("verification source changed")
	}
	return f, nil
}
func (s *Service) reserveRecoveryImport(v core.RecoveryImport) (core.RecoveryImport, error) {
	if !core.ValidRecoveryImport(v) || v.State != "receiving" || v.Received != 0 {
		return v, errors.New("invalid import metadata")
	}
	w, err := s.openRecoveryImport(v.ID, true)
	if err != nil {
		return v, err
	}
	defer w.close()
	if err = w.checkDirectory(); err != nil {
		return v, err
	}
	j, err := w.read()
	if err == nil {
		if j.Status.ID != v.ID || j.Status.Name != v.Name || j.Status.Bytes != v.Bytes || j.Status.SHA256 != v.SHA256 {
			return v, errors.New("same import operation changed")
		}
		f, e := w.file(j)
		if e != nil {
			return v, e
		}
		f.Close()
		return j.Status, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return v, err
	}
	if err = w.checkDirectory(); err != nil {
		return v, err
	}
	f, err := openRootPathNoLinks(w.root, "collection.prset.age", os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NONBLOCK, 0600)
	if err != nil {
		return v, errors.New("unreceipted import material retained")
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return v, err
	}
	v.CreatedAt, v.UpdatedAt = core.Now(), core.Now()
	j = recoveryImportJournal{Format: "panel-recovery-import-v1", Status: v, Directory: w.identity, Chunks: []recoveryImportChunk{}, File: recoveryExportArtifact{Bytes: 0, SHA256: core.Hash(""), Device: uint64(st.Dev), Inode: st.Ino}}
	if err = w.save(j); err != nil {
		return v, err
	}
	return v, nil
}
func (s *Service) recoveryImportStatus(id string) (core.RecoveryImport, error) {
	w, err := s.openRecoveryImport(id, false)
	if err != nil {
		return core.RecoveryImport{}, err
	}
	defer w.close()
	if err = w.checkDirectoryUnlessStaging(); err != nil {
		return core.RecoveryImport{}, err
	}
	j, err := w.read()
	if err != nil {
		return j.Status, err
	}
	f, err := w.file(j)
	if err != nil {
		return j.Status, err
	}
	defer f.Close()
	if j.Status.State == "verifying" {
		lock, e := w.verificationLock()
		if e != nil {
			return j.Status, e
		}
		defer lock.Close()
		if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
			// Completion may have been published after our first read but before
			// the worker released its lock. Never replace that newer receipt.
			j, e = w.read()
			if e != nil {
				return j.Status, e
			}
			if j.Status.State == "verifying" {
				j.Status.State, j.Status.UpdatedAt = "verify_interrupted", core.Now()
				if e = w.save(j); e != nil {
					return j.Status, e
				}
			}
		} else if !errors.Is(e, syscall.EWOULDBLOCK) {
			return j.Status, e
		}
	}
	return j.Status, nil
}
func (s *Service) receiveRecoveryImport(ctx context.Context, id string, offset, size int64, digest string, src io.Reader) (core.RecoveryImport, error) {
	w, err := s.openRecoveryImport(id, false)
	if err != nil {
		return core.RecoveryImport{}, err
	}
	defer w.close()
	if err = w.checkDirectoryUnlessStaging(); err != nil {
		return core.RecoveryImport{}, err
	}
	j, err := w.read()
	if err != nil {
		return j.Status, err
	}
	if offset < 0 || size < 1 || size > core.RecoveryImportChunkMax || offset > j.Status.Bytes-size || !wafLogDigestValid(digest) {
		return j.Status, errors.New("invalid import chunk")
	}
	f, err := w.file(j)
	if err != nil {
		return j.Status, err
	}
	defer f.Close()
	if len(j.Chunks) >= 8192 && offset >= j.Status.Received {
		return j.Status, errors.New("too many import chunks")
	}
	data, err := io.ReadAll(&contextReader{ctx: ctx, r: io.LimitReader(src, size+1)})
	if err != nil {
		return j.Status, fmt.Errorf("read recovery import chunk: %w", err)
	}
	if int64(len(data)) != size || core.Hash(string(data)) != digest {
		return j.Status, errors.New("chunk length or SHA differs")
	}
	if offset < j.Status.Received {
		if offset+size > j.Status.Received {
			return j.Status, errors.New("chunk crosses recorded progress")
		}
		found := false
		for _, c := range j.Chunks {
			if c.Offset == offset && c.Bytes == size && c.SHA256 == digest {
				found = true
				break
			}
		}
		if !found {
			return j.Status, errors.New("replay chunk boundary differs")
		}
		old := make([]byte, len(data))
		if _, err = f.ReadAt(old, offset); err != nil || !strings.EqualFold(hex.EncodeToString(sha256Sum(old)), digest) {
			return j.Status, errors.New("replayed chunk differs from original")
		}
		return j.Status, nil
	}
	if offset != j.Status.Received || j.Status.State != "receiving" {
		return j.Status, errors.New("read original import progress before uploading")
	}
	info, err := f.Stat()
	if err != nil {
		return j.Status, err
	}
	if info.Size() > offset {
		n := info.Size() - offset
		if n > size {
			return j.Status, errors.New("unreceipted suffix exceeds original chunk")
		}
		tail := make([]byte, n)
		if _, err = f.ReadAt(tail, offset); err != nil || string(tail) != string(data[:n]) {
			return j.Status, errors.New("unreceipted suffix differs; retained")
		}
	}
	if n, e := f.WriteAt(data, offset); e != nil || n != len(data) {
		if e == nil {
			e = io.ErrShortWrite
		}
		return j.Status, e
	}
	if err = f.Sync(); err != nil {
		return j.Status, err
	}
	j.Status.Received += size
	j.Chunks = append(j.Chunks, recoveryImportChunk{Offset: offset, Bytes: size, SHA256: digest})
	j.File.Bytes = j.Status.Received
	j.Status.UpdatedAt = core.Now()
	if j.Status.Received == j.Status.Bytes {
		var st unix.Stat_t
		if err = unix.Fstat(int(f.Fd()), &st); err != nil {
			return j.Status, err
		}
		identity := importIdentity(st)
		j.VerificationInput = &identity
		j.Status.State = "verify_interrupted"
	}
	if err = w.save(j); err != nil {
		return j.Status, err
	}
	if j.Status.Received == j.Status.Bytes {
		return w.launchImportVerification(j)
	}
	return j.Status, nil
}

func sha256Sum(b []byte) []byte { v := sha256.Sum256(b); return v[:] }
func (s *Service) recoveryImportRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/recovery-imports/{id}/execute", s.recoveryExecutionStart)
	m.HandleFunc("POST /v1/recovery-imports/{id}/precheck", s.recoveryImportPrecheckStart)
	m.HandleFunc("GET /v1/recovery-imports/{id}/precheck", s.recoveryImportPrecheckStatus)
	m.HandleFunc("POST /v1/recovery-imports/{id}/verify", s.recoveryImportVerifyRoute)
	m.HandleFunc("POST /v1/recovery-imports/{id}/stage", s.recoveryImportStageStart)
	m.HandleFunc("GET /v1/recovery-imports/{id}/stage", s.recoveryImportStageStatus)
	m.HandleFunc("GET /v1/recovery-imports", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "unexpected query"})
			return
		}
		base := filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(recoveryImportBase, "/"))
		d, err := openPrivateBackupRoot(base)
		if errors.Is(err, os.ErrNotExist) {
			respond(w, 200, map[string]any{"imports": []core.RecoveryImport{}})
			return
		}
		if err != nil {
			respond(w, 409, map[string]string{"error": "导入目录不可核对"})
			return
		}
		defer d.Close()
		entries, err := d.ReadDir(103)
		if err != nil && err != io.EOF || len(entries) > 102 {
			respond(w, 409, map[string]string{"error": "导入列表超限或不可读取"})
			return
		}
		items := []core.RecoveryImport{}
		for _, e := range entries {
			if e.Name() == "authenticate.lock" || e.Name() == "inventory.lock" {
				f, err := openRootPathNoLinksRootFile(d, e.Name())
				if err != nil {
					respond(w, 409, map[string]string{"error": "认证资源锁不可核对"})
					return
				}
				f.Close()
				continue
			}
			if !core.ValidID(e.Name()) || !e.IsDir() {
				respond(w, 409, map[string]string{"error": "导入目录含未知材料"})
				return
			}
			v, err := s.recoveryImportStatus(e.Name())
			if err != nil {
				respond(w, 409, map[string]string{"error": "原导入任务不可核对，请按编号检查"})
				return
			}
			items = append(items, v)
		}
		respond(w, 200, map[string]any{"imports": items})
	})
	m.HandleFunc("POST /v1/recovery-imports", func(w http.ResponseWriter, r *http.Request) {
		var in core.RecoveryImport
		if !readJSON(w, r, &in) {
			return
		}
		out, err := s.reserveRecoveryImport(in)
		if err != nil {
			respond(w, 409, map[string]string{"error": "集合登记身份不可核对"})
			return
		}
		respond(w, 202, out)
	})
	m.HandleFunc("GET /v1/recovery-imports/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "unexpected query"})
			return
		}
		v, err := s.recoveryImportStatus(r.PathValue("id"))
		if err != nil {
			respond(w, 409, map[string]string{"error": "集合接收回执不可核对，原材料已保留"})
			return
		}
		respond(w, 200, v)
	})
	m.HandleFunc("POST /v1/recovery-imports/{id}/upload", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		offset, err := strconv.ParseInt(q.Get("offset"), 10, 64)
		if err != nil || len(q) != 2 || len(q["offset"]) != 1 || len(q["sha256"]) != 1 || r.ContentLength < 1 || r.ContentLength > core.RecoveryImportChunkMax {
			respond(w, 400, map[string]string{"error": "invalid chunk parameters"})
			return
		}
		// The Unix server's short default read budget is for small JSON calls.
		// Match the bounded Core/file-upload budget for this streaming route.
		ctrl := http.NewResponseController(w)
		_ = ctrl.SetReadDeadline(time.Now().Add(5 * time.Minute))
		_ = ctrl.SetWriteDeadline(time.Now().Add(5 * time.Minute))
		v, err := s.receiveRecoveryImport(r.Context(), r.PathValue("id"), offset, r.ContentLength, q.Get("sha256"), http.MaxBytesReader(w, r.Body, core.RecoveryImportChunkMax))
		if err != nil {
			log.Printf("recovery import upload rejected id=%q offset=%d bytes=%d: %v", r.PathValue("id"), offset, r.ContentLength, err)
			respond(w, 409, map[string]string{"error": "集合分块不可核对，请读取原编号；原材料已保留"})
			return
		}
		respond(w, 200, v)
	})
}
