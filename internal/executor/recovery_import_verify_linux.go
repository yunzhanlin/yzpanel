//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func (w *recoveryImportWork) verificationLock() (*os.File, error) {
	f, err := openRootPathNoLinks(w.root, "verify.lock", os.O_RDWR|os.O_CREATE|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("invalid verification lock")
	}
	return f, nil
}
func (w *recoveryImportWork) launchImportVerification(j recoveryImportJournal) (core.RecoveryImport, error) {
	if j.Status.State != "verify_interrupted" || j.VerificationInput == nil {
		return j.Status, errors.New("verification source not reserved")
	}
	lock, err := w.verificationLock()
	if err != nil {
		return j.Status, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return j.Status, errors.New("original verification already running")
	}
	j.Status.State, j.Status.UpdatedAt = "verifying", core.Now()
	if err = w.save(j); err != nil {
		lock.Close()
		return j.Status, err
	}
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(w.anchor.Fd())))
	if err != nil {
		lock.Close()
		return j.Status, err
	}
	fd, err := unix.Dup(int(w.anchor.Fd()))
	if err != nil {
		root.Close()
		lock.Close()
		return j.Status, err
	}
	background := &recoveryImportWork{root: root, anchor: os.NewFile(uintptr(fd), "verification"), path: w.path, identity: w.identity}
	status := j.Status
	go func() {
		defer background.close()
		defer lock.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		err := background.verifyImportedCipher(ctx, &j)
		if err != nil {
			j.Status.State, j.Status.UpdatedAt = "verify_failed", core.Now()
			_ = background.save(j)
		}
	}()
	return status, nil
}
func (w *recoveryImportWork) verifyImportedCipher(ctx context.Context, j *recoveryImportJournal) error {
	f, err := w.file(*j)
	if err != nil {
		return err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, j.Status.Bytes+1)})
	if err != nil || n != j.Status.Bytes || hex.EncodeToString(h.Sum(nil)) != j.Status.SHA256 {
		return errors.New("complete ciphertext SHA differs")
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || !sameRecoveryStageSource(before, after) {
		return errors.New("verification ciphertext changed")
	}
	complete := importIdentity(after)
	j.Completed = &complete
	j.File.SHA256 = j.Status.SHA256
	j.Status.State, j.Status.UpdatedAt = "uploaded", core.Now()
	return w.save(*j)
}
func (s *Service) resumeImportVerification(id string) (core.RecoveryImport, error) {
	w, err := s.openRecoveryImport(id, false)
	if err != nil {
		return core.RecoveryImport{}, err
	}
	defer w.close()
	j, err := w.read()
	if err != nil {
		return j.Status, err
	}
	if j.Status.State == "uploaded" {
		return j.Status, nil
	}
	if j.Status.State == "verifying" {
		lock, e := w.verificationLock()
		if e != nil {
			return j.Status, e
		}
		defer lock.Close()
		if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(e, syscall.EWOULDBLOCK) {
			return j.Status, nil
		}
		if e != nil {
			return j.Status, e
		}
		j, e = w.read()
		if e != nil {
			return j.Status, e
		}
		if j.Status.State == "uploaded" {
			return j.Status, nil
		}
		if j.Status.State != "verifying" {
			return j.Status, errors.New("verification state changed; read original operation")
		}
		j.Status.State = "verify_interrupted"
		if e = w.save(j); e != nil {
			return j.Status, e
		}
		lock.Close()
	}
	return w.launchImportVerification(j)
}
func (s *Service) recoveryImportVerifyRoute(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "unexpected query"})
		return
	}
	var in struct{}
	if !readJSON(w, r, &in) {
		return
	}
	v, err := s.resumeImportVerification(r.PathValue("id"))
	if err != nil {
		respond(w, 409, map[string]string{"error": "原摘要核验任务不可继续，原材料已保留"})
		return
	}
	respond(w, 202, v)
}
