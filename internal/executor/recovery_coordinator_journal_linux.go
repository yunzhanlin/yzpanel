//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const recoveryCoordinatorBase = "/var/lib/panel-executor/recovery-runs"

// A root journal lives outside the Core database being exchanged. Secrets and
// arbitrary command/path parameters are deliberately absent from this schema.
type recoveryCoordinatorSource struct {
	ImportID        string                            `json:"import_id"`
	CipherSHA256    string                            `json:"cipher_sha256"`
	SnapshotSHA256  string                            `json:"snapshot_sha256"`
	CipherIdentity  recoveryImportIdentity            `json:"cipher_identity"`
	StagedDirectory recoveryWAFDirectory              `json:"staged_directory"`
	Files           map[string]recoveryImportIdentity `json:"files"`
}

type recoveryCoordinatorPhase struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	NotApplicable bool   `json:"not_applicable,omitempty"`
}

type recoveryCoordinatorJournal struct {
	Format    string                     `json:"format"`
	Source    recoveryCoordinatorSource  `json:"source"`
	Directory recoveryWAFDirectory       `json:"directory"`
	State     string                     `json:"state"`
	Phases    []recoveryCoordinatorPhase `json:"phases"`
	UpdatedAt string                     `json:"updated_at"`
}

type recoveryCoordinatorWork struct {
	root         *os.Root
	anchor, lock *os.File
	path         string
	identity     recoveryWAFDirectory
	observe      func(recoveryCoordinatorJournal) error
}

func (w *recoveryCoordinatorWork) close() {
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

func (s *Service) openRecoveryCoordinator(id string) (w *recoveryCoordinatorWork, err error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return nil, errors.New("invalid recovery coordinator identity")
	}
	base := s.systemPath(recoveryCoordinatorBase)
	all, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer all.Close()
	parent, err := openRootPathNoLinks(all, strings.TrimPrefix(filepath.Dir(base), "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	var ps unix.Stat_t
	if err = unix.Fstat(int(parent.Fd()), &ps); err != nil || ps.Uid != 0 || ps.Mode&0022 != 0 {
		return nil, errors.New("unsafe coordinator parent")
	}
	if err = unix.Mkdirat(int(parent.Fd()), filepath.Base(base), 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	if err = parent.Sync(); err != nil {
		return nil, err
	}
	d, err := openPrivateBackupRoot(base)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	global, err := openRootPathNoLinksRootFile(d, "execution.lock")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			global.Close()
		}
	}()
	if err = unix.Flock(int(global.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.New("another recovery execution is active")
	}
	if err = unix.Mkdirat(int(d.Fd()), id, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	if err = d.Sync(); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(d.Fd()), id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	w = &recoveryCoordinatorWork{anchor: os.NewFile(uintptr(fd), "recovery coordinator"), lock: global, path: filepath.Join(base, id)}
	defer func() {
		if err != nil {
			w.close()
			w = nil
		}
	}()
	info, err := w.anchor.Stat()
	if err != nil || privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
		return w, errors.New("coordinator directory is not root private")
	}
	w.identity, err = nativeLogDirectoryIdentity(w.anchor)
	if err != nil {
		return w, err
	}
	w.root, err = os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return w, err
	}
	return w, w.unchanged()
}

func (w *recoveryCoordinatorWork) unchanged() error {
	all, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer all.Close()
	named, err := openRootPathNoLinks(all, strings.TrimPrefix(w.path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	identity, err := nativeLogDirectoryIdentity(named)
	named.Close()
	if err != nil || identity != w.identity {
		return errors.New("coordinator directory replaced; preserve original work")
	}
	d, err := w.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	entries, err := d.ReadDir(32)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 24 {
		return errors.New("unknown coordinator material retained")
	}
	for _, entry := range entries {
		if entry.Name() == "journal.json" && !entry.IsDir() {
			continue
		}
		// Phase workspaces are allocated separately by the runner and remain
		// private. A name in this list does not authorize adopting its contents.
		if entry.IsDir() && coordinatorPhaseName(entry.Name()) {
			continue
		}
		return errors.New("unknown coordinator material retained")
	}
	return nil
}

func coordinatorPhaseName(name string) bool {
	switch name {
	case "quiesce", "mysql", "mariadb", "web", "core", "authentication", "certificates", "backups", "waf-engine", "waf-policy", "waf-history", "evidence", "access", "services":
		return true
	}
	return false
}

func validCoordinatorSource(v recoveryCoordinatorSource) bool {
	if !core.ValidID(v.ImportID) || !wafLogDigestValid(v.CipherSHA256) || !wafLogDigestValid(v.SnapshotSHA256) || v.CipherIdentity.Inode == 0 || v.CipherIdentity.Size < 1 || v.StagedDirectory.Inode == 0 || len(v.Files) < 2 || len(v.Files) > 1004 {
		return false
	}
	for name, identity := range v.Files {
		if name == "." || strings.HasPrefix(name, "/") || filepath.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || identity.Inode == 0 || identity.Size < 0 {
			return false
		}
	}
	return true
}

func (w *recoveryCoordinatorWork) read() (recoveryCoordinatorJournal, error) {
	var j recoveryCoordinatorJournal
	if err := w.unchanged(); err != nil {
		return j, err
	}
	f, err := openRootPathNoLinks(w.root, "journal.json", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return j, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 512<<10 {
		return j, errors.New("invalid coordinator receipt")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 512<<10+1))
	if err != nil {
		return j, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-recovery-coordinator-v1" || !validCoordinatorSource(j.Source) || j.Source.ImportID != filepath.Base(w.path) || j.Directory != w.identity || len(j.Phases) < 1 || len(j.Phases) > 16 {
		return j, errors.New("coordinator receipt differs from original operation")
	}
	if _, err = parseRecoveryImportTime(j.UpdatedAt); err != nil {
		return j, err
	}
	if j.State != "prepared" && j.State != "running" && j.State != "needs_attention" && j.State != "complete" {
		return j, errors.New("invalid coordinator state")
	}
	seen := map[string]bool{}
	unfinished := false
	for _, p := range j.Phases {
		if !coordinatorPhaseName(p.Name) || seen[p.Name] {
			return j, errors.New("invalid coordinator phase sequence")
		}
		seen[p.Name] = true
		if p.State != "pending" && p.State != "running" && p.State != "complete" || unfinished && p.State == "complete" {
			return j, errors.New("invalid coordinator phase state")
		}
		if p.State != "complete" {
			unfinished = true
		}
	}
	if (j.State == "complete") == unfinished {
		return j, errors.New("coordinator completion differs from phase receipts")
	}
	return j, nil
}

func (w *recoveryCoordinatorWork) save(j recoveryCoordinatorJournal) error {
	if err := w.unchanged(); err != nil {
		return err
	}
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
	if err = w.anchor.Sync(); err != nil {
		return err
	}
	if w.observe != nil {
		return w.observe(j)
	}
	return nil
}

type recoveryCoordinatorAction struct {
	Name          string
	Apply         func(context.Context) error
	Verify        func(context.Context) error
	NotApplicable bool
}

// Authentication and the pristine-target gate must run before this driver.
// On continuation, each completed component is verified, never reset/reapplied.
func (w *recoveryCoordinatorWork) run(ctx context.Context, source recoveryCoordinatorSource, actions []recoveryCoordinatorAction) (recoveryCoordinatorJournal, error) {
	var empty recoveryCoordinatorJournal
	if !validCoordinatorSource(source) || source.ImportID != filepath.Base(w.path) || len(actions) < 1 || len(actions) > 16 {
		return empty, errors.New("invalid coordinator plan")
	}
	phases := make([]recoveryCoordinatorPhase, len(actions))
	seen := map[string]bool{}
	for i, a := range actions {
		if !coordinatorPhaseName(a.Name) || seen[a.Name] || a.Apply == nil || a.Verify == nil {
			return empty, errors.New("invalid coordinator action")
		}
		seen[a.Name] = true
		phases[i] = recoveryCoordinatorPhase{Name: a.Name, State: "pending", NotApplicable: a.NotApplicable}
	}
	j, err := w.read()
	if errors.Is(err, os.ErrNotExist) {
		d, err := w.root.Open(".")
		if err != nil {
			return j, err
		}
		entries, err := d.ReadDir(1)
		d.Close()
		if err != nil && err != io.EOF {
			return j, err
		}
		if len(entries) != 0 {
			return j, errors.New("unreceipted coordinator material retained")
		}
		j = recoveryCoordinatorJournal{Format: "panel-recovery-coordinator-v1", Source: source, Directory: w.identity, State: "prepared", Phases: phases, UpdatedAt: core.Now()}
		if err = w.save(j); err != nil {
			return j, err
		}
	} else if err != nil {
		return j, err
	}
	if !reflect.DeepEqual(j.Source, source) || len(j.Phases) != len(actions) {
		return j, errors.New("original coordinator input changed")
	}
	for i, a := range actions {
		if j.Phases[i].Name != a.Name || j.Phases[i].NotApplicable != a.NotApplicable {
			return j, errors.New("original coordinator order changed")
		}
	}
	for i, a := range actions {
		if err = ctx.Err(); err != nil {
			return j, err
		}
		if j.Phases[i].State == "complete" {
			if err = a.Verify(ctx); err != nil {
				return j, err
			}
			continue
		}
		j.State = "running"
		j.Phases[i].State = "running"
		j.UpdatedAt = core.Now()
		if err = w.save(j); err != nil {
			return j, err
		}
		if err = a.Apply(ctx); err == nil {
			err = a.Verify(ctx)
		}
		if err != nil {
			j.State = "needs_attention"
			j.UpdatedAt = core.Now()
			return j, errors.Join(err, w.save(j))
		}
		j.Phases[i].State = "complete"
		j.UpdatedAt = core.Now()
		// The last phase and overall completion publish in one durable receipt.
		if i == len(actions)-1 {
			j.State = "complete"
		}
		if err = w.save(j); err != nil {
			return j, err
		}
	}
	return j, nil
}
