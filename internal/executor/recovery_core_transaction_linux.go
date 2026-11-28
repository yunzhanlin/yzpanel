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
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The database and its encryption key must become visible together. Exchanging
// directories also retains the old WAL/SHM, without replaying it into the new DB.
// This transaction does not apply /etc, restore business data or start services.
type RecoveryCoreReport struct {
	SnapshotSHA256       string `json:"snapshot_sha256"`
	Phase                string `json:"phase"`
	CoreMetadataApplied  bool   `json:"core_metadata_applied"`
	WholeMachineRestored bool   `json:"whole_machine_restored"`
}

type coreRecoveryFile struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type coreRecoveryDirectory struct {
	Device   uint64                      `json:"device"`
	Inode    uint64                      `json:"inode"`
	UID      uint32                      `json:"uid"`
	GID      uint32                      `json:"gid"`
	Mode     uint32                      `json:"mode"`
	Files    map[string]coreRecoveryFile `json:"files"`
	Registry map[string]coreRecoveryFile `json:"registry,omitempty"`
}
type coreRecoveryJournal struct {
	Format string                `json:"format"`
	Target string                `json:"target"`
	Report RecoveryCoreReport    `json:"report"`
	Old    coreRecoveryDirectory `json:"old"`
	New    coreRecoveryDirectory `json:"new"`
}

func coreRecoverySnapshot(directory *os.File, uid, gid uint32, complete bool) (coreRecoveryDirectory, error) {
	var out coreRecoveryDirectory
	var ds unix.Stat_t
	if err := unix.Fstat(int(directory.Fd()), &ds); err != nil {
		return out, err
	}
	if ds.Mode&unix.S_IFMT != unix.S_IFDIR || ds.Uid != uid || ds.Gid != gid || ds.Mode&07777 != 0750 {
		return out, errors.New("unsafe Core directory ownership or mode")
	}
	out = coreRecoveryDirectory{Device: uint64(ds.Dev), Inode: ds.Ino, UID: uid, GID: gid, Mode: 0750, Files: map[string]coreRecoveryFile{}}
	// Reopen the held directory: ReadDir offsets must not affect later checks.
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	d := os.NewFile(uintptr(fd), "core-directory")
	defer d.Close()
	entries, err := d.ReadDir(6)
	if err != nil && err != io.EOF {
		return out, err
	}
	if len(entries) > 5 {
		return out, errors.New("unrecognized Core directory entries; preserve them")
	}
	for _, e := range entries {
		name := e.Name()
		if name == "app-registry" {
			out.Registry, err = coreRecoveryRegistrySnapshot(directory, uid, gid)
			if err != nil {
				return out, err
			}
			continue
		}
		if name != "panel.db" && name != "credential-key" && name != "panel.db-wal" && name != "panel.db-shm" {
			return out, errors.New("unrecognized Core directory entry; preserve it")
		}
		fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return out, err
		}
		f := os.NewFile(uintptr(fd), name)
		var before, after, named unix.Stat_t
		err = unix.Fstat(fd, &before)
		if err == nil && (before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Uid != uid || before.Gid != gid || before.Mode&07777 != 0600 || before.Size < 0 || before.Size > 128*1024*1024 || name == "credential-key" && before.Size != 32) {
			err = errors.New("unsafe Core file type, ownership or size")
		}
		h := sha256.New()
		var n int64
		if err == nil {
			n, err = io.Copy(h, io.LimitReader(f, before.Size+1))
		}
		if err == nil {
			err = unix.Fstat(fd, &after)
		}
		if err == nil {
			err = unix.Fstatat(int(d.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW)
		}
		if err == nil && (n != before.Size || !sameRecoveryStageSource(before, after) || named.Dev != after.Dev || named.Ino != after.Ino) {
			err = errors.New("Core file changed during inspection")
		}
		err = errors.Join(err, f.Close())
		if err != nil {
			return out, err
		}
		out.Files[name] = coreRecoveryFile{uint64(before.Dev), before.Ino, before.Mode & 07777, before.Uid, before.Gid, before.Size, hex.EncodeToString(h.Sum(nil))}
	}
	if complete && (out.Files["panel.db"].Inode == 0 || out.Files["credential-key"].Inode == 0) {
		return out, errors.New("Core database/key pair is incomplete")
	}
	return out, nil
}

func coreRecoveryOpenDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("Core recovery requires a canonical absolute path")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openRootPathNoLinks(root, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
}

func coreRecoverySave(work *os.File, j coreRecoveryJournal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	// A crash may leave the previous scratch file. It is not adopted or removed.
	f, err := os.CreateTemp("/proc/self/fd/"+strconv.Itoa(int(work.Fd())), ".journal-")
	if err != nil {
		return err
	}
	name := filepath.Base(f.Name())
	defer unix.Unlinkat(int(work.Fd()), name, 0)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = unix.Renameat(int(work.Fd()), name, int(work.Fd()), "core-recovery.json"); err != nil {
		return err
	}
	return work.Sync()
}

// checkpoint exists for process-interruption acceptance. Production passes nil.
func transactRecoveryCore(v verifiedSystemBundle, target, workspace string, uid, gid uint32, rollback bool, checkpoint func(string) error) (RecoveryCoreReport, error) {
	r := RecoveryCoreReport{SnapshotSHA256: v.digest}
	digest, digestErr := hex.DecodeString(v.digest)
	if digestErr != nil || len(digest) != 32 || len(v.files["var/lib/panel/credential-key"]) != 32 || len(v.files["var/lib/panel/panel.db"]) == 0 || !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return r, errors.New("invalid authenticated Core inputs")
	}
	if target == workspace || strings.HasPrefix(workspace, target+"/") || strings.HasPrefix(target, workspace+"/") {
		return r, errors.New("recovery workspace must be independent of Core data")
	}
	work, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return r, err
	}
	defer work.Close()
	parent, err := coreRecoveryOpenDirectory(filepath.Dir(target))
	if err != nil {
		return r, err
	}
	defer parent.Close()
	var ps unix.Stat_t
	if err = unix.Fstat(int(parent.Fd()), &ps); err != nil {
		return r, err
	}
	if ps.Uid != 0 || ps.Mode&0022 != 0 {
		return r, errors.New("Core parent must be root-owned and not writable by other accounts")
	}
	// Serialize different workspaces too. Locking the exchanged data directory
	// would lose this protection when its inode moves into the rollback area.
	guardFD, err := unix.Openat(int(parent.Fd()), "."+filepath.Base(target)+"-core-recovery.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return r, err
	}
	guard := os.NewFile(uintptr(guardFD), "core-recovery-parent-lock")
	defer guard.Close()
	guardInfo, err := guard.Stat()
	if err != nil || privateBackupEntry(guardInfo, false) != nil || guardInfo.Mode().Perm() != 0600 {
		return r, errors.New("unsafe Core parent lock")
	}
	if err = unix.Flock(guardFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return r, errors.New("Core directory recovery is already in progress")
	}
	defer unix.Flock(guardFD, unix.LOCK_UN)
	lockfd, err := unix.Openat(int(work.Fd()), "core-recovery.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return r, err
	}
	lock := os.NewFile(uintptr(lockfd), "core-recovery.lock")
	defer lock.Close()
	st, err := lock.Stat()
	if err != nil || privateBackupEntry(st, false) != nil || st.Mode().Perm() != 0600 {
		return r, errors.New("unsafe Core recovery lock")
	}
	if err = unix.Flock(lockfd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return r, errors.New("Core recovery workspace is busy")
	}
	defer unix.Flock(lockfd, unix.LOCK_UN)
	step := func(name string) error {
		if checkpoint != nil {
			return checkpoint(name)
		}
		return nil
	}
	openTarget := func() (*os.File, error) {
		fd, e := unix.Openat(int(parent.Fd()), filepath.Base(target), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, e
		}
		return os.NewFile(uintptr(fd), target), nil
	}
	readTarget := func() (coreRecoveryDirectory, error) {
		f, e := openTarget()
		if e != nil {
			return coreRecoveryDirectory{}, e
		}
		defer f.Close()
		return coreRecoverySnapshot(f, uid, gid, true)
	}
	j := coreRecoveryJournal{Format: "panel-core-directory-transaction-v1", Target: target, Report: r}
	raw, e := readPrivateSystemRestoreFile(filepath.Join(workspace, "core-recovery.json"), 64*1024)
	if e == nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&j) != nil || decoder.Decode(&struct{}{}) != io.EOF || j.Format != "panel-core-directory-transaction-v1" || j.Target != target || j.Report.SnapshotSHA256 != v.digest || j.Report.WholeMachineRestored || j.Old.UID != uid || j.Old.GID != gid || j.New.UID != uid || j.New.GID != gid {
			return r, errors.New("Core recovery journal does not match authenticated inputs")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return r, e
	} else {
		if rollback {
			return r, errors.New("Core rollback requires an existing transaction")
		}
		j.Old, err = readTarget()
		if err != nil {
			return r, err
		}
		if j.Old.Device != uint64(ps.Dev) {
			return r, errors.New("Core mount differs from its parent")
		}
		// Reserve an owned, empty replacement before publishing the journal.
		if err = unix.Mkdirat(int(work.Fd()), "replacement", 0700); err != nil {
			return r, err
		}
		fd, err := unix.Openat(int(work.Fd()), "replacement", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return r, err
		}
		f := os.NewFile(uintptr(fd), "replacement")
		err = f.Chown(int(uid), int(gid))
		if err == nil {
			err = f.Chmod(0750)
		}
		if err == nil {
			err = f.Sync()
		}
		if err == nil {
			j.New, err = coreRecoverySnapshot(f, uid, gid, false)
		}
		err = errors.Join(err, f.Close())
		if err != nil {
			return r, err
		}
		if j.New.Device != j.Old.Device {
			return r, errors.New("Core recovery workspace must be on the same filesystem")
		}
		j.Report.Phase = "preparing"
		if err = coreRecoverySave(work, j); err != nil {
			return r, err
		}
		if err = step("preparing"); err != nil {
			return j.Report, err
		}
	}
	if j.Report.Phase == "preparing" {
		if rollback {
			return j.Report, errors.New("preparation has not replaced the original Core directory")
		}
		actual, e := readTarget()
		if e != nil {
			return j.Report, e
		}
		if !reflect.DeepEqual(actual, j.Old) {
			return j.Report, errors.New("original Core data changed; preserve transaction")
		}
		fd, e := unix.Openat(int(work.Fd()), "replacement", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return j.Report, e
		}
		f := os.NewFile(uintptr(fd), "replacement")
		defer f.Close()
		partial, e := coreRecoverySnapshot(f, uid, gid, false)
		if e != nil {
			return j.Report, e
		}
		if partial.Device != j.New.Device || partial.Inode != j.New.Inode || len(partial.Files) > 2 || partial.Registry != nil || partial.Files["panel.db-wal"].Inode != 0 || partial.Files["panel.db-shm"].Inode != 0 {
			return j.Report, errors.New("replacement directory changed")
		}
		for _, name := range []string{"panel.db", "credential-key"} {
			data := v.files["var/lib/panel/"+name]
			sum := sha256.Sum256(data)
			if old, ok := partial.Files[name]; ok {
				if old.SHA256 != hex.EncodeToString(sum[:]) || old.Size != int64(len(data)) {
					return j.Report, errors.New("partial replacement differs; preserve it")
				}
				continue
			}
			fd, e := unix.Openat(int(f.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
			if e != nil {
				return j.Report, e
			}
			file := os.NewFile(uintptr(fd), name)
			_, e = file.Write(data)
			if e == nil {
				e = file.Chown(int(uid), int(gid))
			}
			if e == nil {
				e = file.Sync()
			}
			e = errors.Join(e, file.Close())
			if e != nil {
				return j.Report, e
			}
			if e = f.Sync(); e != nil {
				return j.Report, e
			}
			if e = step("written-" + name); e != nil {
				return j.Report, e
			}
		}
		j.New, err = coreRecoverySnapshot(f, uid, gid, true)
		if err != nil {
			return j.Report, err
		}
		j.Report.Phase = "prepared"
		if err = coreRecoverySave(work, j); err != nil {
			return j.Report, err
		}
		if err = step("prepared"); err != nil {
			return j.Report, err
		}
	}
	// Determine whether the atomic exchange happened before a process died.
	current, err := readTarget()
	if err != nil {
		return j.Report, err
	}
	fd, err := unix.Openat(int(work.Fd()), "replacement", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return j.Report, err
	}
	f := os.NewFile(uintptr(fd), "retained-directory")
	held, err := coreRecoverySnapshot(f, uid, gid, true)
	err = errors.Join(err, f.Close())
	if err != nil {
		return j.Report, err
	}
	before := reflect.DeepEqual(current, j.Old) && reflect.DeepEqual(held, j.New)
	after := reflect.DeepEqual(current, j.New) && reflect.DeepEqual(held, j.Old)
	if !before && !after {
		return j.Report, errors.New("Core or retained data changed; automatic exchange refused")
	}
	if len(j.New.Files) != 2 || j.New.Registry != nil {
		return j.Report, errors.New("replacement contains unexpected sidecars")
	}
	for _, name := range []string{"panel.db", "credential-key"} {
		body := v.files["var/lib/panel/"+name]
		sum := sha256.Sum256(body)
		if item := j.New.Files[name]; item.Size != int64(len(body)) || item.SHA256 != hex.EncodeToString(sum[:]) {
			return j.Report, errors.New("replacement no longer matches authenticated Core inputs")
		}
	}
	phase := j.Report.Phase
	if phase != "prepared" && phase != "applying" && phase != "applied" && phase != "rolling-back" && phase != "rolled-back" {
		return j.Report, errors.New("invalid Core recovery phase")
	}
	if phase == "applied" && !after || phase == "prepared" && !before || phase == "rolled-back" && !before {
		return j.Report, errors.New("Core recovery phase conflicts with directory identity")
	}
	if !rollback && (phase == "rolling-back" || phase == "rolled-back") {
		return j.Report, errors.New("rollback transaction cannot be applied again")
	}
	if rollback && before {
		if phase == "rolled-back" && !j.Report.CoreMetadataApplied {
			return j.Report, nil
		}
		j.Report.Phase = "rolled-back"
		j.Report.CoreMetadataApplied = false
		err = coreRecoverySave(work, j)
		return j.Report, err
	}
	if !rollback && after {
		if phase == "applied" && j.Report.CoreMetadataApplied {
			return j.Report, nil
		}
		j.Report.Phase = "applied"
		j.Report.CoreMetadataApplied = true
		err = coreRecoverySave(work, j)
		return j.Report, err
	}
	j.Report.Phase = "applying"
	if rollback {
		j.Report.Phase = "rolling-back"
	}
	if err = coreRecoverySave(work, j); err != nil {
		return j.Report, err
	}
	if err = step(j.Report.Phase); err != nil {
		return j.Report, err
	}
	if err = unix.Renameat2(int(parent.Fd()), filepath.Base(target), int(work.Fd()), "replacement", unix.RENAME_EXCHANGE); err != nil {
		return j.Report, err
	}
	if err = errors.Join(parent.Sync(), work.Sync()); err != nil {
		return j.Report, err
	}
	if err = step("exchanged"); err != nil {
		return j.Report, err
	}
	// Re-enter through the same pinned checks; external replacements are never
	// recursively deleted, adopted, or silently exchanged back.
	current, err = readTarget()
	if err != nil {
		return j.Report, err
	}
	expected := j.New
	if rollback {
		expected = j.Old
	}
	if !reflect.DeepEqual(current, expected) {
		return j.Report, errors.New("Core directory changed after exchange; preserve both directories")
	}
	fd, err = unix.Openat(int(work.Fd()), "replacement", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return j.Report, err
	}
	f = os.NewFile(uintptr(fd), "retained-directory")
	held, err = coreRecoverySnapshot(f, uid, gid, true)
	err = errors.Join(err, f.Close())
	if err != nil {
		return j.Report, err
	}
	expected = j.Old
	if rollback {
		expected = j.New
	}
	if !reflect.DeepEqual(held, expected) {
		return j.Report, errors.New("retained Core directory changed after exchange; preserve it")
	}
	j.Report.Phase = "applied"
	j.Report.CoreMetadataApplied = true
	if rollback {
		j.Report.Phase = "rolled-back"
		j.Report.CoreMetadataApplied = false
	}
	err = coreRecoverySave(work, j)
	return j.Report, err
}

// RestoreRecoveryCoreMetadata is root-only and offline. It deliberately keeps
// the service stopped: configuration, site files and service intent are separate
// recovery phases and must be ready before Core workers can resume.
func RestoreRecoveryCoreMetadata(ctx context.Context, bundle, passFile, work string, rollback bool) (RecoveryCoreReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryCoreReport, error) {
		return restoreRecoveryCoreMetadataPassword(ctx, bundle, password, work, rollback)
	})
}

func restoreRecoveryCoreMetadataPassword(ctx context.Context, bundle, password, work string, rollback bool) (RecoveryCoreReport, error) {
	var out RecoveryCoreReport
	if os.Geteuid() != 0 {
		return out, errors.New("Core metadata recovery requires root")
	}
	v, err := loadSystemRestoreBundlePassword(bundle, password)
	if err != nil {
		return out, err
	}
	if v.manifest.Arch != runtime.GOARCH {
		return out, errors.New("Core recovery architecture does not match target")
	}
	if _, _, err = recoverySnapshotInventory(ctx, v); err != nil {
		return out, err
	}
	active, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "--property=ActiveState", "--property=MainPID", "--property=ControlPID")
	if err != nil || !strings.Contains(active, "ActiveState=inactive\n") || !strings.Contains(active, "MainPID=0\n") || !strings.Contains(active, "ControlPID=0\n") {
		return out, errors.New("stop panel.service before Core metadata recovery")
	}
	account, err := user.Lookup("panel")
	if err != nil {
		return out, err
	}
	uid, e1 := strconv.Atoi(account.Uid)
	gid, e2 := strconv.Atoi(account.Gid)
	if e1 != nil || e2 != nil || uid < 1 || gid < 1 {
		return out, errors.New("invalid panel account")
	}
	if !rollback {
		raw, err := readRecoveryTargetSQLite(ctx, "/var/lib/panel", uint32(uid))
		if err != nil {
			return out, err
		}
		db, err := openRecoverySnapshot(ctx, raw)
		if err != nil {
			return out, err
		}
		defer db.Close()
		for _, table := range []string{"jobs", "runtime_jobs", "mysql_jobs"} {
			var n int
			if err = db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE state IN ('queued','running','needs_attention')").Scan(&n); err != nil || n != 0 {
				return out, errors.New("pending target jobs block Core metadata recovery")
			}
		}
		// Existing resources may only be the unchanged result of this transaction.
		if _, err = os.Lstat(filepath.Join(work, "core-recovery.json")); errors.Is(err, os.ErrNotExist) {
			for _, table := range []string{"sites", "mysql_servers", "mysql_databases", "mysql_accounts"} {
				var n int
				if err = db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
					return out, errors.New("Core metadata recovery requires a pristine installation")
				}
			}
		} else if err != nil {
			return out, err
		}
	}
	return transactRecoveryCore(v, "/var/lib/panel", work, uint32(uid), uint32(gid), rollback, nil)
}
