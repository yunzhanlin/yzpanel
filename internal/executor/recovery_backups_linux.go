//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type RecoveryBackupsReport struct {
	SetID                                string `json:"set_id"`
	Scope                                string `json:"scope"`
	SnapshotSHA256                       string `json:"snapshot_sha256"`
	Members                              int    `json:"members"`
	BackupFilesVerified                  bool   `json:"backup_files_verified"`
	AllHistoryRestored                   bool   `json:"all_history_restored"`
	AllSnapshotRegisteredBackupsRestored bool   `json:"all_snapshot_registered_backups_restored"`
	WholeMachineRestored                 bool   `json:"whole_machine_restored"`
}

type recoveryBackupTarget struct {
	base, owner, name string
	metadata          []byte
}

func recoveryBackupDestination(m recoverySetMember) (recoveryBackupTarget, error) {
	var p recoveryBackupTarget
	var value any
	if m.System != nil && m.Kind != "system" {
		return p, errors.New("conflicting backup identity")
	}
	switch m.Kind {
	case "site":
		if m.Site == nil || !validSiteBackupIdentity(*m.Site) || m.Site.Format != "zip" || m.MySQL != nil || m.MariaDB != nil {
			return p, errors.New("invalid website backup member")
		}
		p.base, p.owner, p.name, value = siteBackups, m.Site.SiteID, m.Site.ID+".zip", m.Site
	case "database":
		if m.MySQL == nil || !validBackupIdentity(*m.MySQL) || m.Site != nil || m.MariaDB != nil {
			return p, errors.New("invalid MySQL backup member")
		}
		p.base, p.owner, p.name, value = mysqlBackups, m.MySQL.ServerID, m.MySQL.ID+".sql", m.MySQL
	case "mariadb":
		if m.MariaDB == nil || !validMariaDBBackup(*m.MariaDB) || m.Site != nil || m.MySQL != nil {
			return p, errors.New("invalid MariaDB backup member")
		}
		p.base, p.owner, p.name, value = mariadbBackupsRoot, m.MariaDB.InstanceID, m.MariaDB.ID+".sql", m.MariaDB
	case "system":
		if m.System == nil || !validRecoverySystemBackup(*m.System) || m.Site != nil || m.MySQL != nil || m.MariaDB != nil {
			return p, errors.New("invalid control backup member")
		}
		p.base, p.name = systemBackupDir, m.System.ID+".pbackup"
	default:
		return p, errors.New("unsupported backup member")
	}
	if m.Path != filepath.Join("backups", filepath.Base(p.base), p.owner, p.name) {
		return p, errors.New("backup member path differs from authenticated identity")
	}
	var err error
	if value != nil {
		p.metadata, err = json.Marshal(value)
	}
	return p, err
}

func recoveryBackupExisting(ctx context.Context, dir *os.File, name string, size int64, digest string) (bool, error) {
	f, err := openPrivateBackupFile(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return false, err
	}
	if before.Mode&07777 != 0600 || before.Gid != 0 || before.Size != size {
		return false, errors.New("existing recovery backup ownership or size differs; preserve it")
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, size+1)})
	if err != nil {
		return false, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return false, err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest || !sameRecoveryStageSource(before, after) {
		return false, errors.New("existing recovery backup content differs; preserve it")
	}
	return true, nil
}

// No named partial file: death before link leaves no destination; death after
// link leaves an authenticated complete file that the same operation verifies.
func recoveryBackupPublish(ctx context.Context, dir *os.File, name string, source io.Reader, size int64, digest string, step func(string) error) error {
	if filepath.Base(name) != name || name == "." || name == ".." || size < 0 || size > 4*1024*1024*1024 {
		return errors.New("invalid recovery backup destination")
	}
	exists, err := recoveryBackupExisting(ctx, dir, name, size, digest)
	if err != nil || exists {
		return err
	}
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "anonymous-recovery-backup")
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), &contextReader{ctx: ctx, r: io.LimitReader(source, size+1)})
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("recovery backup source changed before publication")
	}
	if err = f.Chown(0, 0); err == nil {
		err = f.Chmod(0600)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil && step != nil {
		err = step("before-publication")
	}
	if err == nil {
		// Publish this held anonymous inode in one syscall. AT_EMPTY_PATH
		// needs CAP_DAC_READ_SEARCH, which the constrained worker does not
		// receive. Linux open(2) documents this own-proc-fd equivalent. The
		// path is derived only from our still-open fd, never from a request.
		// No fallback/retry and no replacement of an existing target.
		err = unix.Linkat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd), int(dir.Fd()), name, unix.AT_SYMLINK_FOLLOW)
		if err != nil {
			err = fmt.Errorf("publish verified anonymous recovery file: %w", err)
		}
	}
	if err == nil {
		err = dir.Sync()
	}
	if err == nil && step != nil {
		err = step("after-publication")
	}
	return err
}

func recoveryBackupPreflight(ctx context.Context, m recoverySetMember, p recoveryBackupTarget) error {
	root, err := openPrivateBackupRoot(p.base)
	if err != nil {
		return err
	}
	defer root.Close()
	var dir *os.File
	if p.owner == "" {
		dir, err = openPrivateBackupRoot(p.base)
	} else {
		dir, err = openPrivateBackupChild(root, p.owner)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	// A deletion marker is never overridden or used as an excuse to resurrect.
	marker := ".deleted-" + strings.TrimSuffix(p.name, filepath.Ext(p.name)) + ".json"
	var st unix.Stat_t
	if err = unix.Fstatat(int(dir.Fd()), marker, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.New("recovery backup has a deletion marker; preserve it")
	}
	size, digest := recoveryMemberSizeHash(m)
	if _, err = recoveryBackupExisting(ctx, dir, p.name, size, digest); err != nil {
		return err
	}
	if len(p.metadata) == 0 {
		return nil
	}
	sum := sha256.Sum256(p.metadata)
	_, err = recoveryBackupExisting(ctx, dir, strings.TrimSuffix(p.name, filepath.Ext(p.name))+".json", int64(len(p.metadata)), hex.EncodeToString(sum[:]))
	return err
}

// Restores only the immutable archives selected by this authenticated set.
// It does not register substitutes for historical files absent from the set.
func RestoreRecoveryBackups(ctx context.Context, stage, passFile, coreWork string) (RecoveryBackupsReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryBackupsReport, error) {
		return restoreRecoveryBackupsPassword(ctx, stage, password, coreWork)
	})
}

func restoreRecoveryBackupsPassword(ctx context.Context, stage, password, coreWork string) (report RecoveryBackupsReport, err error) {
	if os.Geteuid() != 0 {
		return report, errors.New("recovery backup import requires root")
	}
	lock, err := recoveryBackupsLock()
	if err != nil {
		return report, err
	}
	defer lock.Close()
	active, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "--value")
	if err != nil || strings.TrimSpace(active) != "inactive" {
		return report, errors.New("stop Core before importing recovered backup files")
	}
	v, m, err := loadRecoveryArchiveInputsPassword(ctx, stage, password)
	if err != nil {
		return report, err
	}
	raw, err := readPrivateSystemRestoreFile(filepath.Join(coreWork, "core-recovery.json"), 64*1024)
	if err != nil {
		return report, err
	}
	var j coreRecoveryJournal
	if json.Unmarshal(raw, &j) != nil || j.Target != "/var/lib/panel" || j.Format != "panel-core-directory-transaction-v1" || j.Report.SnapshotSHA256 != v.digest || j.Report.Phase != "applied" || !j.Report.CoreMetadataApplied || j.Report.WholeMachineRestored {
		return report, errors.New("backup import requires this applied Core recovery transaction")
	}
	a, err := user.Lookup("panel")
	if err != nil {
		return report, err
	}
	uid, err := strconv.Atoi(a.Uid)
	if err != nil || uid < 1 {
		return report, errors.New("invalid Core owner")
	}
	live, err := readRecoveryTargetSQLite(ctx, "/var/lib/panel", uint32(uid))
	if err != nil {
		return report, err
	}
	liveDB, err := openRecoverySnapshot(ctx, live)
	if err != nil {
		return report, err
	}
	for _, table := range []string{"jobs", "runtime_jobs", "mysql_jobs", "schedule_runs", "mariadb_backup_jobs", "backup_collections"} {
		var count int
		err = liveDB.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE state IN ('queued','running','needs_attention')").Scan(&count)
		if err != nil || count != 0 {
			liveDB.Close()
			return report, errors.New("pending jobs block recovery backup import")
		}
	}
	if err = liveDB.Close(); err != nil {
		return report, err
	}
	liveBundle := v
	liveBundle.files = make(map[string][]byte, len(v.files))
	for name, data := range v.files {
		liveBundle.files[name] = data
	}
	liveBundle.files["var/lib/panel/panel.db"] = live
	_, candidates, err := recoveryScopeInventory(ctx, liveBundle, m.Scope)
	if err != nil {
		return report, err
	}
	registered, err := recoverySetMembers(candidates)
	if err != nil || !reflect.DeepEqual(registered, m.Members) {
		return report, errors.New("live backup registrations differ from this authenticated set")
	}
	// Validate every existing destination before creating even the first file.
	plans := make([]recoveryBackupTarget, len(m.Members))
	if m.Scope == recoveryHistoryScope {
		// The normal installer creates the private parent; a fresh target may
		// never have created a control backup and so lacks its system child.
		parent, e := openPrivateBackupRoot(filepath.Dir(systemBackupDir))
		if e != nil {
			return report, e
		}
		e = unix.Mkdirat(int(parent.Fd()), filepath.Base(systemBackupDir), 0700)
		if errors.Is(e, unix.EEXIST) {
			e = nil
		}
		e = errors.Join(e, parent.Sync(), parent.Close())
		if e != nil {
			return report, e
		}
	}
	for i, member := range m.Members {
		plans[i], err = recoveryBackupDestination(member)
		if err == nil {
			err = recoveryBackupPreflight(ctx, member, plans[i])
		}
		if err != nil {
			return report, err
		}
	}
	report.SetID, report.SnapshotSHA256 = m.ID, v.digest
	report.Scope = m.Scope
	for i, member := range m.Members {
		p := plans[i]
		var dir *os.File
		var e error
		if p.owner == "" {
			dir, e = openPrivateBackupRoot(p.base)
		} else {
			dir, e = createPrivateBackupDirectory(p.base, p.owner)
		}
		if e != nil {
			return report, e
		}
		source, e := openRecoveryStagedMember(ctx, stage, member)
		if e == nil {
			e = publishRecoveryArchiveMember(ctx, dir, p, member, source)
			e = errors.Join(e, source.Close())
		}
		e = errors.Join(e, dir.Close())
		if e != nil {
			return report, e
		}
		f, e := openRecoveryCandidate(ctx, candidates[i])
		if e != nil {
			return report, e
		}
		if e = f.Close(); e != nil {
			return report, e
		}
		report.Members++
	}
	report.BackupFilesVerified = true
	report.AllHistoryRestored = m.Scope == recoveryHistoryScope
	report.AllSnapshotRegisteredBackupsRestored = m.Scope == recoveryHistoryScope
	return report, nil
}

func publishRecoveryArchiveMember(ctx context.Context, dir *os.File, p recoveryBackupTarget, member recoverySetMember, source io.Reader) error {
	size, digest := recoveryMemberSizeHash(member)
	if err := recoveryBackupPublish(ctx, dir, p.name, source, size, digest, nil); err != nil {
		return err
	}
	if len(p.metadata) == 0 {
		return nil
	}
	sum := sha256.Sum256(p.metadata)
	return recoveryBackupPublish(ctx, dir, strings.TrimSuffix(p.name, filepath.Ext(p.name))+".json", bytes.NewReader(p.metadata), int64(len(p.metadata)), hex.EncodeToString(sum[:]), nil)
}

func recoveryBackupsLock() (*os.File, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, "run/panel-recovery-backups.lock", os.O_RDWR|os.O_CREATE|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err == nil && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1) {
		err = errors.New("unsafe recovery backup lock")
	}
	if err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
