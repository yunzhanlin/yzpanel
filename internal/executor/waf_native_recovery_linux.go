//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type wafNativeRecoveryJournal struct {
	Format        string               `json:"format"`
	ControlSHA256 string               `json:"control_sha256"`
	CipherSHA256  string               `json:"cipher_sha256"`
	Record        wafEngineBuildRecord `json:"engine_record"`
	Phase         string               `json:"phase"`
	EngineDevice  uint64               `json:"engine_device,omitempty"`
	EngineInode   uint64               `json:"engine_inode,omitempty"`
	EngineParent  recoveryWAFDirectory `json:"engine_parent"`
	RecordParent  recoveryWAFDirectory `json:"record_parent"`
}

type wafNativeRecoveryTarget struct {
	engines string
	records string
	check   func(context.Context, wafEngineBuildRecord) error
	probe   func(context.Context, string, string) error
	step    func(string) error
}

func saveWAFNativeRecoveryJournal(root *os.Root, j wafNativeRecoveryJournal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return securityWrite(root, "native-engine-recovery.json", raw, 0600, 0)
}

func readWAFNativeRecoveryJournal(root *os.Root) (wafNativeRecoveryJournal, error) {
	var j wafNativeRecoveryJournal
	image, err := readSecurityImage(root, "native-engine-recovery.json")
	if err != nil || !image.Exists {
		if err == nil {
			err = os.ErrNotExist
		}
		return j, err
	}
	if image.Mode != 0600 || image.GID != 0 || len(image.Data) > 64<<10 {
		return j, errors.New("native WAF recovery journal is not private or bounded")
	}
	d := json.NewDecoder(bytes.NewReader(image.Data))
	d.DisallowUnknownFields()
	if err = d.Decode(&j); err != nil || d.Decode(new(any)) != io.EOF {
		return j, errors.New("native WAF recovery journal is invalid")
	}
	return j, nil
}

func nativeRecoveryDirectory(path string, mode os.FileMode) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid native WAF managed directory")
	}
	anchor, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer anchor.Close()
	f, err := openRootPathNoLinks(anchor, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || mode != 0700 && st.Gid != 0 || info.Mode().Perm() != mode {
			err = errors.New("native WAF managed directory ownership or permissions differ")
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// The two-file publication is journaled before each irreversible boundary.
// Interrupted publication retains the exact engine inode for the same recovery
// workspace. It never overwrites an unrelated engine or guesses ownership.
func restoreWAFNativeEngine(ctx context.Context, component, control, passFile, workspace string, target wafNativeRecoveryTarget) (WAFNativeBackupReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (WAFNativeBackupReport, error) {
		return restoreWAFNativeEnginePassword(ctx, component, control, password, workspace, target)
	})
}

func restoreWAFNativeEnginePassword(ctx context.Context, component, control, password, workspace string, target wafNativeRecoveryTarget) (report WAFNativeBackupReport, err error) {
	m, report, _, err := loadWAFNativeBackupPassword(ctx, component, control, password)
	if err != nil {
		return report, err
	}
	if !report.ArchitectureMatches || target.check == nil || target.probe == nil {
		return report, errors.New("native WAF recovery requires matching architecture and actual ABI checks")
	}
	if err = target.check(ctx, m.Record); err != nil {
		return report, err
	}
	work, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return report, err
	}
	defer work.Close()
	lockFD, err := unix.Openat(int(work.Fd()), "native-engine-recovery.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return report, err
	}
	lock := os.NewFile(uintptr(lockFD), "native WAF recovery lock")
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil {
		return report, errors.New("unsafe native recovery lock")
	}
	if err = acquireRuntimeBuildLock(ctx, lock); err != nil {
		return report, err
	}
	defer syscall.Flock(lockFD, syscall.LOCK_UN)
	root, err := os.OpenRoot(fmt.Sprint("/proc/self/fd/", work.Fd()))
	if err != nil {
		return report, err
	}
	defer root.Close()
	engines, err := nativeRecoveryDirectory(target.engines, 0755)
	if err != nil {
		return report, err
	}
	defer engines.Close()
	records, err := nativeRecoveryDirectory(target.records, 0700)
	if err != nil {
		return report, err
	}
	defer records.Close()
	var engineParent, recordParent, workParent unix.Stat_t
	if err = unix.Fstat(int(engines.Fd()), &engineParent); err != nil {
		return report, err
	}
	if err = unix.Fstat(int(records.Fd()), &recordParent); err != nil {
		return report, err
	}
	if err = unix.Fstat(int(work.Fd()), &workParent); err != nil {
		return report, err
	}
	if engineParent.Dev != workParent.Dev {
		return report, errors.New("native WAF recovery workspace must share the engine filesystem")
	}
	engineIdentity := recoveryWAFDirectory{Device: uint64(engineParent.Dev), Inode: engineParent.Ino}
	recordIdentity := recoveryWAFDirectory{Device: uint64(recordParent.Dev), Inode: recordParent.Ino}
	j, readErr := readWAFNativeRecoveryJournal(root)
	if errors.Is(readErr, os.ErrNotExist) {
		var st unix.Stat_t
		if e := unix.Fstatat(int(engines.Fd()), m.Record.JobID, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
			return report, errors.New("native WAF engine destination exists; preserve it")
		}
		if e := unix.Fstatat(int(records.Fd()), m.Record.JobID+".json", &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
			return report, errors.New("native WAF engine record exists; preserve it")
		}
		j = wafNativeRecoveryJournal{Format: "panel-native-waf-recovery-v1", ControlSHA256: m.ControlSHA256, CipherSHA256: report.CipherSHA256, Record: m.Record, Phase: "prepared", EngineParent: engineIdentity, RecordParent: recordIdentity}
		if err = saveWAFNativeRecoveryJournal(root, j); err != nil {
			return report, err
		}
	} else if readErr != nil {
		return report, readErr
	}
	if j.Format != "panel-native-waf-recovery-v1" || j.ControlSHA256 != m.ControlSHA256 || j.CipherSHA256 != report.CipherSHA256 || !reflect.DeepEqual(j.Record, m.Record) || j.EngineParent != engineIdentity || j.RecordParent != recordIdentity {
		return report, errors.New("native WAF recovery journal belongs to different authenticated inputs")
	}
	step := func(phase string) error {
		if target.step != nil {
			return target.step(phase)
		}
		return ctx.Err()
	}
	material := filepath.Join(workspace, "material")
	prefix := filepath.Join(target.engines, m.Record.JobID)
	if j.Phase == "prepared" {
		if _, e := os.Lstat(material); errors.Is(e, os.ErrNotExist) {
			if _, err = restoreWAFNativeMaterialPassword(ctx, component, control, password, material); err != nil {
				return report, err
			}
		} else if e != nil {
			return report, e
		}
		materialAnchor, e := openPrivateBackupRoot(material)
		if e != nil {
			return report, e
		}
		materialAnchor.Close()
		engineAnchor, e := nativeRecoveryDirectory(filepath.Join(material, "engine"), 0755)
		if e != nil {
			return report, e
		}
		engineAnchor.Close()
		if _, err = captureWAFNativeBackup(ctx, filepath.Join(material, "engine"), m.Record, m.ControlSHA256); err != nil {
			return report, err
		}
		if err = target.probe(ctx, filepath.Join(material, "engine"), workspace); err != nil {
			return report, err
		}
		if err = target.check(ctx, m.Record); err != nil {
			return report, err
		}
		s, e := os.Lstat(filepath.Join(material, "engine"))
		if e != nil {
			return report, e
		}
		st, ok := s.Sys().(*syscall.Stat_t)
		if !ok {
			return report, errors.New("native WAF material identity unavailable")
		}
		j.EngineDevice, j.EngineInode, j.Phase = uint64(st.Dev), st.Ino, "publishing-engine"
		if err = saveWAFNativeRecoveryJournal(root, j); err != nil {
			return report, err
		}
		if err = step(j.Phase); err != nil {
			return report, err
		}
	}
	if j.Phase == "publishing-engine" {
		var dst unix.Stat_t
		e := unix.Fstatat(int(engines.Fd()), m.Record.JobID, &dst, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(e, unix.ENOENT) {
			src, e := openPrivateBackupRoot(material)
			if e != nil {
				return report, e
			}
			var identity unix.Stat_t
			e = unix.Fstatat(int(src.Fd()), "engine", &identity, unix.AT_SYMLINK_NOFOLLOW)
			if e == nil && (uint64(identity.Dev) != j.EngineDevice || identity.Ino != j.EngineInode || identity.Mode&unix.S_IFMT != unix.S_IFDIR) {
				e = errors.New("native WAF staged engine identity changed")
			}
			if e == nil {
				e = unix.Renameat2(int(src.Fd()), "engine", int(engines.Fd()), m.Record.JobID, unix.RENAME_NOREPLACE)
			}
			e = errors.Join(e, src.Sync(), src.Close())
			if e != nil {
				return report, e
			}
			if err = engines.Sync(); err != nil {
				return report, err
			}
			if err = step("engine-renamed"); err != nil {
				return report, err
			}
		} else if e != nil {
			return report, e
		} else if uint64(dst.Dev) != j.EngineDevice || dst.Ino != j.EngineInode || dst.Mode&unix.S_IFMT != unix.S_IFDIR {
			return report, errors.New("native WAF managed engine is not this recovery inode; preserve it")
		}
		if _, err = captureWAFNativeBackup(ctx, prefix, m.Record, m.ControlSHA256); err != nil {
			return report, err
		}
		j.Phase = "publishing-record"
		if err = saveWAFNativeRecoveryJournal(root, j); err != nil {
			return report, err
		}
		if err = step(j.Phase); err != nil {
			return report, err
		}
	}
	if j.Phase == "publishing-record" || j.Phase == "complete" {
		var st unix.Stat_t
		if err = unix.Fstatat(int(engines.Fd()), m.Record.JobID, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || uint64(st.Dev) != j.EngineDevice || st.Ino != j.EngineInode {
			return report, errors.New("native WAF published engine identity changed")
		}
		if _, err = captureWAFNativeBackup(ctx, prefix, m.Record, m.ControlSHA256); err != nil {
			return report, err
		}
		if err = target.check(ctx, m.Record); err != nil {
			return report, err
		}
		// The final managed path must work without a staged library override.
		if err = target.probe(ctx, prefix, workspace); err != nil {
			return report, err
		}
		r, e := os.OpenRoot(fmt.Sprint("/proc/self/fd/", records.Fd()))
		if e != nil {
			return report, e
		}
		defer r.Close()
		name := m.Record.JobID + ".json"
		want, _ := json.Marshal(m.Record)
		actual, e := readSecurityImage(r, name)
		if e != nil {
			return report, e
		}
		if actual.Exists {
			if actual.Mode != 0600 || actual.GID != 0 || !bytes.Equal(actual.Data, want) {
				return report, errors.New("native WAF registered engine record differs; preserve it")
			}
		} else {
			if j.Phase == "complete" {
				return report, errors.New("completed native WAF engine record disappeared")
			}
			if err = publishRecoveryWAFFile(r, name, securityFileImage{Exists: true, Data: want, Mode: 0600}); err != nil {
				return report, err
			}
			if err = step("record-published"); err != nil {
				return report, err
			}
		}
		j.Phase = "complete"
		if err = saveWAFNativeRecoveryJournal(root, j); err != nil {
			return report, err
		}
		report.MaterialRestored, report.EngineInstalled, report.RestoredTreeSHA256 = true, true, m.Record.TreeSHA
		return report, work.Sync()
	}
	return report, errors.New("unknown native WAF recovery phase; preserve it")
}

func RestoreWAFNativeEngine(ctx context.Context, component, control, passFile, workspace string) (WAFNativeBackupReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (WAFNativeBackupReport, error) {
		return restoreWAFNativeEngineManagedPassword(ctx, component, control, password, workspace)
	})
}

func restoreWAFNativeEngineManagedPassword(ctx context.Context, component, control, password, workspace string) (WAFNativeBackupReport, error) {
	// Authenticate before creating even empty managed directories.
	m, report, _, err := loadWAFNativeBackupPassword(ctx, component, control, password)
	if err != nil {
		return report, err
	}
	if !report.ArchitectureMatches {
		return report, errors.New("native WAF recovery architecture differs")
	}
	work, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return report, err
	}
	work.Close()
	target := wafNativeRecoveryTarget{engines: wafNativeEngines, records: wafEngineJobs}
	target.check = func(ctx context.Context, record wafEngineBuildRecord) error {
		binary, err := nativeWAFService().nginxBinary()
		if err != nil || binary != record.NginxBinary {
			return errors.New("selected Nginx differs from authenticated native engine")
		}
		sha, err := wafNativeFileSHA(ctx, binary, 32<<20)
		if err != nil || sha != record.NginxSHA {
			return errors.New("actual Nginx program differs from authenticated native engine")
		}
		return nil
	}
	target.probe = func(ctx context.Context, prefix, work string) error {
		dir, err := os.MkdirTemp(work, ".native-recovery-abi-")
		if err != nil {
			return err
		}
		binary, err := nativeWAFService().nginxBinary()
		if err != nil {
			return err
		}
		staged := prefix != m.Record.Prefix
		return probeWAFNativeModuleLibrary(ctx, nativeWAFService(), binary, prefix, dir, staged)
	}
	lock, err := os.OpenFile("/var/lib/panel-executor/build.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return WAFNativeBackupReport{}, err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil {
		return WAFNativeBackupReport{}, errors.New("unsafe global native build lock")
	}
	if err = acquireRuntimeBuildLock(ctx, lock); err != nil {
		return WAFNativeBackupReport{}, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if err = target.check(ctx, m.Record); err != nil {
		return report, err
	}
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Dir(wafNativeEngines), 0755}, {wafNativeEngines, 0755}, {wafEngineJobs, 0700},
	} {
		if err = prepareNativeRecoveryDirectory(item.path, item.mode); err != nil {
			return report, err
		}
	}
	return restoreWAFNativeEnginePassword(ctx, component, control, password, workspace, target)
}

func prepareNativeRecoveryDirectory(name string, mode os.FileMode) error {
	var parent *os.File
	var err error
	if name == wafEngineJobs {
		// Installer StateDir is root:panel 0750; the child stays private.
		anchor, e := os.OpenRoot("/")
		if e != nil {
			return e
		}
		parent, err = openRootPathNoLinks(anchor, strings.TrimPrefix(filepath.Dir(name), "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
		anchor.Close()
		if err == nil {
			info, e := parent.Stat()
			if e != nil {
				err = e
			} else {
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || st.Uid != 0 || info.Mode().Perm() != 0750 {
					err = errors.New("native recovery StateDir is not installer-owned root 0750")
				}
			}
		}
	} else {
		parent, err = nativeRecoveryDirectory(filepath.Dir(name), 0755)
	}
	if err != nil {
		if parent != nil {
			parent.Close()
		}
		return err
	}
	defer parent.Close()
	var st unix.Stat_t
	if err = unix.Fstatat(int(parent.Fd()), filepath.Base(name), &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		if err = unix.Mkdirat(int(parent.Fd()), filepath.Base(name), uint32(mode)); err != nil {
			return err
		}
		fd, e := unix.Openat(int(parent.Fd()), filepath.Base(name), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), "new native recovery directory")
		err = errors.Join(f.Chown(0, 0), f.Chmod(mode), f.Sync(), f.Close(), parent.Sync())
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	dir, err := nativeRecoveryDirectory(name, mode)
	if err != nil {
		return err
	}
	return dir.Close()
}
