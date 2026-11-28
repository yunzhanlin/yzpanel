//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const wafRecoveredLogRoot = "/var/lib/panel-waf/recovered-history"
const wafRecoveredLogLimit = 64

type wafNativeLogRecoveryJournal struct {
	Format         string               `json:"format"`
	Phase          string               `json:"phase"`
	Report         WAFNativeLogReport   `json:"report"`
	Stage          string               `json:"stage"`
	StageIdentity  recoveryWAFDirectory `json:"stage_identity"`
	StageParent    recoveryWAFDirectory `json:"stage_parent"`
	TargetParent   recoveryWAFDirectory `json:"target_parent"`
	SourcePolicy   []byte               `json:"source_policy"`
	SourceManifest []byte               `json:"source_manifest"`
}

func nativeLogDirectoryIdentity(f *os.File) (recoveryWAFDirectory, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &st)
	return recoveryWAFDirectory{Device: uint64(st.Dev), Inode: st.Ino}, err
}

func nativeLogReadJournal(root *os.Root, name string) (wafNativeLogRecoveryJournal, error) {
	var j wafNativeLogRecoveryJournal
	f, err := openRootPathNoLinks(root, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return j, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 256<<10 {
		return j, errors.New("native log recovery receipt is not bounded private metadata")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (256<<10)+1))
	if err != nil || len(raw) > 256<<10 {
		return j, errors.New("native log recovery receipt size changed")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-native-log-recovery-v1" {
		return j, errors.New("native log recovery receipt invalid")
	}
	return j, nil
}

func nativeLogSaveJournal(root *os.Root, j wafNativeLogRecoveryJournal) error {
	raw, err := json.Marshal(j)
	if err != nil || len(raw) > 256<<10 {
		return errors.New("native log recovery receipt exceeds bounds")
	}
	return securityWrite(root, "native-log-recovery.json", raw, 0600, 0)
}

// Validate the entire directory, including names and indexes. Neither an
// extra executable nor an unowned temporary file becomes managed history.
func verifyNativeLogStage(ctx context.Context, root *os.Root, v verifiedSystemBundle, expected WAFNativeLogReport, receipt *wafNativeLogRecoveryJournal, fullDigest bool) ([]byte, error) {
	f, err := openRootPathNoLinks(root, "manifest.json", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > wafNativeLogManifestMax {
		f.Close()
		return nil, errors.New("native log staged manifest is not private bounded metadata")
	}
	raw, err := io.ReadAll(io.LimitReader(f, wafNativeLogManifestMax+1))
	f.Close()
	if err != nil {
		return nil, err
	}
	m, r, err := decodeWAFNativeLogManifest(raw, v)
	if err != nil || r.ManifestSHA256 != expected.ManifestSHA256 || r.ControlSHA256 != expected.ControlSHA256 || r.EngineJobID != expected.EngineJobID || r.Revision != expected.Revision || r.Archives != expected.Archives || r.PlainBytes != expected.PlainBytes || r.CurrentSnapshotBytes != expected.CurrentSnapshotBytes {
		return nil, errors.New("native log stage belongs to different authenticated history")
	}
	allowed := map[string]bool{"manifest.json": false}
	if len(m.Members) > 1 {
		allowed["archives"] = true
	}
	for _, entry := range m.Members {
		allowed[entry.Path] = false
		if entry.Archive != nil {
			allowed["archives/"+entry.Archive.ID+".json"] = false
		}
	}
	if receipt != nil {
		allowed["native-log-recovery.json"] = false
	}
	var visit func(string) error
	visit = func(dir string) error {
		directory, e := root.Open(dir)
		if e != nil {
			return e
		}
		entries, e := directory.ReadDir(-1)
		directory.Close()
		if e != nil {
			return e
		}
		for _, entry := range entries {
			name := entry.Name()
			if dir != "." {
				name = dir + "/" + name
			}
			want, ok := allowed[name]
			if !ok || entry.IsDir() != want || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("native log stage contains unknown or linked entries; preserve it")
			}
			file, e := openRootPathNoLinks(root, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			st, e := file.Stat()
			file.Close()
			mode := os.FileMode(0600)
			if want {
				mode = 0700
			}
			if e != nil || privateBackupEntry(st, want) != nil || st.Mode().Perm() != mode {
				return errors.New("native log stage owner/type/mode differs")
			}
			if want {
				if e = visit(name); e != nil {
					return e
				}
			}
		}
		return nil
	}
	if err = visit("."); err != nil {
		return nil, err
	}
	for _, entry := range m.Members {
		f, e := openRootPathNoLinks(root, entry.Path, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if e != nil {
			return nil, e
		}
		info, e := f.Stat()
		if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() != entry.Bytes {
			f.Close()
			return nil, errors.New("native log member identity or size changed")
		}
		if fullDigest {
			e = nativeLogCopyAt(ctx, f, io.Discard, entry, func(st *unix.Stat_t) error {
				check, err := openRootPathNoLinks(root, entry.Path, os.O_RDONLY|unix.O_NONBLOCK, 0)
				if err != nil {
					return err
				}
				defer check.Close()
				return unix.Fstat(int(check.Fd()), st)
			})
		}
		if e != nil {
			f.Close()
			return nil, e
		}
		f.Close()
		if entry.Archive != nil {
			index, e := readNativeLogStageBytes(root, "archives/"+entry.Archive.ID+".json", 1024)
			if e != nil || !bytes.Equal(index, entry.Index) {
				return nil, errors.New("native log original index changed")
			}
		}
	}
	if receipt != nil {
		current, e := nativeLogReadJournal(root, "native-log-recovery.json")
		if e != nil || !reflect.DeepEqual(current, *receipt) {
			return nil, errors.New("native log staged publication receipt differs")
		}
	}
	return raw, nil
}

func readNativeLogStageBytes(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := openRootPathNoLinks(root, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() > limit {
		return nil, errors.New("native log stage file is not bounded private metadata")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return nil, err
	}
	if !sameRecoveryStageSource(before, after) || int64(len(raw)) != info.Size() {
		return nil, errors.New("native log stage file changed while reading")
	}
	return raw, nil
}

// Publication is one no-replace directory rename. The exact directory inode
// and both parents are journaled before that boundary; replay never adopts an
// existing group, replaces current.log or modifies live archive governance.
func publishNativeLogHistory(ctx context.Context, v verifiedSystemBundle, report WAFNativeLogReport, stage, workspace, target string, step func(string) error) (WAFNativeLogReport, error) {
	if !filepath.IsAbs(stage) || filepath.Clean(stage) != stage || filepath.Dir(stage) == stage || stage == workspace {
		return report, errors.New("native log recovery requires a distinct canonical staged directory")
	}
	work, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return report, err
	}
	defer work.Close()
	lockfd, err := unix.Openat(int(work.Fd()), "native-log-recovery.lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return report, err
	}
	lock := os.NewFile(uintptr(lockfd), "native log recovery lock")
	defer lock.Close()
	li, err := lock.Stat()
	if err != nil || privateBackupEntry(li, false) != nil || li.Mode().Perm() != 0600 {
		return report, errors.New("native log recovery lock differs")
	}
	if err = unix.Flock(lockfd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return report, err
	}
	defer unix.Flock(lockfd, unix.LOCK_UN)
	wr, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(work.Fd())))
	if err != nil {
		return report, err
	}
	defer wr.Close()
	parent, err := nativeRecoveryDirectory(filepath.Dir(stage), 0700)
	if err != nil {
		return report, err
	}
	defer parent.Close()
	targetDir, err := nativeRecoveryDirectory(target, 0700)
	if err != nil {
		return report, err
	}
	defer targetDir.Close()
	pid, err := nativeLogDirectoryIdentity(parent)
	if err != nil {
		return report, err
	}
	tid, err := nativeLogDirectoryIdentity(targetDir)
	if err != nil {
		return report, err
	}
	if pid.Device != tid.Device {
		return report, errors.New("native log history stage and managed target must share a filesystem")
	}
	j, err := nativeLogReadJournal(wr, "native-log-recovery.json")
	if errors.Is(err, os.ErrNotExist) {
		if report.HistoryRestored || report.TargetCurrentLogReplaced || report.WholeMachineRestored || !wafLogDigestValid(report.CipherSHA256) {
			return report, errors.New("native log publication input report invalid")
		}
		var exists unix.Stat_t
		if e := unix.Fstatat(int(targetDir.Fd()), report.CipherSHA256, &exists, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
			return report, errors.New("managed native history already exists; refusing adoption")
		}
		entries, e := os.ReadDir(target)
		if e != nil || len(entries) >= wafRecoveredLogLimit {
			return report, errors.New("native history capacity reached")
		}
		src, e := nativeRecoveryDirectory(stage, 0700)
		if e != nil {
			return report, e
		}
		sid, e := nativeLogDirectoryIdentity(src)
		src.Close()
		if e != nil {
			return report, e
		}
		sr, e := os.OpenRoot(stage)
		if e != nil {
			return report, e
		}
		raw, e := verifyNativeLogStage(ctx, sr, v, report, nil, true)
		sr.Close()
		if e != nil {
			return report, e
		}
		j = wafNativeLogRecoveryJournal{Format: "panel-native-log-recovery-v1", Phase: "prepared", Report: report, Stage: stage, StageIdentity: sid, StageParent: pid, TargetParent: tid, SourcePolicy: v.files["etc/panel/security-apps/nginx-waf.json"], SourceManifest: raw}
		if err = nativeLogSaveJournal(wr, j); err != nil {
			return report, err
		}
		if step != nil {
			if err = step("prepared"); err != nil {
				return report, err
			}
		}
	} else if err != nil {
		return report, err
	}
	if j.Stage != stage || j.StageParent != pid || j.TargetParent != tid || j.Report.ControlSHA256 != report.ControlSHA256 || j.Report.CipherSHA256 != report.CipherSHA256 || j.Report.EngineJobID != report.EngineJobID || j.Report.Revision != report.Revision || j.Report.PlainBytes != report.PlainBytes || j.Report.Archives != report.Archives || !bytes.Equal(j.SourcePolicy, v.files["etc/panel/security-apps/nginx-waf.json"]) || j.Report.TargetCurrentLogReplaced || j.Report.WholeMachineRestored {
		return report, errors.New("native log recovery input/parents differ; preserve original receipt")
	}
	if j.Phase != "prepared" && j.Phase != "publishing" && j.Phase != "complete" {
		return report, errors.New("native log recovery phase invalid")
	}
	wantReport := report
	wantReport.HistoryRestored = j.Phase == "complete"
	if !reflect.DeepEqual(j.Report, wantReport) {
		return report, errors.New("native log receipt report differs from authenticated component")
	}
	// The group receipt records completion before the atomic visibility point.
	// Until rename it remains unreachable in the private stage; the work receipt
	// explicitly distinguishes prepared/publishing from the final commit.
	group := j
	group.Phase = "complete"
	group.Report.HistoryRestored = true
	if j.Phase == "prepared" {
		src, err := nativeRecoveryDirectory(stage, 0700)
		if err != nil {
			return report, err
		}
		sid, err := nativeLogDirectoryIdentity(src)
		src.Close()
		if err != nil || sid != j.StageIdentity {
			return report, errors.New("native log staged inode changed")
		}
		sr, err := os.OpenRoot(stage)
		if err != nil {
			return report, err
		}
		existing, e := nativeLogReadJournal(sr, "native-log-recovery.json")
		if errors.Is(e, os.ErrNotExist) {
			if _, e = verifyNativeLogStage(ctx, sr, v, report, nil, true); e == nil {
				e = nativeLogSaveJournal(sr, group)
			}
		} else if e == nil && !reflect.DeepEqual(existing, group) {
			e = errors.New("native log stage has a different publication receipt")
		}
		if e == nil {
			_, e = verifyNativeLogStage(ctx, sr, v, report, &group, true)
		}
		sr.Close()
		if e != nil {
			return report, e
		}
		j.Phase = "publishing"
		if err = nativeLogSaveJournal(wr, j); err != nil {
			return report, err
		}
		if step != nil {
			if err = step("publishing"); err != nil {
				return report, err
			}
		}
	}
	if j.Phase == "publishing" {
		if err = ctx.Err(); err != nil {
			return report, err
		}
		var dst unix.Stat_t
		err = unix.Fstatat(int(targetDir.Fd()), report.CipherSHA256, &dst, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			var src unix.Stat_t
			if err = unix.Fstatat(int(parent.Fd()), filepath.Base(stage), &src, unix.AT_SYMLINK_NOFOLLOW); err != nil || uint64(src.Dev) != j.StageIdentity.Device || src.Ino != j.StageIdentity.Inode || src.Mode&unix.S_IFMT != unix.S_IFDIR {
				return report, errors.New("native log staged inode changed before rename")
			}
			if err = unix.Renameat2(int(parent.Fd()), filepath.Base(stage), int(targetDir.Fd()), report.CipherSHA256, unix.RENAME_NOREPLACE); err != nil {
				return report, err
			}
			if err = errors.Join(parent.Sync(), targetDir.Sync()); err != nil {
				return report, err
			}
			if step != nil {
				if err = step("renamed"); err != nil {
					return report, err
				}
			}
		} else if err != nil || uint64(dst.Dev) != j.StageIdentity.Device || dst.Ino != j.StageIdentity.Inode || dst.Mode&unix.S_IFMT != unix.S_IFDIR {
			return report, errors.New("managed native history group inode differs")
		}
	}
	managed := filepath.Join(target, report.CipherSHA256)
	dir, err := nativeRecoveryDirectory(managed, 0700)
	if err != nil {
		return report, err
	}
	id, err := nativeLogDirectoryIdentity(dir)
	dir.Close()
	if err != nil || id != j.StageIdentity {
		return report, errors.New("managed native history identity changed")
	}
	root, err := os.OpenRoot(managed)
	if err != nil {
		return report, err
	}
	raw, err := verifyNativeLogStage(ctx, root, v, report, &group, true)
	root.Close()
	if err != nil || !bytes.Equal(raw, j.SourceManifest) {
		return report, errors.New("managed native history bytes changed")
	}
	if j.Phase == "complete" {
		return j.Report, nil
	}
	j.Phase = "complete"
	j.Report.HistoryRestored = true
	if err = nativeLogSaveJournal(wr, j); err != nil {
		return j.Report, err
	}
	return j.Report, nil
}

func RestoreWAFNativeLogHistory(ctx context.Context, component, control, passFile, stage, coreWork, workspace string) (WAFNativeLogReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (WAFNativeLogReport, error) {
		return restoreWAFNativeLogHistoryPassword(ctx, component, control, password, stage, coreWork, workspace)
	})
}

func restoreWAFNativeLogHistoryPassword(ctx context.Context, component, control, password, stage, coreWork, workspace string) (WAFNativeLogReport, error) {
	r, err := inspectWAFNativeLogHistoryPassword(ctx, component, control, password)
	if err != nil {
		return r, err
	}
	v, err := loadRecoveryServicesPassword(ctx, control, password, coreWork)
	if err != nil {
		return r, err
	}
	state, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "--value")
	if err != nil || strings.TrimSpace(state) != "inactive" {
		return r, errors.New("stop Core before native log history recovery")
	}
	s := nativeWAFService()
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return r, err
	}
	defer lock.Close()
	policy, err := readPrivateSystemRestoreFile(s.softwareManifestPath("nginx-waf"), 128<<10)
	if err != nil || !bytes.Equal(policy, v.files["etc/panel/security-apps/nginx-waf.json"]) {
		return r, errors.New("restored native WAF policy differs from log history source")
	}
	target := s.systemPath(wafRecoveredLogRoot)
	if err = s.wafBodyLogPrivateDirectory(target, true); err != nil {
		return r, err
	}
	if r.Format == wafNativeLogChainFormat {
		return publishNativeLogChain(ctx, v, r, stage, workspace, target, nil)
	}
	return publishNativeLogHistory(ctx, v, r, stage, workspace, target, nil)
}
