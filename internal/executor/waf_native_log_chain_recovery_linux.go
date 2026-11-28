//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
)

const nativeLogChainReceiptFormat = "panel-native-log-chain-recovery-v2"

type nativeLogChainJournal struct {
	Format        string               `json:"format"`
	Phase         string               `json:"phase"`
	Report        WAFNativeLogReport   `json:"report"`
	Stage         string               `json:"stage"`
	StageIdentity recoveryWAFDirectory `json:"stage_identity"`
	TargetParent  recoveryWAFDirectory `json:"target_parent"`
}

func nativeLogChainIdentity(path string) (recoveryWAFDirectory, error) {
	d, e := nativeRecoveryDirectory(path, 0700)
	if e != nil {
		return recoveryWAFDirectory{}, e
	}
	defer d.Close()
	return nativeLogDirectoryIdentity(d)
}

func nativeLogChainLayout(stage string, groups []nativeLogLogicalGroup) error {
	r, e := os.OpenRoot(stage)
	if e != nil {
		return e
	}
	defer r.Close()
	allowed := map[string]bool{"manifest.json": false, "primary": true, "recovered": true}
	visit := func(path string, names map[string]bool) error {
		d, e := r.Open(path)
		if e != nil {
			return e
		}
		defer d.Close()
		entries, e := d.ReadDir(-1)
		if e != nil {
			return e
		}
		for _, entry := range entries {
			dir, ok := names[entry.Name()]
			if !ok || entry.IsDir() != dir || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("native history chain has unknown staged entries")
			}
			name := entry.Name()
			if path != "." {
				name = path + "/" + name
			}
			f, e := openRootPathNoLinks(r, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			st, e := f.Stat()
			f.Close()
			mode := os.FileMode(0600)
			if dir {
				mode = 0700
			}
			if e != nil || privateBackupEntry(st, dir) != nil || st.Mode().Perm() != mode {
				return errors.New("native chain staged entry type/owner/mode differs")
			}
		}
		return nil
	}
	if e = visit(".", allowed); e != nil {
		return e
	}
	names := map[string]bool{}
	for _, g := range groups[1:] {
		names[g.report.CipherSHA256] = true
	}
	return visit("recovered", names)
}

func saveNativeLogChainJournal(work string, j nativeLogChainJournal) error {
	raw, e := json.Marshal(j)
	if e != nil {
		return e
	}
	root, e := os.OpenRoot(work)
	if e != nil {
		return e
	}
	defer root.Close()
	return securityWrite(root, "native-log-recovery.json", raw, 0600, 0)
}

func readNativeLogChainJournal(work string) (nativeLogChainJournal, error) {
	var j nativeLogChainJournal
	e := readRecoveryStrictJSON(filepath.Join(work, "native-log-recovery.json"), 256<<10, &j)
	if e == nil && (j.Format != nativeLogChainReceiptFormat || (j.Phase != "prepared" && j.Phase != "complete")) {
		e = errors.New("native chain publication receipt invalid")
	}
	return j, e
}

// All logical groups are validated before any publication. Each group then uses
// the existing inode-bound, no-replace publisher with its own durable journal.
// A crash between groups leaves a resumable chain, never an adopted directory.
func publishNativeLogChain(ctx context.Context, v verifiedSystemBundle, r WAFNativeLogReport, stage, work, target string, step func(string) error) (WAFNativeLogReport, error) {
	groups, e := readNativeLogChainStage(stage, v, r)
	if e != nil {
		return r, e
	}
	if !filepath.IsAbs(work) || filepath.Clean(work) != work || stage == work || !wafLogDigestValid(r.CipherSHA256) {
		return r, errors.New("native chain publication input invalid")
	}
	wr, e := openPrivateBackupRoot(work)
	if e != nil {
		return r, e
	}
	defer wr.Close()
	fd, e := unix.Openat(int(wr.Fd()), "native-log-chain.lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if e != nil {
		return r, e
	}
	lock := os.NewFile(uintptr(fd), "native history chain lock")
	defer lock.Close()
	st, e := lock.Stat()
	if e != nil || privateBackupEntry(st, false) != nil || st.Mode().Perm() != 0600 {
		return r, errors.New("native chain lock differs")
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return r, e
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	sid, e := nativeLogChainIdentity(stage)
	if e != nil {
		return r, e
	}
	tid, e := nativeLogChainIdentity(target)
	if e != nil {
		return r, e
	}
	if e = nativeLogChainLayout(stage, groups); e != nil {
		return r, e
	}
	j, e := readNativeLogChainJournal(work)
	if errors.Is(e, os.ErrNotExist) {
		entries, err := os.ReadDir(target)
		if err != nil {
			return r, err
		}
		if len(entries)+len(groups) > wafRecoveredLogLimit {
			return r, errors.New("native history chain would exceed managed capacity; no groups published")
		}
		for _, g := range groups {
			if _, err = os.Lstat(filepath.Join(target, g.report.CipherSHA256)); !errors.Is(err, os.ErrNotExist) {
				return r, errors.New("native chain target already exists; refusing adoption")
			}
			root, err := os.OpenRoot(filepath.Join(stage, g.prefix))
			if err != nil {
				return r, err
			}
			_, err = verifyNativeLogStage(ctx, root, g.v, g.report, nil, true)
			root.Close()
			if err != nil {
				return r, err
			}
		}
		j = nativeLogChainJournal{Format: nativeLogChainReceiptFormat, Phase: "prepared", Report: r, Stage: stage, StageIdentity: sid, TargetParent: tid}
		if e = saveNativeLogChainJournal(work, j); e != nil {
			return r, e
		}
	} else if e != nil {
		return r, e
	}
	want := j
	want.Phase = "prepared"
	want.Report.HistoryRestored = false
	expected := nativeLogChainJournal{Format: nativeLogChainReceiptFormat, Phase: "prepared", Report: r, Stage: stage, StageIdentity: sid, TargetParent: tid}
	if !reflect.DeepEqual(want, expected) {
		return r, errors.New("native chain receipt, stage or target identity differs")
	}
	for _, g := range groups {
		if g.report.CipherSHA256 == r.CipherSHA256 && g.prefix != "primary/" {
			return r, errors.New("native chain duplicate current carrier ID")
		}
	}
	if j.Phase == "complete" {
		if e = verifyNativeLogChain(ctx, v, r, work, target); e != nil {
			return r, e
		}
		return j.Report, nil
	}
	if e = os.MkdirAll(filepath.Join(work, "groups"), 0700); e != nil {
		return r, e
	}
	if _, e = nativeLogChainIdentity(filepath.Join(work, "groups")); e != nil {
		return r, e
	}
	for _, g := range groups {
		child := nativeLogChainWork(work, g)
		if e = os.Mkdir(child, 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return r, e
		}
		if _, e = publishNativeLogHistory(ctx, g.v, g.report, filepath.Join(stage, g.prefix), child, target, nil); e != nil {
			return r, e
		}
		if step != nil {
			if e = step(g.report.CipherSHA256); e != nil {
				return r, e
			}
		}
	}
	if e = verifyNativeLogChainGroups(ctx, groups, work, target); e != nil {
		return r, e
	}
	j.Phase = "complete"
	j.Report.HistoryRestored = true
	if e = saveNativeLogChainJournal(work, j); e != nil {
		return r, e
	}
	return j.Report, nil
}

func verifyNativeLogChainGroups(ctx context.Context, groups []nativeLogLogicalGroup, work, target string) error {
	for _, g := range groups {
		if e := verifyRecoveryNativeHistoryAt(ctx, g.v, g.report, nativeLogChainWork(work, g), target); e != nil {
			return e
		}
	}
	return nil
}

func verifyNativeLogChain(ctx context.Context, v verifiedSystemBundle, r WAFNativeLogReport, work, target string) error {
	j, e := readNativeLogChainJournal(work)
	if e != nil {
		return e
	}
	expected := r
	expected.HistoryRestored = true
	if j.Phase != "complete" || j.Report != expected {
		return errors.New("native chain recovery incomplete or differs")
	}
	sid, e := nativeLogChainIdentity(j.Stage)
	if e != nil || sid != j.StageIdentity {
		return errors.New("native chain staged envelope identity changed")
	}
	tid, e := nativeLogChainIdentity(target)
	if e != nil || tid != j.TargetParent {
		return errors.New("native chain target parent changed")
	}
	groups, e := readNativeLogChainStage(j.Stage, v, r)
	if e != nil {
		return e
	}
	if e = nativeLogChainLayout(j.Stage, groups); e != nil {
		return e
	}
	return verifyNativeLogChainGroups(ctx, groups, work, target)
}
