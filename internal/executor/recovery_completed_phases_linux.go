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
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Read an existing phase under its original lock. Unlike a reconstruction
// entry point this never creates a lock/journal or requires an empty Core DB.
func lockCompletedRecoveryPhase(work, lockName, journalName string, journal any) (release func(), err error) {
	release = func() {}
	if os.Geteuid() != 0 {
		return release, errors.New("completed recovery verification requires root")
	}
	anchor, err := openPrivateBackupRoot(work)
	if err != nil {
		return release, err
	}
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		anchor.Close()
		return release, err
	}
	var lock *os.File
	keep := false
	defer func() {
		if !keep {
			if lock != nil {
				lock.Close()
			}
			root.Close()
			anchor.Close()
		}
	}()
	lock, err = openRootPathNoLinks(root, lockName, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return release, err
	}
	info, err := lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		return release, errors.New("completed phase lock differs")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return release, errors.New("original component is being recovered")
	}
	f, err := openRootPathNoLinks(root, journalName, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return release, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 2<<20 {
		return release, errors.New("completed phase receipt differs")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 2<<20+1))
	if err != nil {
		return release, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || d.Decode(journal) != nil || d.Decode(new(any)) != io.EOF {
		return release, errors.New("completed phase receipt invalid")
	}
	keep = true
	return func() { lock.Close(); root.Close(); anchor.Close() }, nil
}

func verifyRecoveryMySQLPhasePassword(ctx context.Context, stage, password, work string) (RecoveryMySQLReport, error) {
	var j recoveryMySQLJournal
	_, m, p, err := loadRecoveryMySQLInputsPassword(ctx, stage, password)
	if err != nil {
		return j.Report, err
	}
	release, err := lockCompletedRecoveryPhase(work, "restore.lock", "mysql-reconstruction.json", &j)
	if err != nil {
		return j.Report, err
	}
	defer release()
	if !j.Report.MySQLReconstructed || j.Report.SetID != m.ID || j.Report.SnapshotSHA256 != m.Snapshot.SHA256 || j.Stage != stage || j.Servers == nil || j.Databases == nil {
		return j.Report, errors.New("original MySQL phase is incomplete or differs")
	}
	return verifyCompletedRecoveryMySQL(ctx, stage, p, j)
}

func verifyRecoveryMariaDBPhasePassword(ctx context.Context, stage, password, work string) (RecoveryMariaDBReport, error) {
	var j recoveryMariaDBJournal
	v, m, _, err := loadRecoveryMySQLInputsPassword(ctx, stage, password)
	if err != nil {
		return j.Report, err
	}
	p, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil {
		return j.Report, err
	}
	release, err := lockCompletedRecoveryPhase(work, "restore.lock", "mariadb-reconstruction.json", &j)
	if err != nil {
		return j.Report, err
	}
	defer release()
	if !j.Report.MariaDBReconstructed || j.Report.SetID != m.ID || j.Report.SnapshotSHA256 != m.Snapshot.SHA256 || j.Stage != stage || j.Instances == nil || j.Databases == nil {
		return j.Report, errors.New("original MariaDB phase is incomplete or differs")
	}
	return j.Report, verifyCompletedRecoveryMariaDB(ctx, stage, p, j)
}

func verifyRecoveryWebPhasePassword(ctx context.Context, stage, password, work string) (RecoveryWebReport, error) {
	var j recoveryWebJournal
	v, m, _, err := loadRecoveryMySQLInputsPassword(ctx, stage, password)
	if err != nil {
		return j.Report, err
	}
	p, err := buildRecoveryWebPlan(ctx, v, m)
	if err != nil {
		return j.Report, err
	}
	release, err := lockCompletedRecoveryPhase(work, "web-recovery.lock", "web-reconstruction.json", &j)
	if err != nil {
		return j.Report, err
	}
	defer release()
	if j.Stage != stage || j.Report.SetID != m.ID || j.Report.SnapshotSHA256 != m.Snapshot.SHA256 {
		return j.Report, errors.New("original website phase source differs")
	}
	return j.Report, verifyCompletedRecoveryWebAt(ctx, v, m, p, j, "/srv/panel/sites", recoveryWebConfigDigest)
}

func verifyCompletedRecoveryWebAt(ctx context.Context, v verifiedSystemBundle, m recoverySetManifest, p recoveryWebPlan, j recoveryWebJournal, sites string, digest func(string) (string, error)) error {
	if !j.Report.WebsitesReconstructed || j.Report.Phase != "websites_complete" || j.Report.ControlMetadataApplied || j.Report.SourceServiceIntentApplied || j.Report.WholeMachineRestored || j.Report.Sites != len(p.Sites) || j.Report.ArchivedSitesExcluded != m.ArchivedSitesExcluded || len(j.Sites) != len(p.Sites) {
		return errors.New("completed website phase coverage differs")
	}
	base, err := os.OpenRoot(sites)
	if err != nil {
		return err
	}
	defer base.Close()
	for _, site := range p.Sites {
		if err = ctx.Err(); err != nil {
			return err
		}
		state, ok := j.Sites[site.ID]
		if !ok || state.Phase != "complete" || state.UID == 0 || state.GID == 0 {
			return errors.New("completed website identity differs")
		}
		home, err := recoveryWebOwnedHome(base, site.ID, state)
		if err != nil {
			return err
		}
		actual, err := recoveryWebPublic(ctx, home, state)
		home.Close()
		if err != nil || actual != state.TreeSHA256 {
			return errors.New("completed website public data changed")
		}
		names := []string{filepath.Join("/etc/panel/sites-enabled", site.ID+".conf")}
		if site.PHPVersionID != "" {
			names = append(names, filepath.Join(phpConfigRoot, "bindings", site.ID+".json"), filepath.Join(phpConfigRoot, poolID(site), "fpm.conf"), filepath.Join(phpConfigRoot, poolID(site), "pool.json"))
		}
		if len(state.Configs) != len(names) {
			return errors.New("completed website configuration coverage differs")
		}
		for _, name := range names {
			want, ok := state.Configs[name]
			if !ok || !wafLogDigestValid(want) {
				return errors.New("completed website configuration receipt missing")
			}
			got, err := digest(name)
			if err != nil {
				return err
			}
			if got == want {
				continue
			}
			// A later authenticated WAF phase may replace a generated site block
			// with the original source block. Accept only those exact source bytes;
			// engine/policy verification remains a separate mandatory phase.
			source, ok := v.files[strings.TrimPrefix(name, "/")]
			if !ok {
				return errors.New("completed website configuration changed")
			}
			sum := sha256.Sum256(source)
			if got != hex.EncodeToString(sum[:]) {
				return errors.New("completed website configuration differs from both recorded and authenticated source")
			}
		}
	}
	return nil
}
