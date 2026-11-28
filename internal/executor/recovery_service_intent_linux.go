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
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type recoveryServiceIntentItem struct {
	Before   systemServiceState `json:"before"`
	Want     systemServiceState `json:"want"`
	Complete bool               `json:"complete"`
}
type recoveryServiceIntentJournal struct {
	Format         string                      `json:"format"`
	SnapshotSHA256 string                      `json:"snapshot_sha256"`
	Directory      recoveryWAFDirectory        `json:"directory"`
	Items          []recoveryServiceIntentItem `json:"items"`
	Complete       bool                        `json:"complete"`
}

func observeRecoveryService(ctx context.Context, run func(context.Context, string, ...string) (string, error), spec systemServiceSpec) (systemServiceState, error) {
	o, err := captureSystemServices(ctx, run, []systemServiceSpec{spec})
	if err != nil {
		return systemServiceState{}, err
	}
	return o.Capture.Services[0], nil
}

// Reconcile startup and active intent independently: disabled+active is valid,
// and enabled+stopped must stay stopped. No --now conflation is used.
func reconcileRecoveryService(ctx context.Context, want systemServiceState, run func(context.Context, string, ...string) (string, error)) error {
	actual, err := observeRecoveryService(ctx, run, want.systemServiceSpec)
	if err != nil {
		return err
	}
	if sameSystemServiceIntent(actual, want) {
		return nil
	}
	if actual.Present != want.Present {
		return errors.New("source/target managed service presence differs")
	}
	if want.ActiveState == "failed" {
		return errors.New("source service was failed; cannot claim it was restored by forcing another state")
	}
	command := func(action string, runtime bool) error {
		args := []string{action}
		if runtime {
			args = append(args, "--runtime")
		}
		args = append(args, "--", want.Unit)
		_, e := run(ctx, "/usr/bin/systemctl", args...)
		return e
	}
	if actual.Startup != want.Startup {
		// Moving between persistent/runtime enablement must remove the old
		// links first; adding runtime links cannot override persistent enablement.
		if actual.Startup == "enabled" || actual.Startup == "enabled-runtime" {
			switch want.Startup {
			case "enabled", "enabled-runtime", "disabled", "masked", "masked-runtime":
				if err = command("disable", actual.Startup == "enabled-runtime"); err != nil {
					return err
				}
				actual, err = observeRecoveryService(ctx, run, want.systemServiceSpec)
				if err != nil {
					return err
				}
			default:
				return errors.New("static/generated/alias service startup differs; preserve installed units")
			}
		}
		if strings.HasPrefix(actual.Startup, "masked") && !strings.HasPrefix(want.Startup, "masked") {
			if err = command("unmask", actual.Startup == "masked-runtime"); err != nil {
				return err
			}
			actual, err = observeRecoveryService(ctx, run, want.systemServiceSpec)
			if err != nil {
				return err
			}
		}
		if actual.Startup != want.Startup {
			switch want.Startup {
			case "enabled", "enabled-runtime":
				err = command("enable", want.Startup == "enabled-runtime")
			case "disabled":
				err = command("disable", false)
			case "masked", "masked-runtime":
				if actual.ActiveState != "inactive" {
					if err = command("stop", false); err != nil {
						return err
					}
				}
				err = command("mask", want.Startup == "masked-runtime")
			default:
				return errors.New("static/generated/alias service startup differs; preserve installed units")
			}
			if err != nil {
				return err
			}
		}
	}
	actual, err = observeRecoveryService(ctx, run, want.systemServiceSpec)
	if err != nil {
		return err
	}
	if !sameSystemServiceActiveIntent(actual, want) {
		switch want.ActiveState {
		case "active":
			err = command("start", false)
		case "inactive":
			err = command("stop", false)
		default:
			return errors.New("unsupported source active service state")
		}
		if err != nil {
			return err
		}
	}
	actual, err = observeRecoveryService(ctx, run, want.systemServiceSpec)
	if err != nil {
		return err
	}
	if !sameSystemServiceIntent(actual, want) {
		return errors.New("actual service state does not match authenticated source intent")
	}
	return nil
}

func recoveryServiceIntentOrder(states []systemServiceState) []systemServiceState {
	out := append([]systemServiceState{}, states...)
	priority := func(s systemServiceState) int {
		if s.Unit == "panel.service" {
			return 100
		}
		if s.Unit == "panel-gateway.service" {
			return 90
		}
		if s.Kind == "mysql" || s.Kind == "mariadb" {
			return 10
		}
		if s.Kind == "php" {
			return 20
		}
		if s.Unit == "nginx.service" || s.Unit == "panel-apache.service" {
			return 30
		}
		return 50
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := priority(out[i]), priority(out[j])
		if a == b {
			return out[i].Unit < out[j].Unit
		}
		return a < b
	})
	return out
}

func transactRecoveryServiceIntent(ctx context.Context, v verifiedSystemBundle, work string, run func(context.Context, string, ...string) (string, error), step func(string) error) (RecoveryServicesReport, error) {
	return transactRecoveryServiceIntentWithHooks(ctx, v, work, run, recoveryServiceIntentHooks{after: step})
}

type recoveryServiceIntentHooks struct {
	before            func(systemServiceState) error
	after             func(string) error
	independentWorker bool
}

func transactRecoveryServiceIntentWithHooks(ctx context.Context, v verifiedSystemBundle, work string, run func(context.Context, string, ...string) (string, error), hooks recoveryServiceIntentHooks) (RecoveryServicesReport, error) {
	var report RecoveryServicesReport
	if os.Geteuid() != 0 || v.manifest.ServiceState == nil || validateSystemServiceCapture(v.manifest.ServiceState, v.files) != nil || !wafLogDigestValid(v.digest) {
		return report, errors.New("service intent requires authenticated complete source capture")
	}
	anchor, err := openPrivateBackupRoot(work)
	if err != nil {
		return report, err
	}
	defer anchor.Close()
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		return report, err
	}
	defer root.Close()
	lock, err := openRootPathNoLinks(root, "service-intent.lock", os.O_CREATE|os.O_RDWR|unix.O_NONBLOCK, 0600)
	if err != nil {
		return report, err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		return report, errors.New("unsafe service intent lock")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return report, errors.New("service intent workspace is active")
	}
	identity, err := nativeLogDirectoryIdentity(anchor)
	if err != nil {
		return report, err
	}
	wants := recoveryServiceIntentOrder(v.manifest.ServiceState.Services)
	j := recoveryServiceIntentJournal{Format: "panel-recovery-service-intent-v1", SnapshotSHA256: v.digest, Directory: identity, Items: []recoveryServiceIntentItem{}}
	path := filepath.Join(work, "service-intent.json")
	if raw, e := readPrivateSystemRestoreFile(path, 4<<20); e == nil {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if validateWAFRotationJSONShape(raw) != nil || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-recovery-service-intent-v1" || j.SnapshotSHA256 != v.digest || j.Directory != identity || len(j.Items) != len(wants) {
			return report, errors.New("original service intent receipt differs")
		}
		unfinished := false
		for i, want := range wants {
			if j.Items[i].Want != want || j.Items[i].Before.systemServiceSpec != want.systemServiceSpec || unfinished && j.Items[i].Complete {
				return report, errors.New("original service intent changed")
			}
			if !j.Items[i].Complete {
				unfinished = true
			}
		}
		if j.Complete == unfinished {
			return report, errors.New("service intent completion differs from unit receipts")
		}
	} else if errors.Is(e, os.ErrNotExist) {
		// Observe and validate the entire source coverage before the first change.
		for _, want := range wants {
			actual, e := observeRecoveryService(ctx, run, want.systemServiceSpec)
			if e != nil {
				return report, e
			}
			if actual.Present != want.Present || want.ActiveState == "failed" && actual != want {
				return report, errors.New("source service requires external repair or different installed units")
			}
			if actual.ActiveState != "active" && actual.ActiveState != "inactive" && actual.ActiveState != "failed" {
				return report, errors.New("target service is transitioning; retry after it stabilizes")
			}
			if actual.Startup != want.Startup {
				switch want.Startup {
				case "enabled", "enabled-runtime", "disabled", "masked", "masked-runtime":
				default:
					return report, errors.New("source startup requires different installed unit metadata")
				}
			}
			if want.Unit == "panel-executor.service" && want.ActiveState != "active" && actual.ActiveState == "active" && !hooks.independentWorker {
				return report, errors.New("independent process handoff required before stopping recovery executor")
			}
			j.Items = append(j.Items, recoveryServiceIntentItem{Before: actual, Want: want})
		}
		if err = writeRecoveryServiceIntent(anchor, work, j); err != nil {
			return report, err
		}
	} else {
		return report, e
	}
	save := func() error { return writeRecoveryServiceIntent(anchor, work, j) }
	for i, item := range j.Items {
		if err = ctx.Err(); err != nil {
			return report, err
		}
		if item.Complete || j.Complete {
			actual, e := observeRecoveryService(ctx, run, item.Want.systemServiceSpec)
			if e != nil || !sameSystemServiceIntent(actual, item.Want) {
				return report, errors.New("completed service intent changed; do not restart it on replay")
			}
			continue
		}
		actual, e := observeRecoveryService(ctx, run, item.Want.systemServiceSpec)
		if e != nil {
			return report, e
		}
		if !serviceIntentContinuationAllowed(actual, item.Before, item.Want) {
			return report, errors.New("service intent changed outside original transaction")
		}
		if hooks.before != nil {
			if err = hooks.before(item.Want); err != nil {
				return report, err
			}
		}
		if err = reconcileRecoveryService(ctx, item.Want, run); err != nil {
			return report, err
		}
		if hooks.after != nil {
			if err = hooks.after(item.Want.Unit); err != nil {
				return report, err
			}
		}
		j.Items[i].Complete = true
		if i == len(j.Items)-1 {
			j.Complete = true
		}
		if err = save(); err != nil {
			return report, err
		}
	}
	if !j.Complete {
		return report, errors.New("service intent coverage was empty or incomplete")
	}
	report, err = compareRecoveryServices(ctx, v, run)
	if err != nil {
		return report, err
	}
	if report.Differences != 0 {
		return report, errors.New("service intent final verification differs")
	}
	report.SourceServiceIntentApplied = true
	return report, nil
}

func serviceIntentContinuationAllowed(actual, before, want systemServiceState) bool {
	if actual.systemServiceSpec != want.systemServiceSpec || actual.Present != want.Present {
		return false
	}
	if sameSystemServiceIntent(actual, before) || sameSystemServiceIntent(actual, want) {
		return true
	}
	activeOK := sameSystemServiceActiveIntent(actual, before) || sameSystemServiceActiveIntent(actual, want)
	startupOK := actual.Startup == before.Startup || actual.Startup == want.Startup
	// unmask is a durable intermediate step; its resolved startup state depends
	// on the already installed unit, which is verified again before completion.
	if strings.HasPrefix(before.Startup, "masked") && !strings.HasPrefix(want.Startup, "masked") && actual.Startup != "masked" && actual.Startup != "masked-runtime" {
		startupOK = true
	}
	if (before.Startup == "enabled" || before.Startup == "enabled-runtime") && (want.Startup == "enabled" || want.Startup == "enabled-runtime") && actual.Startup == "disabled" {
		startupOK = true
	}
	return activeOK && startupOK
}

func restoreRecoveryServicesPassword(ctx context.Context, bundle, password, coreWork, work string) (RecoveryServicesReport, error) {
	v, err := loadRecoveryServicesPassword(ctx, bundle, password, coreWork)
	if err != nil {
		return RecoveryServicesReport{}, err
	}
	return transactRecoveryServiceIntent(ctx, v, work, RunCommand, nil)
}

func writeRecoveryServiceIntent(anchor *os.File, work string, j recoveryServiceIntentJournal) error {
	named, err := openPrivateBackupRoot(work)
	if err != nil {
		return err
	}
	identity, err := nativeLogDirectoryIdentity(named)
	named.Close()
	if err != nil || identity != j.Directory {
		return errors.New("service intent directory replaced")
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(raw) > 4<<20 {
		return errors.New("service intent receipt exceeds bound")
	}
	name := ".service-intent-" + core.ID() + ".tmp"
	fd, err := unix.Openat(int(anchor.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(int(anchor.Fd()), name, 0)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = unix.Renameat(int(anchor.Fd()), name, int(anchor.Fd()), "service-intent.json"); err != nil {
		return err
	}
	return anchor.Sync()
}
