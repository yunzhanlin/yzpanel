//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func (s *Service) recoveryExecutionAvailable(ctx context.Context) bool {
	if s.Config.SystemRoot != "/" {
		return false
	}
	lease, err := recoveryWorkerInstalledLease()
	if err != nil {
		return false
	}
	defer lease.Close()
	return verifyRecoveryWorkerBootProgress(ctx) == nil
}

func recoveryWorkerCommand(id string, in RecoveryWorkerInput, output *os.File) (*exec.Cmd, error) {
	if !core.ValidID(id) || output == nil {
		return nil, errors.New("invalid recovery launch identity")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	if _, err = ReadRecoveryWorkerInput(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	cmd := exec.Command("/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect",
		"--unit="+recoveryWorkerUnit(id), "--property=UMask=0077", "--property=LimitCORE=0",
		"/opt/panel/current/bin/panel-executor", "--recovery-worker", id)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Stdin = bytes.NewReader(raw)
	// Real descriptors, not io.Discard's copy pipes: the worker's output must
	// remain writable after its original Executor and systemd-run invoker die.
	cmd.Stdout, cmd.Stderr = output, output
	return cmd, nil
}

func (s *Service) markRecoveryLaunchFailed(id, tokenHash string) {
	v, err := s.readRecoveryControl(id)
	if err != nil || v.TokenHash != tokenHash || v.Status.State != "queued" {
		return
	}
	v.Status.State = "needs_attention"
	v.Status.Error = "恢复工作进程未确认启动，请保留原编号和集合后检查。"
	v.Status.UpdatedAt = core.Now()
	_ = s.writeRecoveryControl(v)
}

type recoveryExecutionUnit struct {
	Unit string `json:"unit"`
}

func (s *Service) existingRecoveryExecution(id string, in core.RecoveryExecutionRequest, units []recoveryExecutionUnit) (core.RecoveryRunStatus, bool, error) {
	old, err := s.readRecoveryControl(id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return old.Status, true, err
	}
	same := err == nil && old.TokenHash == core.Hash(in.ProgressToken) && old.SnapshotSHA256 == in.SnapshotSHA256
	for _, unit := range units {
		other := strings.TrimSuffix(strings.TrimPrefix(unit.Unit, "panel-recovery-"), ".service")
		if !core.ValidID(other) || unit.Unit != recoveryWorkerUnit(other) {
			continue
		}
		if other == id && same {
			return old.Status, true, nil
		}
		return old.Status, true, errors.New("an original recovery worker is still active; retain its progress link")
	}
	// A queued receipt closes the gap before systemd publishes the unit. It
	// never grants permission for another spawn after an uncertain response.
	if err == nil && old.Status.State == "queued" {
		if same {
			return old.Status, true, nil
		}
		return old.Status, true, errors.New("original launch is uncertain; retain its original progress capability")
	}
	return old.Status, false, nil
}

func (s *Service) startRecoveryExecution(ctx context.Context, id string, in core.RecoveryExecutionRequest) (core.RecoveryRunStatus, error) {
	var empty core.RecoveryRunStatus
	if !core.ValidRecoveryExecutionRequest(id, in) || !s.recoveryExecutionAvailable(ctx) {
		return empty, errors.New("installed recovery execution is unavailable")
	}
	d, err := s.openRecoveryControl(true)
	if err != nil {
		return empty, err
	}
	lock, err := openRootPathNoLinksRootFile(d, "launch.lock")
	d.Close()
	if err != nil {
		return empty, err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return empty, errors.New("another recovery launch is being admitted")
	}
	// A systemd unit, not an old 'running' JSON flag, proves a live worker.
	raw, err := RunCommand(ctx, "/usr/bin/systemctl", "list-units", "--all", "--state=active,activating,deactivating", "--output=json", "--plain", "--no-legend", "panel-recovery-*.service")
	var units []recoveryExecutionUnit
	if err != nil || json.Unmarshal([]byte(raw), &units) != nil {
		return empty, errors.New("cannot inspect independent recovery workers")
	}
	if status, handled, e := s.existingRecoveryExecution(id, in, units); handled || e != nil {
		return status, e
	}
	w, err := s.openRecoveryImport(id, false)
	if err != nil {
		return empty, err
	}
	precheck := func() error {
		j, e := w.read()
		if e != nil || j.Status.State != "uploaded" || j.Completed == nil {
			return errors.New("original uploaded collection is unavailable")
		}
		p, e := w.readPrecheck(j)
		if e != nil || !p.Status.ReadyToApply || !core.RecoveryImportChecksPassed(p.Status) || p.Status.SnapshotSHA256 != in.SnapshotSHA256 || p.Status.TargetCheckedAt != in.PrecheckCheckedAt {
			return errors.New("original ready precheck differs; run it again")
		}
		return w.validatePrecheckSource(p)
	}()
	w.close() // The independent worker must acquire this same original lock.
	if precheck != nil {
		return empty, precheck
	}
	if old, e := s.readRecoveryControl(id); e == nil {
		if old.SnapshotSHA256 != in.SnapshotSHA256 || old.Status.State == "complete" {
			return empty, errors.New("original recovery is already complete or belongs to another snapshot")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	}
	status := core.RecoveryRunStatus{ID: id, State: "queued", Phases: []core.RecoveryRunPhase{}, EntryPaths: []string{}, UpdatedAt: core.Now(), ExpiresAt: time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339)}
	control := recoveryRunControl{Format: "panel-recovery-control-v1", TokenHash: core.Hash(in.ProgressToken), SnapshotSHA256: in.SnapshotSHA256, Status: status}
	if err = s.writeRecoveryControl(control); err != nil {
		return empty, err
	}
	output, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		s.markRecoveryLaunchFailed(id, control.TokenHash)
		return empty, err
	}
	defer output.Close()
	cmd, err := recoveryWorkerCommand(id, RecoveryWorkerInput{in.Passphrase, in.ProgressToken, in.SnapshotSHA256}, output)
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		s.markRecoveryLaunchFailed(id, control.TokenHash)
		return empty, err
	}
	go func() {
		if cmd.Wait() != nil {
			s.markRecoveryLaunchFailed(id, control.TokenHash)
		}
	}()
	return status, nil
}

func (s *Service) recoveryExecutionStart(w http.ResponseWriter, r *http.Request) {
	var in core.RecoveryExecutionRequest
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "unexpected recovery query"})
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	out, err := s.startRecoveryExecution(r.Context(), r.PathValue("id"), in)
	in.Passphrase, in.ProgressToken = "", ""
	if err != nil {
		respond(w, 409, map[string]string{"error": "原恢复执行尚未接受，请保留原任务并重新核对预检或进度。"})
		return
	}
	respond(w, 202, out)
}
