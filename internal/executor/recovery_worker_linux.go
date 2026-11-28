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
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type RecoveryWorkerInput struct {
	Passphrase     string `json:"passphrase"`
	ProgressToken  string `json:"progress_token"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
}

func ReadRecoveryWorkerInput(r io.Reader) (RecoveryWorkerInput, error) {
	var v RecoveryWorkerInput
	raw, e := io.ReadAll(io.LimitReader(r, 4097))
	if e != nil {
		return v, e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 4096 || validateWAFRotationJSONShape(raw) != nil || d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || validateBackupPassphrase(v.Passphrase) != nil || !core.ValidRecoveryProgressToken(v.ProgressToken) || !wafLogDigestValid(v.SnapshotSHA256) {
		return RecoveryWorkerInput{}, errors.New("invalid private recovery input")
	}
	return v, nil
}

func recoveryWorkerUnit(id string) string { return "panel-recovery-" + id + ".service" }

func requireRecoveryWorkerUnit(ctx context.Context, id string) error {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return errors.New("recovery worker requires root and original import identity")
	}
	group, e := os.ReadFile("/proc/self/cgroup")
	if e != nil {
		return e
	}
	found := false
	for _, line := range strings.Split(string(group), "\n") {
		if strings.HasSuffix(line, "/"+recoveryWorkerUnit(id)) {
			found = true
		}
	}
	pid, e := RunCommand(ctx, "/usr/bin/systemctl", "show", recoveryWorkerUnit(id), "-p", "MainPID", "--value")
	if !found || e != nil || strings.TrimSpace(pid) != strconv.Itoa(os.Getpid()) {
		return errors.New("recovery worker must be independently owned by its fixed systemd unit")
	}
	return nil
}

func RunRecoveryWorker(ctx context.Context, id string, in RecoveryWorkerInput) error {
	if e := requireRecoveryWorkerUnit(ctx, id); e != nil {
		return e
	}
	lease, e := recoveryWorkerInstalledLease()
	if e != nil {
		return e
	}
	defer lease.Close()
	if e = verifyRecoveryWorkerBootProgress(ctx); e != nil {
		return e
	}
	s := gatewayRootService()
	maintenance, e := s.backupRestoreMaintenanceLease(id, in.SnapshotSHA256)
	if e != nil {
		return e
	}
	defer maintenance.Close()
	return s.runRecoveryWorker(ctx, id, in)
}

func recoveryPhaseWorkspace(w *recoveryCoordinatorWork, name string) (string, error) {
	if !coordinatorPhaseName(name) {
		return "", errors.New("invalid component workspace")
	}
	if e := w.unchanged(); e != nil {
		return "", e
	}
	if e := unix.Mkdirat(int(w.anchor.Fd()), name, 0700); e != nil && !errors.Is(e, unix.EEXIST) {
		return "", e
	}
	if e := w.anchor.Sync(); e != nil {
		return "", e
	}
	p := filepath.Join(w.path, name)
	d, e := openPrivateBackupRoot(p)
	if e != nil {
		return "", e
	}
	d.Close()
	return p, nil
}

func requireRecoveryCoreStopped(ctx context.Context) error {
	state, e := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "-p", "MainPID", "-p", "ControlPID")
	if e != nil || !strings.Contains(state, "ActiveState=inactive\n") || !strings.Contains(state, "MainPID=0\n") || !strings.Contains(state, "ControlPID=0\n") {
		return errors.New("Core must be fully stopped during component recovery")
	}
	return nil
}

func (s *Service) runRecoveryWorker(ctx context.Context, id string, in RecoveryWorkerInput) (err error) {
	if s.Config.SystemRoot != "/" || !core.ValidID(id) || validateBackupPassphrase(in.Passphrase) != nil || !core.ValidRecoveryProgressToken(in.ProgressToken) || !wafLogDigestValid(in.SnapshotSHA256) {
		return errors.New("invalid independent recovery request")
	}
	control := recoveryRunControl{Format: "panel-recovery-control-v1", TokenHash: core.Hash(in.ProgressToken), SnapshotSHA256: in.SnapshotSHA256, Status: core.RecoveryRunStatus{ID: id, State: "authenticating", UpdatedAt: core.Now(), ExpiresAt: time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339), EntryPaths: []string{}, Phases: []core.RecoveryRunPhase{}}}
	if old, e := s.readRecoveryControl(id); e == nil {
		if old.SnapshotSHA256 != in.SnapshotSHA256 {
			return errors.New("original worker control source differs")
		}
		// A resumed, independently authenticated root invocation issues a new
		// finite progress capability; it never grants administrator privileges.
		control.Status.EntryPaths = old.Status.EntryPaths
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if err = s.writeRecoveryControl(control); err != nil {
		return err
	}
	publish := func() error { control.Status.UpdatedAt = core.Now(); return s.writeRecoveryControl(control) }
	defer func() {
		if err != nil {
			control.Status.State = "needs_attention"
			control.Status.Error = "恢复任务未完成，请保留原集合并使用原编号续接。"
			_ = publish()
		}
	}()
	imported, err := s.openRecoveryImport(id, false)
	if err != nil {
		return err
	}
	defer imported.close()
	source, release, err := imported.authenticateCoordinatorSource(ctx, in.Passphrase)
	if err != nil {
		return err
	}
	defer release()
	if source.SnapshotSHA256 != in.SnapshotSHA256 {
		return errors.New("authenticated original snapshot differs")
	}
	stage := filepath.Join(imported.path, "stage-work/staged")
	bundle := filepath.Join(stage, "control.pbackup")
	v, m, err := loadRecoveryArchiveInputsPassword(ctx, stage, in.Passphrase)
	if err != nil {
		return err
	}
	if m.Scope != recoverySetScope {
		return errors.New("only an authenticated running business collection may be applied")
	}
	if err = verifyRecoverySourceQuiescent(ctx, v); err != nil {
		return err
	}
	_, err = buildRecoveryWebPlan(ctx, v, m)
	if err != nil {
		return err
	}
	mysql, err := buildRecoveryMySQLPlan(ctx, v, m)
	if err != nil {
		return err
	}
	maria, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil {
		return err
	}
	certs, err := buildRecoveryCertificatePlan(ctx, v)
	if err != nil {
		return err
	}
	evidence, evidenceManifest, err := buildRecoveryEvidencePlan(ctx, v)
	if err != nil {
		return err
	}
	if v.manifest.ServiceState == nil || validateSystemServiceCapture(v.manifest.ServiceState, v.files) != nil {
		return errors.New("complete authenticated source service intent is required")
	}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return err
	}
	access, err := (&core.Store{DB: db}).PanelAccess()
	db.Close()
	if err != nil {
		return err
	}
	if access.HTTPEnabled {
		control.Status.EntryPaths = append(control.Status.EntryPaths, "/"+access.HTTPEntry+"/")
	}
	if access.HTTPSEnabled {
		control.Status.EntryPaths = append(control.Status.EntryPaths, "/")
	}
	if len(control.Status.EntryPaths) > 2 {
		control.Status.EntryPaths = control.Status.EntryPaths[len(control.Status.EntryPaths)-2:]
	}
	var native *wafNativeBackupManifest
	var nativeReport WAFNativeBackupReport
	var history WAFNativeLogReport
	enginePath, historyPath := "", ""
	if len(m.NativeWAF) > 0 {
		enginePath = filepath.Join(stage, m.NativeWAF[0].Path)
		historyPath = filepath.Join(stage, m.NativeWAF[1].Path)
		n, r, _, e := loadWAFNativeBackupPassword(ctx, enginePath, bundle, in.Passphrase)
		if e != nil {
			return e
		}
		native = &n
		nativeReport = r
		actual, e := wafNativeFileSHA(ctx, n.Record.NginxBinary, 32<<20)
		if e != nil || actual != n.Record.NginxSHA {
			return errors.New("target Nginx binary differs from authenticated native engine")
		}
		history, err = inspectWAFNativeLogHistoryPassword(ctx, historyPath, bundle, in.Passphrase)
		if err != nil {
			return err
		}
	}
	w, err := s.openRecoveryCoordinator(id)
	if err != nil {
		return err
	}
	defer w.close()
	existing, readErr := w.read()
	fresh := errors.Is(readErr, os.ErrNotExist)
	if readErr != nil && !fresh {
		return readErr
	}
	if !fresh && existing.Source.SnapshotSHA256 != source.SnapshotSHA256 {
		return errors.New("original coordinator source changed")
	}
	freshGate := func() error {
		p, e := s.buildImportPrecheck(ctx, id, stage, in.Passphrase)
		if e != nil {
			return e
		}
		for _, c := range p.Checks {
			if c.Code != "restore_coordinator" && c.Status != "pass" {
				return errors.New("fresh target or exact runtime preflight is blocked")
			}
		}
		return nil
	}
	if fresh {
		if err = freshGate(); err != nil {
			return err
		}
	}
	var guard *recoveryActiveGuard
	defer func() {
		if guard != nil {
			guard.close()
		}
	}()
	servicesStarted := false
	if !fresh {
		for _, p := range existing.Phases {
			if p.Name == "services" && p.State != "pending" {
				servicesStarted = true
			}
		}
	}
	quiesce := func(c context.Context) error {
		if existing.State == "complete" || servicesStarted {
			return nil
		}
		if guard == nil {
			guard, err = s.armRecoveryActiveGuard(id, source.SnapshotSHA256)
			if err != nil {
				return err
			}
		}
		if _, e := RunCommand(c, "/usr/bin/systemctl", "stop", "--", "panel.service"); e != nil {
			return e
		}
		if e := requireRecoveryCoreStopped(c); e != nil {
			return e
		}
		if e := startManagedRecoveryProgress(c, id, in.ProgressToken); e != nil {
			return e
		}
		if fresh {
			if e := freshGate(); e != nil {
				return e
			}
		}
		return nil
	}
	w.observe = func(j recoveryCoordinatorJournal) error {
		control.Status.State = j.State
		if j.State == "prepared" {
			control.Status.State = "running"
		}
		control.Status.Phases = []core.RecoveryRunPhase{}
		for _, p := range j.Phases {
			control.Status.Phases = append(control.Status.Phases, core.RecoveryRunPhase{Name: p.Name, State: p.State, NotApplicable: p.NotApplicable})
		}
		return publish()
	}
	if !fresh {
		if err = w.observe(existing); err != nil {
			return err
		}
	}
	if servicesStarted && existing.State != "complete" && requireRecoveryCoreStopped(ctx) == nil {
		if _, e := os.Lstat(recoveryActivePath); e == nil {
			guard, err = s.armRecoveryActiveGuard(id, source.SnapshotSHA256)
			if err != nil {
				return err
			}
			if err = startManagedRecoveryProgress(ctx, id, in.ProgressToken); err != nil {
				return err
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	s.recoveryAccessVerifier = func(c context.Context, a core.PanelAccess) error {
		if requireRecoveryCoreStopped(c) == nil {
			return verifyRecoveryGateway(c, a, id, in.ProgressToken)
		}
		return verifyGatewayAccessOrdinary(c, a)
	}
	path := func(name string) string { return filepath.Join(w.path, name) }
	withWork := func(name string, fn func(string) error) func(context.Context) error {
		return func(context.Context) error {
			p, e := recoveryPhaseWorkspace(w, name)
			if e != nil {
				return e
			}
			return fn(p)
		}
	}
	noop := func(context.Context) error { return nil }
	actions := []recoveryCoordinatorAction{{Name: "quiesce", Apply: quiesce, Verify: func(c context.Context) error {
		j, e := w.read()
		if e != nil {
			return e
		}
		for _, p := range j.Phases {
			if p.Name == "services" && p.State != "pending" {
				return nil
			}
		}
		if !fresh {
			if e := quiesce(c); e != nil {
				return e
			}
		}
		return requireRecoveryCoreStopped(c)
	}}}
	actions = append(actions,
		recoveryCoordinatorAction{Name: "mysql", NotApplicable: len(mysql.Servers) == 0, Apply: withWork("mysql", func(p string) error { _, e := restoreRecoveryMySQLPassword(ctx, stage, in.Passphrase, p); return e }), Verify: func(c context.Context) error {
			_, e := verifyRecoveryMySQLPhasePassword(c, stage, in.Passphrase, path("mysql"))
			return e
		}},
		recoveryCoordinatorAction{Name: "mariadb", NotApplicable: len(maria.Instances) == 0, Apply: withWork("mariadb", func(p string) error { _, e := restoreRecoveryMariaDBPassword(ctx, stage, in.Passphrase, p); return e }), Verify: func(c context.Context) error {
			_, e := verifyRecoveryMariaDBPhasePassword(c, stage, in.Passphrase, path("mariadb"))
			return e
		}},
		recoveryCoordinatorAction{Name: "web", Apply: withWork("web", func(p string) error { _, e := restoreRecoveryWebPassword(ctx, stage, in.Passphrase, p); return e }), Verify: func(c context.Context) error {
			_, e := verifyRecoveryWebPhasePassword(c, stage, in.Passphrase, path("web"))
			return e
		}},
		recoveryCoordinatorAction{Name: "waf-engine", NotApplicable: native == nil, Apply: withWork("waf-engine", func(p string) error {
			_, e := restoreWAFNativeEngineManagedPassword(ctx, enginePath, bundle, in.Passphrase, p)
			return e
		}), Verify: func(c context.Context) error {
			return verifyRecoveryNativeEngine(c, enginePath, bundle, in.Passphrase, path("waf-engine"))
		}},
		recoveryCoordinatorAction{Name: "core", Apply: withWork("core", func(p string) error {
			_, e := restoreRecoveryCoreMetadataPassword(ctx, bundle, in.Passphrase, p, false)
			return e
		}), Verify: func(c context.Context) error {
			return verifyRecoveryCorePhasePassword(c, bundle, in.Passphrase, path("core"))
		}},
		recoveryCoordinatorAction{Name: "authentication", Apply: withWork("authentication", func(p string) error {
			return applyRecoveryAuthentication(ctx, v, p)
		}), Verify: func(c context.Context) error {
			return verifyRecoveryAuthentication(c, v, path("authentication"))
		}},
		recoveryCoordinatorAction{Name: "certificates", NotApplicable: len(certs) == 0, Apply: func(c context.Context) error {
			_, e := restoreRecoveryCertificatesPassword(c, bundle, in.Passphrase, path("core"))
			return e
		}, Verify: func(c context.Context) error {
			return verifyRecoveryCertificateFiles(c, "/etc/panel/certificates", certs)
		}},
		recoveryCoordinatorAction{Name: "backups", NotApplicable: len(m.Members) == 0, Apply: func(c context.Context) error {
			_, e := restoreRecoveryBackupsPassword(c, stage, in.Passphrase, path("core"))
			return e
		}, Verify: func(c context.Context) error { return verifyRecoveryBackupFiles(c, v, m) }},
		recoveryCoordinatorAction{Name: "waf-policy", NotApplicable: len(v.files["etc/panel/security-apps/nginx-waf.json"]) == 0, Apply: withWork("waf-policy", func(p string) error {
			if native != nil {
				_, e := restoreWAFNativePolicyPassword(ctx, enginePath, bundle, in.Passphrase, path("core"), p)
				return e
			}
			_, e := restoreRecoveryWAFPassword(ctx, bundle, in.Passphrase, path("core"), p)
			return e
		}), Verify: func(c context.Context) error {
			return verifyRecoveryWAFPolicy(c, v, native, nativeReport.CipherSHA256, path("waf-policy"))
		}},
		recoveryCoordinatorAction{Name: "waf-history", NotApplicable: native == nil, Apply: withWork("waf-history", func(p string) error {
			staged := filepath.Join(p, "staged")
			if _, e := os.Lstat(filepath.Join(p, "native-log-recovery.json")); errors.Is(e, os.ErrNotExist) {
				if _, e = os.Lstat(staged); errors.Is(e, os.ErrNotExist) {
					if _, e = stageWAFNativeLogHistoryPassword(ctx, historyPath, bundle, in.Passphrase, staged); e != nil {
						return e
					}
				} else if e != nil {
					return e
				}
			} else if e != nil {
				return e
			}
			_, e := restoreWAFNativeLogHistoryPassword(ctx, historyPath, bundle, in.Passphrase, staged, path("core"), p)
			return e
		}), Verify: func(c context.Context) error { return verifyRecoveryNativeHistory(c, v, history, path("waf-history")) }},
		recoveryCoordinatorAction{Name: "evidence", Apply: func(c context.Context) error {
			_, e := retainRecoveryEvidencePassword(c, bundle, in.Passphrase, path("core"))
			return e
		}, Verify: func(c context.Context) error {
			return verifyRecoveryEvidenceFiles(c, filepath.Join(recoveryEvidenceRoot, v.digest), evidence, evidenceManifest)
		}},
		recoveryCoordinatorAction{Name: "access", Apply: func(c context.Context) error {
			_, e := s.restoreRecoveryAccessPassword(c, bundle, in.Passphrase, path("core"))
			return e
		}, Verify: func(c context.Context) error {
			b, e := gatewayRead(s.systemPath(panelAccessConfig), 256<<10)
			if e != nil {
				return e
			}
			want, e := renderPanelAccess(access)
			if e != nil || string(b) != want {
				return errors.New("restored access renderer differs")
			}
			return s.verifyGatewayAccess(c, access)
		}},
		recoveryCoordinatorAction{Name: "services", Apply: withWork("services", func(p string) error {
			if e := verifyRecoveryCorePhasePassword(ctx, bundle, in.Passphrase, path("core")); e != nil {
				return e
			}
			control.Status.DataApplied = true
			if e := publish(); e != nil {
				return e
			}
			_, e := transactRecoveryServiceIntentWithHooks(ctx, v, p, RunCommand, recoveryServiceIntentHooks{independentWorker: true, before: func(want systemServiceState) error {
				if want.Unit == "panel.service" {
					if guard != nil {
						if e := stopManagedRecoveryProgress(ctx); e != nil {
							return e
						}
						if e := guard.clear(); e != nil {
							return e
						}
						guard.close()
						guard = nil
					}
				}
				return nil
			}})
			return e
		}), Verify: func(c context.Context) error {
			r, e := compareRecoveryServices(c, v, RunCommand)
			if e == nil && r.Differences != 0 {
				return errors.New("completed service intent differs")
			}
			return e
		}},
	)
	for i := range actions {
		if actions[i].NotApplicable {
			actions[i].Apply = noop
			actions[i].Verify = noop
		}
	}
	_, err = w.run(ctx, source, actions)
	if err != nil {
		return err
	}
	control.Status.State = "complete"
	control.Status.DataApplied = true
	control.Status.Error = ""
	return publish()
}
