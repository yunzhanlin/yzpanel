//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type RecoveryWAFReport struct {
	SnapshotSHA256       string `json:"snapshot_sha256"`
	Phase                string `json:"phase"`
	Revision             int64  `json:"revision"`
	WAFRestored          bool   `json:"waf_restored"`
	WholeMachineRestored bool   `json:"whole_machine_restored"`
}
type recoveryWAFPlan struct {
	Config  core.WAFConfig
	Images  []securityFileImage
	Version string
}
type recoveryWAFDirectory struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type recoveryWAFJournal struct {
	Format      string                 `json:"format"`
	Report      RecoveryWAFReport      `json:"report"`
	Directories []recoveryWAFDirectory `json:"directories"`
	Published   []securityFileImage    `json:"published"`
}

func buildRecoveryWAFPlan(v verifiedSystemBundle) (recoveryWAFPlan, error) {
	var p recoveryWAFPlan
	var manifest softwareManifest
	raw := v.files["etc/panel/security-apps/nginx-waf.json"]
	if len(raw) == 0 || json.Unmarshal(raw, &manifest) != nil || manifest.ID != "nginx-waf" || !wafSharedRulesVersion(manifest.Version) && !wafLegacyVersion(manifest.Version) {
		return p, errors.New("snapshot WAF manifest is absent or unsupported")
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil {
		return p, err
	}
	if !wafHistoricalVersionValid(manifest.Version, cfg) {
		return p, errors.New("snapshot WAF policy is incompatible with its registered version")
	}
	// This recovery phase authenticates three policy files only. Native body
	// inspection requires additional engine material and site configuration.
	if cfg.Body != nil || cfg.BodyLogRotation != nil || cfg.BodyLogRetention != nil {
		return p, errors.New("native WAF material requires a separate authenticated recovery phase")
	}
	p.Config = cfg
	p.Version = manifest.Version
	h, s := renderWAFPolicyVersion(cfg, manifest.Version)
	names := []string{"etc/panel/waf/http.d/10-panel-waf.conf", "etc/panel/waf/server.d/10-panel-waf.conf", "etc/panel/security-apps/nginx-waf.json"}
	if !bytes.Equal(v.files[names[0]], []byte(h)) || !bytes.Equal(v.files[names[1]], []byte(s)) {
		return p, errors.New("authenticated WAF rules differ from their registered policy")
	}
	for _, name := range names {
		data := v.files[name]
		if len(data) == 0 || len(data) > 128*1024 {
			return p, errors.New("WAF recovery file size exceeds bounds")
		}
		mode := uint32(0)
		for _, entry := range v.manifest.Entries {
			if entry.Path == name {
				mode = entry.Mode
				break
			}
		}
		if mode != 0600 && mode != 0640 {
			return p, errors.New("unsupported WAF recovery permissions")
		}
		p.Images = append(p.Images, securityFileImage{Exists: true, Data: data, Mode: mode, GID: 0})
	}
	return p, nil
}

func (s *Service) recoveryWAFPaths() []string {
	h, v := wafFiles(s)
	return []string{h, v, s.softwareManifestPath("nginx-waf")}
}

func saveRecoveryWAFJournal(work *os.File, j recoveryWAFJournal) error {
	b, err := json.Marshal(j)
	if err != nil || len(b) > 64*1024 {
		return errors.New("WAF recovery journal exceeds bounds")
	}
	r, err := os.OpenRoot("/proc/self/fd/" + fmt.Sprint(work.Fd()))
	if err != nil {
		return err
	}
	defer r.Close()
	return securityWrite(r, "waf-recovery.json", b, 0600, 0)
}

func publishRecoveryWAFFile(root *os.Root, name string, want securityFileImage) error {
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	fd, err := unix.Openat(int(parent.Fd()), ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "anonymous-recovery-waf")
	defer f.Close()
	if err = f.Chown(0, int(want.GID)); err == nil {
		err = f.Chmod(os.FileMode(want.Mode))
	}
	if err == nil {
		_, err = f.Write(want.Data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = unix.Linkat(fd, "", int(parent.Fd()), name, unix.AT_EMPTY_PATH)
	}
	if err == nil {
		err = parent.Sync()
	}
	return err
}

// Only a fresh target is accepted. Existing complete authenticated files are
// accepted for same-workspace interruption recovery or read-only completion.
func (s *Service) transactRecoveryWAF(ctx context.Context, p recoveryWAFPlan, digest, workspace string, health, verify func(context.Context) error, step func(string) error) (RecoveryWAFReport, error) {
	report := RecoveryWAFReport{SnapshotSHA256: digest, Revision: p.Config.Policy.Revision, Phase: "preparing"}
	if len(p.Images) != 3 || len(digest) != 64 {
		return report, errors.New("invalid WAF recovery plan identity")
	}
	work, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return report, err
	}
	defer work.Close()
	paths := s.recoveryWAFPaths()
	roots := make([]*os.Root, 3)
	for i, path := range paths {
		roots[i], err = s.securityParent(filepath.Dir(path), true, 0700)
		if err != nil {
			for _, r := range roots {
				if r != nil {
					r.Close()
				}
			}
			return report, err
		}
	}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
	}()
	j := recoveryWAFJournal{Format: "panel-recovery-waf-v1", Report: report, Published: make([]securityFileImage, 3)}
	hasJournal := false
	if raw, e := readPrivateSystemRestoreFile(filepath.Join(workspace, "waf-recovery.json"), 64*1024); e == nil {
		hasJournal = true
		if json.Unmarshal(raw, &j) != nil || j.Format != "panel-recovery-waf-v1" || j.Report.SnapshotSHA256 != digest || j.Report.Revision != p.Config.Policy.Revision || len(j.Directories) != 3 || len(j.Published) != 3 || j.Report.WholeMachineRestored {
			return report, errors.New("WAF recovery journal identity differs")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return report, e
	}
	for i, r := range roots {
		f, e := r.Open(".")
		if e != nil {
			return report, e
		}
		var st unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &st)
		f.Close()
		if e != nil {
			return report, e
		}
		identity := recoveryWAFDirectory{Device: uint64(st.Dev), Inode: st.Ino}
		if len(j.Directories) < 3 {
			j.Directories = append(j.Directories, identity)
		} else if identity != j.Directories[i] {
			return report, errors.New("reserved WAF directory changed; preserve it")
		}
		actual, e := readSecurityImage(r, filepath.Base(paths[i]))
		if e != nil {
			return report, e
		}
		if actual.Exists && !sameSecurityImage(actual, p.Images[i]) {
			return report, errors.New("existing WAF file differs from authenticated source; preserve it")
		}
		if !hasJournal && actual.Exists {
			return report, errors.New("fresh WAF recovery refuses an existing installation")
		}
		if j.Published[i].Exists && (actual.Exists || j.Report.Phase != "compensating" && j.Report.Phase != "rolled_back") && (actual.Device != j.Published[i].Device || actual.Inode != j.Published[i].Inode) {
			return report, errors.New("published WAF file identity changed")
		}
	}
	if j.Report.Phase == "rolled_back" {
		return j.Report, errors.New("this WAF recovery was compensated; do not repeat installation")
	}
	if j.Report.Phase == "complete" {
		for i, r := range roots {
			a, e := readSecurityImage(r, filepath.Base(paths[i]))
			if e != nil || !sameSecurityImage(a, p.Images[i]) {
				return j.Report, errors.New("completed WAF files changed")
			}
		}
		return j.Report, verify(ctx)
	}
	if j.Report.Phase != "preparing" && j.Report.Phase != "publishing" && j.Report.Phase != "validating" && j.Report.Phase != "compensating" {
		return report, errors.New("unknown WAF recovery phase")
	}
	if err = saveRecoveryWAFJournal(work, j); err != nil {
		return report, err
	}
	if j.Report.Phase != "compensating" {
		j.Report.Phase = "publishing"
		if err = saveRecoveryWAFJournal(work, j); err != nil {
			return report, err
		}
		for i, r := range roots {
			a, e := readSecurityImage(r, filepath.Base(paths[i]))
			if e != nil {
				return j.Report, e
			}
			if !a.Exists {
				if e = publishRecoveryWAFFile(r, filepath.Base(paths[i]), p.Images[i]); e != nil {
					return j.Report, e
				}
				a, e = readSecurityImage(r, filepath.Base(paths[i]))
				if e != nil {
					return j.Report, e
				}
			}
			j.Published[i] = a
			if err = saveRecoveryWAFJournal(work, j); err != nil {
				return j.Report, err
			}
			if step != nil {
				if err = step(fmt.Sprintf("published-%d", i)); err != nil {
					return j.Report, err
				}
			}
		}
		j.Report.Phase = "validating"
		if err = saveRecoveryWAFJournal(work, j); err != nil {
			return j.Report, err
		}
		if err = health(ctx); err == nil {
			j.Report.Phase = "complete"
			j.Report.WAFRestored = true
			return j.Report, saveRecoveryWAFJournal(work, j)
		}
		j.Report.Phase = "compensating"
		if e := saveRecoveryWAFJournal(work, j); e != nil {
			return j.Report, errors.Join(err, e)
		}
	}
	for i, r := range roots {
		a, e := readSecurityImage(r, filepath.Base(paths[i]))
		if e != nil {
			return j.Report, e
		}
		if !a.Exists {
			continue
		}
		if !sameSecurityImage(a, p.Images[i]) || j.Published[i].Exists && (a.Device != j.Published[i].Device || a.Inode != j.Published[i].Inode) {
			return j.Report, errors.New("WAF compensation refuses changed files")
		}
		if e = r.Remove(filepath.Base(paths[i])); e != nil {
			return j.Report, e
		}
		if e = securitySync(r); e != nil {
			return j.Report, e
		}
	}
	j.Report.Phase = "rolled_back"
	j.Report.WAFRestored = false
	if err == nil {
		err = errors.New("interrupted WAF recovery was compensated")
	}
	return j.Report, errors.Join(err, saveRecoveryWAFJournal(work, j))
}

func RestoreRecoveryWAF(ctx context.Context, bundle, passFile, coreWork, wafWork string) (RecoveryWAFReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryWAFReport, error) {
		return restoreRecoveryWAFPassword(ctx, bundle, password, coreWork, wafWork)
	})
}

func restoreRecoveryWAFPassword(ctx context.Context, bundle, password, coreWork, wafWork string) (RecoveryWAFReport, error) {
	v, err := loadRecoveryServicesPassword(ctx, bundle, password, coreWork)
	if err != nil {
		return RecoveryWAFReport{}, err
	}
	active, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "--value")
	if err != nil || strings.TrimSpace(active) != "inactive" {
		return RecoveryWAFReport{}, errors.New("stop Core before recovering WAF")
	}
	p, err := buildRecoveryWAFPlan(v)
	if err != nil {
		return RecoveryWAFReport{}, err
	}
	s := gatewayRootService()
	if err = s.sharedWebMutationGuard(); err != nil {
		return RecoveryWAFReport{}, err
	}
	nginx, err := s.nginxBinary()
	if err != nil {
		return RecoveryWAFReport{}, err
	}
	main, err := os.ReadFile(s.Config.NginxConf)
	if err != nil || !strings.Contains(string(main), "include /etc/panel/waf/http.d/*.conf;") {
		return RecoveryWAFReport{}, errors.New("restore managed Nginx WAF include before policy recovery")
	}
	for name, data := range v.files {
		if !strings.HasPrefix(name, "etc/panel/sites-enabled/") {
			continue
		}
		actual, e := os.ReadFile("/" + name)
		if e != nil || !bytes.Equal(actual, data) {
			return RecoveryWAFReport{}, errors.New("restored managed site configuration differs from source")
		}
	}
	lock, err := recoveryBackupsLock()
	if err != nil {
		return RecoveryWAFReport{}, err
	}
	defer lock.Close()
	health := func(c context.Context) error {
		if _, e := s.validateNginxFile(c, nginx, s.Config.NginxConf); e != nil {
			return e
		}
		if _, e := s.Config.Run(c, "/usr/bin/systemctl", "reload", "nginx"); e != nil {
			return e
		}
		return s.verifyWAFReloadVersion(c, p.Config, nginx, p.Version)
	}
	verify := func(c context.Context) error {
		if _, e := s.validateNginxFile(c, nginx, s.Config.NginxConf); e != nil {
			return e
		}
		return s.verifyWAFReloadVersion(c, p.Config, nginx, p.Version)
	}
	report, err := s.transactRecoveryWAF(ctx, p, v.digest, wafWork, health, verify, nil)
	if report.Phase == "rolled_back" {
		_, syntax := s.validateNginxFile(context.Background(), nginx, s.Config.NginxConf)
		if syntax == nil {
			_, syntax = s.Config.Run(context.Background(), "/usr/bin/systemctl", "reload", "nginx")
		}
		err = errors.Join(err, syntax)
	}
	return report, err
}
