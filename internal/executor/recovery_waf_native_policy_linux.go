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
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

type recoveryNativeWAFPlan struct {
	Config  core.WAFConfig
	Version string
	Changes []wafConfigChange
	Sites   int
}

type RecoveryNativeWAFReport struct {
	SnapshotSHA256       string `json:"snapshot_sha256"`
	ComponentSHA256      string `json:"component_sha256"`
	EngineJobID          string `json:"engine_job_id"`
	Phase                string `json:"phase"`
	Revision             int64  `json:"revision"`
	Sites                int    `json:"sites"`
	PolicyRestored       bool   `json:"policy_restored"`
	LogHistoryRestored   bool   `json:"log_history_restored"`
	WholeMachineRestored bool   `json:"whole_machine_restored"`
}

type recoveryNativeWAFJournal struct {
	Format        string                  `json:"format"`
	Report        RecoveryNativeWAFReport `json:"report"`
	TransactionID string                  `json:"transaction_id,omitempty"`
	Changes       []wafConfigChange       `json:"changes"`
}

// Authenticate generated body rules and their exact source site/main blocks.
// A target must equal the source with only owned body/CC blocks removed.
func buildRecoveryNativeWAFPlan(v verifiedSystemBundle, engine wafEngineBuildRecord, sites []core.Site) (recoveryNativeWAFPlan, error) {
	var p recoveryNativeWAFPlan
	var manifest softwareManifest
	raw := v.files["etc/panel/security-apps/nginx-waf.json"]
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) == 0 || len(raw) > 128<<10 || validateWAFRotationJSONShape(raw) != nil || d.Decode(&manifest) != nil || d.Decode(new(any)) != io.EOF || manifest.ID != "nginx-waf" || !wafNativeRecoveryVersion(manifest.Version) {
		return p, errors.New("native WAF recovery requires a current authenticated software manifest")
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil {
		return p, err
	}
	if cfg.Body == nil || cfg.Body.EngineJobID != engine.JobID || core.ValidateWAFBodyLogRotationSource(cfg) != nil {
		return p, errors.New("native WAF source policy and authenticated engine do not match")
	}
	if err = wafBuildRecordContract(engine); err != nil {
		return p, err
	}
	p.Config, p.Version = cfg, manifest.Version
	known := map[string]core.Site{}
	if len(sites) > recoveryPreviewLimit {
		return p, errors.New("native WAF recovery website count exceeds bounds")
	}
	for _, site := range sites {
		if !core.ValidID(site.ID) || !core.ValidDomain(site.Domain) || known[site.ID].ID != "" || site.Status != "running" && site.Status != "stopped" {
			return p, errors.New("native WAF source website identities are invalid")
		}
		known[site.ID] = site
	}
	for _, body := range cfg.Body.Sites {
		if known[body.SiteID].ID == "" {
			return p, errors.New("native WAF policy references an absent or archived website")
		}
	}
	modes := map[string]os.FileMode{}
	for _, e := range v.manifest.Entries {
		modes[e.Path] = os.FileMode(e.Mode)
	}
	var total int
	put := func(name string, old []byte, oldExists bool, next []byte) error {
		mode := modes[name]
		if len(next) == 0 || mode != 0600 && mode != 0640 && mode != 0644 || len(next) > 256<<10 {
			return errors.New("native WAF configuration mode or size differs")
		}
		total += len(old) + len(next)
		if total > wafTransactionBytes {
			return errors.New("native WAF recovery configuration exceeds transaction bounds")
		}
		p.Changes = append(p.Changes, wafConfigChange{Path: "/" + name, OldData: old, OldExists: oldExists, OldMode: mode, NextData: next, NextExists: true, NextMode: mode})
		return nil
	}
	h, s := renderWAFPolicyVersion(cfg, manifest.Version)
	for name, want := range map[string][]byte{"etc/panel/waf/http.d/10-panel-waf.conf": []byte(h), "etc/panel/waf/server.d/10-panel-waf.conf": []byte(s)} {
		if !bytes.Equal(v.files[name], want) {
			return p, errors.New("native WAF metadata rules differ from the saved policy")
		}
		if err = put(name, nil, false, want); err != nil {
			return p, err
		}
	}
	active := map[string]wafBodyPolicy{}
	for _, body := range cfg.Body.Sites {
		if policy, on := core.WAFEffectiveBodyPolicy(cfg, body.SiteID); on {
			active[body.SiteID] = policy
		}
	}
	main := string(v.files["etc/nginx/nginx.conf"])
	base, err := renderWAFBodyLoader(main, engine.JobID, false)
	if err != nil || len(main) == 0 {
		return p, errors.New("native WAF source main configuration is invalid")
	}
	expected, err := renderWAFBodyLoader(base, engine.JobID, len(active) > 0)
	if err != nil || expected != main {
		return p, errors.New("native WAF source loader does not match the saved policy")
	}
	// Current installations render the newer privacy-filtered analytics fields.
	// Accept precisely that owned log generation while retaining every other
	// authenticated byte and all native loader/policy checks above.
	if err = put("etc/nginx/nginx.conf", []byte(recoveryManagedLogGeneration(base)), true, []byte(recoveryManagedLogGeneration(main))); err != nil {
		return p, err
	}
	for id, site := range known {
		name := "etc/panel/sites-enabled/" + id + ".conf"
		source := string(v.files[name])
		if !strings.HasPrefix(source, "# managed by panel; site="+id) || len(source) == 0 {
			return p, errors.New("native WAF source site configuration is missing or foreign")
		}
		base, err := renderWAFBodySite(source, id, false)
		if err != nil {
			return p, err
		}
		base, err = renderWAFCCSite(base, id, wafEffectiveMetadataMode(cfg, id), false)
		if err != nil {
			return p, err
		}
		expected := base
		_, bodyOn := active[id]
		if bodyOn && site.Status == "running" && core.SiteWAFEnabled(site.Settings) {
			expected, err = renderWAFBodySite(expected, id, true)
			if err != nil {
				return p, err
			}
		}
		expected, err = renderWAFCCSite(expected, id, wafEffectiveMetadataMode(cfg, id), true)
		if err != nil || expected != source {
			return p, errors.New("native WAF site blocks differ from the saved policy")
		}
		if err = put(name, []byte(base), true, []byte(source)); err != nil {
			return p, err
		}
		if bodyOn {
			rules, err := wafBodyPolicyFileVersion(active[id], id, engine.JobID, manifest.Version)
			if err != nil {
				return p, err
			}
			name = "etc/panel/waf/body.d/" + id + ".conf"
			if string(v.files[name]) != rules {
				return p, errors.New("native WAF body rules differ from the saved policy")
			}
			if err = put(name, nil, false, []byte(rules)); err != nil {
				return p, err
			}
			p.Sites++
		}
	}
	metadataName := "etc/panel/waf/http.d/20-panel-native-waf.conf"
	if len(active) > 0 {
		metadata, err := wafNativeHTTPConfig(cfg, manifest.Version)
		if err != nil {
			return p, err
		}
		if string(v.files[metadataName]) != metadata {
			return p, errors.New("native WAF log configuration is not the fixed private metadata log")
		}
		if err = put(metadataName, nil, false, []byte(metadata)); err != nil {
			return p, err
		}
	} else if len(v.files[metadataName]) > 0 {
		return p, errors.New("inactive native WAF source contains a live metadata log directive")
	}
	sharedName := strings.TrimPrefix(wafSharedBodyPath, "/")
	if wafSharedRulesVersion(manifest.Version) && len(active) > 0 {
		shared, err := wafSharedBodyPolicyFile(engine.JobID)
		if err != nil || string(v.files[sharedName]) != shared || modes[sharedName] != 0640 {
			return p, errors.New("native WAF shared rules differ from the authenticated engine")
		}
		if err = put(sharedName, nil, false, []byte(shared)); err != nil {
			return p, err
		}
	} else if _, exists := v.files[sharedName]; exists {
		return p, errors.New("native WAF source contains an unregistered shared rules file")
	}
	for name := range v.files {
		if strings.HasPrefix(name, "etc/panel/waf/http.d/") && name != "etc/panel/waf/http.d/10-panel-waf.conf" && name != "etc/panel/waf/http.d/20-panel-native-waf.conf" {
			return p, errors.New("native WAF source contains an unregistered HTTP rule")
		}
		if strings.HasPrefix(name, "etc/panel/waf/server.d/") && name != "etc/panel/waf/server.d/10-panel-waf.conf" {
			return p, errors.New("native WAF source contains an unregistered server rule")
		}
		if strings.HasPrefix(name, "etc/panel/waf/body.d/") {
			id := strings.TrimSuffix(strings.TrimPrefix(name, "etc/panel/waf/body.d/"), ".conf")
			if _, ok := active[id]; !ok || name != "etc/panel/waf/body.d/"+id+".conf" {
				return p, errors.New("native WAF source contains an unregistered body rule")
			}
		}
		if strings.HasPrefix(name, "etc/panel/sites-enabled/") {
			id := strings.TrimSuffix(strings.TrimPrefix(name, "etc/panel/sites-enabled/"), ".conf")
			if _, ok := known[id]; !ok || name != "etc/panel/sites-enabled/"+id+".conf" {
				return p, errors.New("native WAF source contains an unregistered site configuration")
			}
		}
	}
	if err = put("etc/panel/security-apps/nginx-waf.json", nil, false, raw); err != nil {
		return p, err
	}
	sort.Slice(p.Changes, func(i, j int) bool {
		const last = "/etc/panel/security-apps/nginx-waf.json"
		if p.Changes[i].Path == last || p.Changes[j].Path == last {
			return p.Changes[j].Path == last
		}
		return p.Changes[i].Path < p.Changes[j].Path
	})
	return p, nil
}

func (s *Service) bindRecoveryNativeWAFPlan(p recoveryNativeWAFPlan) (recoveryNativeWAFPlan, error) {
	p.Changes = append([]wafConfigChange{}, p.Changes...)
	for i := range p.Changes {
		c := &p.Changes[i]
		c.Path = s.systemPath(c.Path)
		b, err := backupFile(c.Path)
		if err != nil {
			return p, err
		}
		if b.existed != c.OldExists || !bytes.Equal(b.data, c.OldData) || b.existed && b.mode != c.OldMode {
			return p, fmt.Errorf("target WAF baseline differs at %s; preserve it", c.Path)
		}
		c.OldOwner = b.owner
		c.NextOwner = b.owner
		if c.NextOwner == nil {
			c.NextOwner = &fileOwner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
		}
	}
	return p, nil
}

func saveRecoveryNativeWAFJournal(root *os.Root, j recoveryNativeWAFJournal) error {
	raw, err := json.Marshal(j)
	if err != nil || len(raw) > 16<<20 {
		return errors.New("native policy recovery journal exceeds bounds")
	}
	return securityWrite(root, "native-policy-recovery.json", raw, 0600, 0)
}

func (s *Service) validateRecoveryNativeWAFDirectories(p recoveryNativeWAFPlan) error {
	allowed := map[string]bool{}
	for _, change := range p.Changes {
		allowed[s.systemPath(change.Path)] = true
	}
	for _, directory := range []string{s.Config.ConfDir, s.systemPath("/etc/panel/waf/body.d"), s.systemPath("/etc/panel/waf/http.d"), s.systemPath("/etc/panel/waf/server.d")} {
		if err := s.wafOwnedDirectory(directory, false); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !allowed[filepath.Join(directory, entry.Name())] || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("target contains unregistered WAF or website configuration; preserve it")
			}
		}
	}
	return nil
}

func readRecoveryNativeWAFJournal(root *os.Root) ([]byte, error) {
	f, err := openRootPathNoLinks(root, "native-policy-recovery.json", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() > 16<<20 {
		return nil, errors.New("native WAF policy receipt is not a bounded private file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (16<<20)+1))
	if err != nil || len(raw) > 16<<20 {
		return nil, errors.New("native WAF policy receipt exceeds bounds")
	}
	return raw, nil
}

// The normal WAF transaction supplies independent boot compensation. The
// recovery receipt binds the transaction to exact authenticated inputs.
func (s *Service) transactRecoveryNativeWAF(ctx context.Context, p recoveryNativeWAFPlan, report RecoveryNativeWAFReport, workspace string, health, verify, compensate func(context.Context) error, step func(string) error) (RecoveryNativeWAFReport, error) {
	if err := s.validateRecoveryNativeWAFDirectories(p); err != nil {
		return report, err
	}
	work, err := openPrivateBackupRoot(workspace)
	if err != nil {
		return report, err
	}
	defer work.Close()
	root, err := os.OpenRoot(fmt.Sprint("/proc/self/fd/", work.Fd()))
	if err != nil {
		return report, err
	}
	defer root.Close()
	j := recoveryNativeWAFJournal{Format: "panel-native-waf-policy-recovery-v1", Report: report}
	raw, err := readRecoveryNativeWAFJournal(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return report, err
	}
	if err == nil {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.Format != "panel-native-waf-policy-recovery-v1" || j.Report.SnapshotSHA256 != report.SnapshotSHA256 || j.Report.ComponentSHA256 != report.ComponentSHA256 || j.Report.EngineJobID != report.EngineJobID || j.Report.Revision != report.Revision || j.Report.Sites != report.Sites || j.Report.LogHistoryRestored || j.Report.WholeMachineRestored {
			return report, errors.New("native WAF recovery receipt belongs to different inputs")
		}
		if len(j.Changes) != len(p.Changes) {
			return report, errors.New("native WAF recovery change set differs")
		}
		for i, c := range j.Changes {
			want := p.Changes[i]
			want.Path = s.systemPath(want.Path)
			if c.Path != want.Path || c.OldExists != want.OldExists || c.NextExists != want.NextExists || c.OldMode != want.OldMode || c.NextMode != want.NextMode || !bytes.Equal(c.OldData, want.OldData) || !bytes.Equal(c.NextData, want.NextData) {
				return report, errors.New("native WAF recovery authenticated bytes differ")
			}
		}
		if j.Report.Phase == "complete" {
			for _, c := range j.Changes {
				if ok, e := s.wafCurrentMatches(c, true); e != nil || !ok {
					return report, errors.New("completed native WAF policy changed; preserve it")
				}
			}
			return j.Report, verify(ctx)
		}
		if j.Report.Phase == "applying" {
			tx, err := readRecoveryNativeWAFTransaction(s, j.TransactionID)
			if err != nil {
				return report, err
			}
			if !reflect.DeepEqual(tx.Changes, j.Changes) {
				return report, errors.New("native WAF transaction differs from bound receipt")
			}
			if tx.State == "committed" {
				for _, c := range tx.Changes {
					if ok, e := s.wafCurrentMatches(c, true); e != nil || !ok {
						return report, errors.New("committed native WAF files changed")
					}
				}
				if err = verify(ctx); err != nil {
					return report, err
				}
				j.Report.Phase, j.Report.PolicyRestored = "complete", true
				return j.Report, saveRecoveryNativeWAFJournal(root, j)
			}
			if tx.State != "applying" && tx.State != "recovered" {
				return report, errors.New("unknown native WAF transaction phase")
			}
			if tx.State == "applying" {
				if _, err = s.recoverWAFTransaction(); err != nil {
					return report, err
				}
			}
			if err = compensate(ctx); err != nil {
				return j.Report, err
			}
			j.Report.Phase, j.Report.PolicyRestored = "rolled_back", false
			return j.Report, errors.Join(errors.New("interrupted native policy was compensated; preserve original recovery"), saveRecoveryNativeWAFJournal(root, j))
		}
		return j.Report, errors.New("native WAF recovery receipt is unresolved or already compensated")
	}
	bound, err := s.bindRecoveryNativeWAFPlan(p)
	if err != nil {
		return report, err
	}
	tx, err := s.startWAFTransaction(bound.Changes)
	if err != nil {
		return report, err
	}
	j.Changes, j.TransactionID = tx.Changes, tx.ID
	j.Report.Phase = "applying"
	if err = saveRecoveryNativeWAFJournal(root, j); err != nil {
		return report, err
	}
	rollback := func(cause error) (RecoveryNativeWAFReport, error) {
		_, e := s.recoverWAFTransaction()
		if e == nil {
			bounded, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			e = compensate(bounded)
			cancel()
		}
		if e != nil {
			return j.Report, errors.Join(cause, e)
		}
		j.Report.Phase = "rolled_back"
		return j.Report, errors.Join(cause, saveRecoveryNativeWAFJournal(root, j))
	}
	for i, c := range tx.Changes {
		if err = ctx.Err(); err != nil {
			return rollback(err)
		}
		if ok, e := s.wafCurrentMatches(c, false); e != nil || !ok {
			return rollback(errors.New("native WAF original file changed"))
		}
		if err = wafApplyChange(c, true); err != nil {
			return rollback(err)
		}
		if step != nil {
			if err = step(fmt.Sprintf("published-%d", i)); err != nil {
				return j.Report, err
			}
		}
	}
	if err = health(ctx); err != nil {
		return rollback(err)
	}
	for _, c := range tx.Changes {
		if ok, e := s.wafCurrentMatches(c, true); e != nil || !ok {
			return rollback(errors.New("native WAF final file changed"))
		}
	}
	tx.State = "committed"
	if err = s.finishWAFTransaction(tx); err != nil {
		return j.Report, err
	}
	if step != nil {
		if err = step("committed"); err != nil {
			return j.Report, err
		}
	}
	j.Report.Phase, j.Report.PolicyRestored = "complete", true
	return j.Report, saveRecoveryNativeWAFJournal(root, j)
}

func RestoreWAFNativePolicy(ctx context.Context, component, control, passFile, coreWork, policyWork string) (RecoveryNativeWAFReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryNativeWAFReport, error) {
		return restoreWAFNativePolicyPassword(ctx, component, control, password, coreWork, policyWork)
	})
}

func restoreWAFNativePolicyPassword(ctx context.Context, component, control, password, coreWork, policyWork string) (RecoveryNativeWAFReport, error) {
	var report RecoveryNativeWAFReport
	m, native, _, err := loadWAFNativeBackupPassword(ctx, component, control, password)
	if err != nil {
		return report, err
	}
	v, err := loadRecoveryServicesPassword(ctx, control, password, coreWork)
	if err != nil {
		return report, err
	}
	state, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "--value")
	if err != nil || strings.TrimSpace(state) != "inactive" {
		return report, errors.New("stop Core before recovering native WAF website protection")
	}
	original, err := readWAFBuildRecord(m.Record.JobID)
	if err != nil || !reflect.DeepEqual(original, m.Record) {
		return report, errors.New("registered native WAF engine differs from authenticated component")
	}
	if err = verifyWAFEngineBuildContext(ctx, m.Record.JobID); err != nil {
		return report, err
	}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return report, err
	}
	defer db.Close()
	source := &core.Store{DB: db}
	sites, err := source.Sites()
	if err != nil {
		return report, err
	}
	account, err := user.Lookup("panel")
	if err != nil {
		return report, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return report, err
	}
	actualDB, err := readRecoveryTargetSQLite(ctx, "/var/lib/panel", uint32(uid))
	if err != nil {
		return report, err
	}
	actual, err := openRecoverySnapshot(ctx, actualDB)
	if err != nil {
		return report, err
	}
	defer actual.Close()
	current := &core.Store{DB: actual}
	currentSites, err := current.Sites()
	if err != nil || !reflect.DeepEqual(currentSites, sites) {
		return report, errors.New("current recovered Core website identities differ from authenticated source")
	}
	p, err := buildRecoveryNativeWAFPlan(v, m.Record, sites)
	if err != nil {
		return report, err
	}
	s := nativeWAFService()
	if err = s.sharedWebMutationGuard(); err != nil {
		return report, err
	}
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return report, err
	}
	defer lock.Close()
	unlock, err := s.lockRuntimeUse()
	if err != nil {
		return report, err
	}
	defer unlock()
	nginx, err := s.nginxBinary()
	if err != nil {
		return report, err
	}
	// Refuse unknown target files before even creating cache/log material.
	if err = s.validateRecoveryNativeWAFDirectories(p); err != nil {
		return report, err
	}
	allowed := map[string]bool{}
	for _, c := range p.Changes {
		if strings.HasPrefix(c.Path, "/etc/panel/waf/body.d/") {
			allowed[filepath.Base(c.Path)] = true
		}
	}
	dir := s.systemPath("/etc/panel/waf/body.d")
	if entries, e := os.ReadDir(dir); e == nil {
		for _, entry := range entries {
			if !allowed[entry.Name()] {
				return report, errors.New("target contains an unregistered native WAF body rule")
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return report, e
	}
	report = RecoveryNativeWAFReport{SnapshotSHA256: v.digest, ComponentSHA256: native.CipherSHA256, EngineJobID: m.Record.JobID, Phase: "preparing", Revision: p.Config.Policy.Revision, Sites: p.Sites}
	health := func(c context.Context) error {
		if _, e := s.validateNginxFile(c, nginx, s.Config.NginxConf); e != nil {
			return e
		}
		generation, e := s.captureWAFReloadGeneration(c, nginx)
		if e != nil {
			return e
		}
		if _, e = s.Config.Run(c, "/usr/bin/systemctl", "reload", "nginx"); e != nil {
			return e
		}
		return s.verifyWAFReloadGeneration(c, p.Config, nginx, p.Version, generation)
	}
	verify := func(c context.Context) error {
		if _, e := s.validateNginxFile(c, nginx, s.Config.NginxConf); e != nil {
			return e
		}
		return s.verifyWAFReloadVersion(c, p.Config, nginx, p.Version)
	}
	compensate := func(c context.Context) error {
		if _, e := s.validateNginxFile(c, nginx, s.Config.NginxConf); e != nil {
			return e
		}
		_, e := s.Config.Run(c, "/usr/bin/systemctl", "reload", "nginx")
		return e
	}
	if image, e := readPrivateSystemRestoreFile(filepath.Join(policyWork, "native-policy-recovery.json"), 16<<20); errors.Is(e, os.ErrNotExist) {
		if _, e = s.bindRecoveryNativeWAFPlan(p); e != nil {
			return report, e
		}
		if e = s.prepareWAFBodyTemporary(p.Config); e != nil {
			return report, e
		}
		if len(allowed) > 0 {
			if e = s.wafBodyLogHealthUnderLock(ctx, lock); e != nil {
				return report, e
			}
			if p.Config.BodyLogRetention != nil && p.Config.BodyLogRetention.Enabled {
				archives, e := s.wafBodyLogArchives()
				if e != nil || len(archives) > 0 {
					return report, errors.New("authenticate target log history before restoring automatic retention")
				}
			}
		}
	} else if e != nil {
		return report, e
	} else if len(image) == 0 {
		return report, errors.New("empty native WAF recovery receipt")
	}
	return s.transactRecoveryNativeWAF(ctx, p, report, policyWork, health, verify, compensate, nil)
}

func readRecoveryNativeWAFTransaction(s *Service, id string) (wafTransaction, error) {
	var tx wafTransaction
	if !core.ValidID(id) {
		return tx, errors.New("native WAF recovery transaction ID invalid")
	}
	raw, err := readPrivateSystemRestoreFile(filepath.Join(filepath.Dir(s.wafPendingPath()), id+".json"), 16<<20)
	if err != nil {
		return tx, err
	}
	if json.Unmarshal(raw, &tx) != nil || tx.ID != id {
		return tx, errors.New("native WAF bound transaction invalid")
	}
	return tx, s.wafTransactionContract(tx)
}
