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
	"reflect"
)

func readRecoveryStrictJSON(path string, limit int64, out any) error {
	raw, e := readPrivateSystemRestoreFile(path, limit)
	if e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if validatePrivateJSONShape(raw, true) != nil || d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid original recovery receipt")
	}
	return nil
}

func verifyRecoveryNativeEngine(ctx context.Context, component, control, password, work string) error {
	m, r, _, e := loadWAFNativeBackupPassword(ctx, component, control, password)
	if e != nil {
		return e
	}
	var j wafNativeRecoveryJournal
	if e = readRecoveryStrictJSON(filepath.Join(work, "native-engine-recovery.json"), 128<<10, &j); e != nil {
		return e
	}
	if j.Format != "panel-native-waf-recovery-v1" || j.ControlSHA256 != m.ControlSHA256 || j.CipherSHA256 != r.CipherSHA256 || !reflect.DeepEqual(j.Record, m.Record) || j.Phase != "complete" {
		return errors.New("native engine recovery is incomplete or differs")
	}
	actual, e := readWAFBuildRecord(m.Record.JobID)
	if e != nil || !reflect.DeepEqual(actual, m.Record) {
		return errors.New("native engine registration changed")
	}
	d, e := nativeRecoveryDirectory(m.Record.Prefix, 0755)
	if e != nil {
		return e
	}
	identity, e := nativeLogDirectoryIdentity(d)
	d.Close()
	if e != nil || identity.Device != j.EngineDevice || identity.Inode != j.EngineInode {
		return errors.New("native engine publication identity changed")
	}
	return verifyWAFEngineBuildContext(ctx, m.Record.JobID)
}

func verifyRecoveryWAFPolicy(ctx context.Context, v verifiedSystemBundle, engine *wafNativeBackupManifest, componentSHA, work string) error {
	s := nativeWAFService()
	lock, e := s.lockWAFConfiguration()
	if e != nil {
		return e
	}
	defer lock.Close()
	var cfg core.WAFConfig
	var version string
	if engine != nil {
		db, e := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
		if e != nil {
			return e
		}
		sites, e := (&core.Store{DB: db}).Sites()
		db.Close()
		if e != nil {
			return e
		}
		p, e := buildRecoveryNativeWAFPlan(v, engine.Record, sites)
		if e != nil {
			return e
		}
		var j recoveryNativeWAFJournal
		if e = readRecoveryStrictJSON(filepath.Join(work, "native-policy-recovery.json"), 16<<20, &j); e != nil {
			return e
		}
		if j.Format != "panel-native-waf-policy-recovery-v1" || j.Report.Phase != "complete" || !j.Report.PolicyRestored || j.Report.SnapshotSHA256 != v.digest || j.Report.ComponentSHA256 != componentSHA || j.Report.EngineJobID != engine.Record.JobID || j.Report.Revision != p.Config.Policy.Revision || len(j.Changes) != len(p.Changes) {
			return errors.New("native policy completion differs")
		}
		for i, c := range p.Changes {
			if !recoveryWAFSourceChangeMatches(c, j.Changes[i]) {
				return errors.New("native policy source plan differs")
			}
			if ok, e := s.wafCurrentMatches(j.Changes[i], true); e != nil || !ok {
				return errors.New("completed native policy changed")
			}
		}
		cfg, version = p.Config, p.Version
	} else {
		p, e := buildRecoveryWAFPlan(v)
		if e != nil {
			return e
		}
		var j recoveryWAFJournal
		if e = readRecoveryStrictJSON(filepath.Join(work, "waf-recovery.json"), 128<<10, &j); e != nil {
			return e
		}
		if j.Format != "panel-recovery-waf-v1" || j.Report.Phase != "complete" || !j.Report.WAFRestored || j.Report.SnapshotSHA256 != v.digest {
			return errors.New("policy recovery is incomplete")
		}
		for i, path := range s.recoveryWAFPaths() {
			r, e := os.OpenRoot(filepath.Dir(path))
			if e != nil {
				return e
			}
			image, e := readSecurityImage(r, filepath.Base(path))
			r.Close()
			if e != nil || !sameSecurityImage(image, p.Images[i]) {
				return errors.New("completed WAF policy changed")
			}
		}
		cfg, version = p.Config, p.Version
	}
	nginx, e := s.nginxBinary()
	if e != nil {
		return e
	}
	if _, e = s.validateNginxFile(ctx, nginx, s.Config.NginxConf); e != nil {
		return e
	}
	return s.verifyWAFReloadVersion(ctx, cfg, nginx, version)
}

func recoveryWAFSourceChangeMatches(want, got wafConfigChange) bool {
	// Owners are bound from the target during publication, not read from the
	// source plan. Validate them separately; compare every authenticated byte.
	if got.NextOwner == nil || got.NextOwner.UID != 0 || got.OldExists && (got.OldOwner == nil || got.OldOwner.UID != 0) || !got.OldExists && got.OldOwner != nil {
		return false
	}
	want.OldOwner, want.NextOwner = got.OldOwner, got.NextOwner
	return reflect.DeepEqual(want, got)
}

func verifyRecoveryNativeHistory(ctx context.Context, v verifiedSystemBundle, expected WAFNativeLogReport, work string) error {
	if expected.Format == wafNativeLogChainFormat {
		return verifyNativeLogChain(ctx, v, expected, work, wafRecoveredLogRoot)
	}
	return verifyRecoveryNativeHistoryAt(ctx, v, expected, work, wafRecoveredLogRoot)
}

func verifyRecoveryNativeHistoryAt(ctx context.Context, v verifiedSystemBundle, expected WAFNativeLogReport, work, target string) error {
	var j wafNativeLogRecoveryJournal
	if e := readRecoveryStrictJSON(filepath.Join(work, "native-log-recovery.json"), 256<<10, &j); e != nil {
		return e
	}
	wantReport := expected
	wantReport.HistoryRestored = true
	if j.Format != "panel-native-log-recovery-v1" || j.Phase != "complete" || j.Report != wantReport || j.Report.ControlSHA256 != v.digest || !bytes.Equal(j.SourcePolicy, v.files["etc/panel/security-apps/nginx-waf.json"]) {
		return errors.New("native history recovery is incomplete or differs")
	}
	parentIdentity, e := nativeLogChainIdentity(target)
	if e != nil || parentIdentity != j.TargetParent {
		return errors.New("native history target parent changed")
	}
	path := filepath.Join(target, expected.CipherSHA256)
	d, e := openPrivateBackupRoot(path)
	if e != nil {
		return e
	}
	identity, e := nativeLogDirectoryIdentity(d)
	d.Close()
	if e != nil || identity != j.StageIdentity {
		return errors.New("native history directory changed")
	}
	r, e := os.OpenRoot(path)
	if e != nil {
		return e
	}
	defer r.Close()
	group, e := nativeLogReadJournal(r, "native-log-recovery.json")
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(group, j) {
		return errors.New("native history group and work receipts differ")
	}
	raw, e := verifyNativeLogStage(ctx, r, v, expected, &group, true)
	if e != nil {
		return e
	}
	if !bytes.Equal(raw, j.SourceManifest) {
		return errors.New("native history manifest changed")
	}
	return nil
}
