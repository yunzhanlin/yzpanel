//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

type RecoveryAccessReport struct {
	SnapshotSHA256             string `json:"snapshot_sha256"`
	AccessConfigurationApplied bool   `json:"access_configuration_applied"`
	WholeMachineRestored       bool   `json:"whole_machine_restored"`
}

// A normal access change requires the old renderer to match the current DB.
// Offline Core recovery changes that DB first. Bridge only the exact renderer
// authenticated in the backup and the old DB retained by its Core transaction.
func RestoreRecoveryAccess(ctx context.Context, bundle, passFile, coreWork string) (RecoveryAccessReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryAccessReport, error) {
		return restoreRecoveryAccessPassword(ctx, bundle, password, coreWork)
	})
}

func restoreRecoveryAccessPassword(ctx context.Context, bundle, password, coreWork string) (RecoveryAccessReport, error) {
	return gatewayRootService().restoreRecoveryAccessPassword(ctx, bundle, password, coreWork)
}

func (s *Service) restoreRecoveryAccessPassword(ctx context.Context, bundle, password, coreWork string) (RecoveryAccessReport, error) {
	var report RecoveryAccessReport
	if os.Geteuid() != 0 {
		return report, errors.New("recovery access import requires root")
	}
	v, err := loadSystemRestoreBundlePassword(bundle, password)
	if err != nil {
		return report, err
	}
	if _, _, err = recoverySnapshotInventory(ctx, v); err != nil {
		return report, err
	}
	raw, err := readPrivateSystemRestoreFile(filepath.Join(coreWork, "core-recovery.json"), 64*1024)
	if err != nil {
		return report, err
	}
	var j coreRecoveryJournal
	if json.Unmarshal(raw, &j) != nil || j.Target != "/var/lib/panel" || j.Format != "panel-core-directory-transaction-v1" || j.Report.SnapshotSHA256 != v.digest || j.Report.Phase != "applied" || !j.Report.CoreMetadataApplied || j.Report.WholeMachineRestored {
		return report, errors.New("access import requires this applied Core recovery transaction")
	}
	account, err := user.Lookup("panel")
	if err != nil {
		return report, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 1 {
		return report, errors.New("invalid panel owner")
	}
	oldBytes, err := readRecoveryTargetSQLite(ctx, filepath.Join(coreWork, "replacement"), uint32(uid))
	if err != nil {
		return report, err
	}
	oldDB, err := openRecoverySnapshot(ctx, oldBytes)
	if err != nil {
		return report, err
	}
	defer oldDB.Close()
	oldAccess, err := (&core.Store{DB: oldDB}).PanelAccess()
	if err != nil {
		return report, err
	}
	newDB, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return report, err
	}
	defer newDB.Close()
	newAccess, err := (&core.Store{DB: newDB}).PanelAccess()
	if err != nil {
		return report, err
	}
	newRenderer, err := renderPanelAccess(newAccess)
	if err != nil {
		return report, err
	}
	if string(v.files["etc/panel/panel-access.conf"]) != newRenderer {
		return report, errors.New("authenticated access renderer does not match snapshot settings")
	}
	// Require the live imported access row to remain the original source row.
	liveBytes, err := readRecoveryTargetSQLite(ctx, "/var/lib/panel", uint32(uid))
	if err != nil {
		return report, err
	}
	liveDB, err := openRecoverySnapshot(ctx, liveBytes)
	if err != nil {
		return report, err
	}
	defer liveDB.Close()
	liveAccess, err := (&core.Store{DB: liveDB}).PanelAccess()
	if err != nil {
		return report, err
	}
	if !sameRecoveryAccess(liveAccess, newAccess) {
		return report, errors.New("live access settings changed after Core import")
	}
	if _, err = s.applyRecoveredAccessRenderer(ctx, oldAccess, newAccess, newRenderer); err != nil {
		return report, err
	}
	report.SnapshotSHA256 = v.digest
	report.AccessConfigurationApplied = true
	return report, nil
}

func sameRecoveryAccess(a, b core.PanelAccess) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (s *Service) applyRecoveredAccessRenderer(ctx context.Context, previous, current core.PanelAccess, authenticated string) (core.PanelAccessApplyResult, error) {
	root, err := gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	if err != nil {
		return core.PanelAccessApplyResult{}, err
	}
	old, err := renderPanelAccess(previous)
	if err != nil {
		return core.PanelAccessApplyResult{}, err
	}
	if string(root) != old && string(root) != authenticated {
		return core.PanelAccessApplyResult{}, errors.New("target access renderer is neither the retained installation nor authenticated source; preserving it")
	}
	if err = s.sharedWebMutationGuard(); err != nil {
		return core.PanelAccessApplyResult{}, err
	}
	if string(root) == authenticated {
		if err = s.verifyGatewayAccess(ctx, current); err != nil {
			return core.PanelAccessApplyResult{}, err
		}
		return core.PanelAccessApplyResult{Status: "applied"}, nil
	}
	return s.writePanelAccess(ctx, current)
}
