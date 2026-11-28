//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type recoveryServiceComparison struct {
	Source  systemServiceState `json:"source"`
	Target  systemServiceState `json:"target"`
	Matches bool               `json:"matches"`
}
type RecoveryServicesReport struct {
	SnapshotSHA256             string                      `json:"snapshot_sha256"`
	Services                   int                         `json:"services"`
	Matching                   int                         `json:"matching"`
	Differences                int                         `json:"differences"`
	Comparisons                []recoveryServiceComparison `json:"comparisons"`
	SourceServiceIntentApplied bool                        `json:"source_service_intent_applied"`
	WholeMachineRestored       bool                        `json:"whole_machine_restored"`
}

func loadRecoveryServices(ctx context.Context, bundle, passFile, coreWork string) (verifiedSystemBundle, error) {
	password, err := recoveryPassphraseFile(passFile)
	if err != nil {
		return verifiedSystemBundle{}, err
	}
	return loadRecoveryServicesPassword(ctx, bundle, password, coreWork)
}

func loadRecoveryServicesPassword(ctx context.Context, bundle, password, coreWork string) (verifiedSystemBundle, error) {
	var empty verifiedSystemBundle
	if os.Geteuid() != 0 {
		return empty, errors.New("recovery service inspection requires root")
	}
	v, err := loadSystemRestoreBundlePassword(bundle, password)
	if err != nil {
		return v, err
	}
	if v.manifest.ServiceState == nil {
		return v, errors.New("source service intent is unknown in this snapshot")
	}
	if err = validateSystemServiceCapture(v.manifest.ServiceState, v.files); err != nil {
		return v, err
	}
	raw, err := readPrivateSystemRestoreFile(filepath.Join(coreWork, "core-recovery.json"), 64*1024)
	if err != nil {
		return v, err
	}
	var j coreRecoveryJournal
	if json.Unmarshal(raw, &j) != nil || j.Target != "/var/lib/panel" || j.Format != "panel-core-directory-transaction-v1" || j.Report.SnapshotSHA256 != v.digest || j.Report.Phase != "applied" || !j.Report.CoreMetadataApplied || j.Report.WholeMachineRestored {
		return v, errors.New("service recovery requires this applied Core transaction")
	}
	return v, nil
}

func compareRecoveryServices(ctx context.Context, v verifiedSystemBundle, run func(context.Context, string, ...string) (string, error)) (RecoveryServicesReport, error) {
	r := RecoveryServicesReport{SnapshotSHA256: v.digest, Comparisons: []recoveryServiceComparison{}}
	if v.manifest.ServiceState == nil {
		return r, errors.New("unknown source service intent")
	}
	specs := make([]systemServiceSpec, len(v.manifest.ServiceState.Services))
	for i, s := range v.manifest.ServiceState.Services {
		specs[i] = s.systemServiceSpec
	}
	o, err := captureSystemServices(ctx, run, specs)
	if err != nil {
		return r, err
	}
	for i, want := range v.manifest.ServiceState.Services {
		actual := o.Capture.Services[i]
		same := sameSystemServiceIntent(want, actual)
		r.Comparisons = append(r.Comparisons, recoveryServiceComparison{Source: want, Target: actual, Matches: same})
		r.Services++
		if same {
			r.Matching++
		} else {
			r.Differences++
		}
	}
	return r, nil
}

func InspectRecoveryServices(ctx context.Context, bundle, passFile, coreWork string) (RecoveryServicesReport, error) {
	v, err := loadRecoveryServices(ctx, bundle, passFile, coreWork)
	if err != nil {
		return RecoveryServicesReport{}, err
	}
	return compareRecoveryServices(ctx, v, RunCommand)
}
