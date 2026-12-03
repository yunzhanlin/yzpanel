package core

import (
	"testing"

	"local/panel/internal/appcatalog"
)

func TestWAFUpgradeReceiptRejectsUnboundSuccessAndUnknownFormats(t *testing.T) {
	job, attempt := ID(), ID()
	valid := WAFUpgradeReceipt{JobID: job, AttemptID: attempt, SourceVersion: "2.5.2", TargetVersion: "2.6.0", State: "committed", Operation: "cold", NginxReleaseID: "nginx-system", EngineJobID: ID(), BeforeRevision: 6, Revision: 7}
	for _, state := range []string{"pending", "committed", "rolled_back", "aborted"} {
		r := valid
		r.State = state
		if err := validateWAFUpgradeReceipt(r, job, attempt, "2.6.0"); err != nil {
			t.Fatal("valid original observation refused", state, err)
		}
	}
	for _, edit := range []func(*WAFUpgradeReceipt){
		func(r *WAFUpgradeReceipt) { r.JobID = ID() },
		func(r *WAFUpgradeReceipt) { r.AttemptID = ID() },
		func(r *WAFUpgradeReceipt) { r.AttemptID = job },
		func(r *WAFUpgradeReceipt) { r.SourceVersion = "2.5.3" },
		func(r *WAFUpgradeReceipt) { r.SourceVersion = "2.6.0" },
		func(r *WAFUpgradeReceipt) { r.TargetVersion = "2.6.0-dev" },
		func(r *WAFUpgradeReceipt) { r.State = "succeeded" },
		func(r *WAFUpgradeReceipt) { r.Operation = "" },
		func(r *WAFUpgradeReceipt) { r.Operation = "metadata" },
		func(r *WAFUpgradeReceipt) { r.NginxReleaseID = "php-8.2.35" },
		func(r *WAFUpgradeReceipt) { r.EngineJobID = "foreign" },
		func(r *WAFUpgradeReceipt) { r.BeforeRevision = -1; r.Revision = 0 },
		func(r *WAFUpgradeReceipt) { r.Revision++ },
		func(r *WAFUpgradeReceipt) { r.Revision = r.BeforeRevision },
	} {
		r := valid
		edit(&r)
		if validateWAFUpgradeReceipt(r, job, attempt, "2.6.0") == nil {
			t.Fatal("unbound or incomplete receipt accepted", r)
		}
	}
	if validateWAFUpgradeReceipt(valid, job, attempt, "2.6.1") == nil {
		t.Fatal("receipt was accepted for a different target")
	}
}

func TestWAFUpgradeReceiptRetainsOriginalTargetAcrossDebian12Update(t *testing.T) {
	job, attempt := ID(), ID()
	receipt := WAFUpgradeReceipt{
		JobID: job, AttemptID: attempt, SourceVersion: WAFCountryDataVersion, TargetVersion: appcatalog.CountryDataDebian12Version,
		State: "committed", Operation: "metadata", NginxReleaseID: "nginx-system", BeforeRevision: 6, Revision: 7,
	}
	if err := validateWAFUpgradeReceipt(receipt, job, attempt, appcatalog.CountryDataDebian12Version); err != nil {
		t.Fatal(err)
	}
	if validateWAFUpgradeReceipt(receipt, job, attempt, WAFCountryDataVersion) == nil {
		t.Fatal("a newer receipt completed the original older update")
	}
	receipt.SourceVersion, receipt.TargetVersion = receipt.TargetVersion, receipt.SourceVersion
	if validateWAFUpgradeReceipt(receipt, job, attempt, WAFCountryDataVersion) == nil {
		t.Fatal("an unsupported downgrade was accepted")
	}
}

func TestWAFUpgradeReceiptBindsUbuntuLTSUpdateWithoutChangingOldReceipts(t *testing.T) {
	job, attempt := ID(), ID()
	target := appcatalog.CountryDataUbuntuLTSVersion
	for _, previous := range []string{WAFCountryDataVersion, appcatalog.CountryDataDebian12Version} {
		receipt := WAFUpgradeReceipt{
			JobID: job, AttemptID: attempt, SourceVersion: previous, TargetVersion: target,
			State: "committed", Operation: "metadata", NginxReleaseID: "nginx-system", BeforeRevision: 6, Revision: 7,
		}
		if err := validateWAFUpgradeReceipt(receipt, job, attempt, target); err != nil {
			t.Fatal(err)
		}
		if validateWAFUpgradeReceipt(receipt, job, attempt, previous) == nil {
			t.Fatal("receipt accepted for a different target")
		}
		receipt.SourceVersion, receipt.TargetVersion = target, previous
		if validateWAFUpgradeReceipt(receipt, job, attempt, previous) == nil {
			t.Fatal("downgrade accepted")
		}
	}
}

func TestWAFUpgradeReceiptPassiveModesCannotClaimNativeOrChangedNoop(t *testing.T) {
	job, attempt := ID(), ID()
	r := WAFUpgradeReceipt{JobID: job, AttemptID: attempt, SourceVersion: "2.0.1", TargetVersion: "2.6.0", State: "committed", Operation: "metadata", NginxReleaseID: "nginx-system", BeforeRevision: 6, Revision: 7}
	if err := validateWAFUpgradeReceipt(r, job, attempt, "2.6.0"); err != nil {
		t.Fatal(err)
	}
	r.EngineJobID = ID()
	if validateWAFUpgradeReceipt(r, job, attempt, "2.6.0") == nil {
		t.Fatal("passive update claimed a native engine")
	}
	r.EngineJobID = ""
	r.SourceVersion = "2.6.0"
	r.Operation = "noop"
	r.Revision = r.BeforeRevision
	if err := validateWAFUpgradeReceipt(r, job, attempt, "2.6.0"); err != nil {
		t.Fatal(err)
	}
	r.Revision++
	if validateWAFUpgradeReceipt(r, job, attempt, "2.6.0") == nil {
		t.Fatal("noop changed revision")
	}
}
