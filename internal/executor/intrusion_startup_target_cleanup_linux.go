//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupTargetCleanupOperation = "delete-original-startup-protection-after-loaded-target"

// Format 3 is separate from the original-window (1) and replacement-legacy
// (2) cleanups. Their historical readers must not certify a loaded nft target.
type intrusionStartupTargetCleanupIntent struct {
	Format             int                            `json:"format"`
	Operation          string                         `json:"operation"`
	GuardSHA256        string                         `json:"guard_sha256"`
	CreateIntentSHA256 string                         `json:"create_intent_sha256"`
	OriginSHA256       string                         `json:"origin_sha256"`
	TableHandle        uint64                         `json:"table_handle"`
	TargetShapeSHA256  string                         `json:"target_shape_sha256"`
	TableRawSHA256     string                         `json:"table_raw_sha256"`
	Coverage           intrusionStartupTargetCoverage `json:"coverage"`
	At                 string                         `json:"at"`
}

type intrusionStartupTargetCleanupObserver func(context.Context, bool) (intrusionStartupTargetCoverage, intrusionStartupProtectionOriginSnapshot, error)

func qualifyIntrusionStartupTargetCleanupCoverage(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords, coverage intrusionStartupTargetCoverage) error {
	canonicalGuard, err := intrusionBackendGuardEncode(g)
	if err != nil || !bytes.Equal(canonicalGuard, guard) {
		return errors.New("目标清理观察不是同一原完整守卫字节")
	}
	if _, err := qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, records); err != nil {
		return err
	}
	d, err := intrusionStartupTargetDecisionDecode(records.Raw[0], g, guard)
	if err != nil {
		return err
	}
	if coverage.Format != 1 || coverage.State != "current_loaded_target_observed" || coverage.MutationAuthorized ||
		coverage.GuardSHA256 != hardeningJournalDigest(guard) || coverage.ClaimSHA256 != ledger.ClaimPin.SHA256 ||
		coverage.DecisionSHA256 != records.Pins[0].SHA256 || coverage.AcceptedSHA256 != records.Pins[1].SHA256 || coverage.LoadedSHA256 != records.Pins[2].SHA256 ||
		coverage.FactorySHA256 != d.FactoryRecordsSHA || coverage.PID != strconv.FormatUint(uint64(ledger.Claim.PID), 10) || coverage.Start != strconv.FormatUint(ledger.Claim.Start, 10) ||
		coverage.Generation <= g.Protection.BeforeGeneration || coverage.Generation >= ^uint32(0)-1 ||
		!intrusionBackendDigestValid(coverage.RulesetSHA256) || !intrusionBackendDigestValid(coverage.DirectorySHA256) ||
		coverage.ActiveAddresses == nil || len(coverage.ActiveAddresses) > 512 ||
		coverage.TargetPresent && !intrusionBackendDigestValid(coverage.TargetPolicySHA256) ||
		!coverage.TargetPresent && (len(coverage.ActiveAddresses) != 0 || coverage.TargetPolicySHA256 != "") {
		return errors.New("目标清理缺原已加载目标、实际新接收或完整当前防护范围")
	}
	var previous netip.Addr
	for _, label := range coverage.ActiveAddresses {
		addr, err := netip.ParseAddr(label)
		if err != nil || addr.String() != label || addr.Zone() != "" || addr.Is4In6() || previous.IsValid() && previous.Compare(addr) >= 0 {
			return errors.New("目标清理地址范围不是完整唯一的规范顺序")
		}
		previous = addr
	}
	return nil
}

func validateIntrusionStartupTargetCleanupIntent(i intrusionStartupTargetCleanupIntent, create intrusionStartupProtectionCreateIntent, createRaw []byte,
	g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords) error {
	canonicalCreate, encodeErr := intrusionBackendGuardEncode(create)
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil ||
		encodeErr != nil || !bytes.Equal(canonicalCreate, createRaw) ||
		i.Format != 3 || i.Operation != intrusionStartupTargetCleanupOperation || i.GuardSHA256 != hardeningJournalDigest(guard) ||
		i.GuardSHA256 != ledger.Scope.GuardSHA || i.CreateIntentSHA256 != hardeningJournalDigest(createRaw) ||
		i.OriginSHA256 != ledger.Scope.OriginSHA || !intrusionBackendDigestValid(i.OriginSHA256) ||
		create.Format != 1 || create.Operation != "create-original-startup-protection" || create.GuardSHA256 != i.GuardSHA256 ||
		!intrusionBackendDigestValid(create.ModelSHA256) || !intrusionBackendDigestValid(create.ModuleSHA256) || !core.ValidID(create.Nonce) ||
		create.ID != ledger.Scope.Job || create.Attempt != ledger.Scope.Attempt || create.Control != ledger.Scope.Control ||
		create.Boot != ledger.Scope.BootID || create.NetNS != ledger.Scope.NetNS || create.BeforeGeneration != g.Protection.BeforeGeneration ||
		i.TableHandle == 0 || i.TableHandle > 1<<53-1 || !intrusionBackendDigestValid(i.TargetShapeSHA256) || !intrusionBackendDigestValid(i.TableRawSHA256) ||
		!hardeningCanonicalTime(i.At) || !hardeningCanonicalTime(create.At) || i.At < create.At {
		return errors.New("目标清理意图未绑定原创建、模型、加载和确切临时表")
	}
	return qualifyIntrusionStartupTargetCleanupCoverage(g, guard, ledger, records, i.Coverage)
}

func readIntrusionStartupTargetCleanupIntent(root *os.Root, create intrusionStartupProtectionCreateIntent, createRaw []byte,
	g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords) (out intrusionStartupTargetCleanupIntent, pin intrusionRejoinPin, err error) {
	raw, pin, err := intrusionStartupReadRestartRecord(root, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupHandoffLimit)
	if err != nil || !pin.Exists {
		return out, pin, err
	}
	if decodeIntrusionV2JSON(raw, &out) != nil {
		return out, pin, errors.New("目标清理原意图缺失、部分或字段未知")
	}
	canonical, err := intrusionBackendGuardEncode(out)
	if err != nil || !bytes.Equal(canonical, raw) {
		return out, pin, errors.New("目标清理原意图不是规范原字节")
	}
	return out, pin, validateIntrusionStartupTargetCleanupIntent(out, create, createRaw, g, guard, ledger, records)
}

func readIntrusionStartupTargetCleanupOrigin(root *os.Root, create intrusionStartupProtectionCreateIntent, createRaw []byte, ledger intrusionStartupRestartLedger) (out intrusionStartupProtectionOriginReceipt, pin intrusionRejoinPin, err error) {
	raw, pin, err := intrusionStartupReadRestartRecord(root, intrusionStartupProtectionOriginLeaf, 8192)
	if err != nil || !pin.Exists || pin.Mode != 0600 || pin.SHA256 != ledger.Scope.OriginSHA || decodeIntrusionV2JSON(raw, &out) != nil {
		return out, pin, errors.Join(errors.New("目标清理缺原完整创建确认"), err)
	}
	canonical, err := intrusionBackendGuardEncode(out)
	if err != nil || !bytes.Equal(canonical, raw) || out.Format != 1 || out.CreateIntentSHA256 != hardeningJournalDigest(createRaw) ||
		out.Generation != create.BeforeGeneration+1 || out.TableHandle == 0 || out.TableHandle > 1<<53-1 ||
		!intrusionBackendDigestValid(out.TableRawSHA256) || !intrusionBackendDigestValid(out.TargetShapeSHA256) ||
		!hardeningCanonicalTime(out.At) || out.At < create.At {
		return out, pin, errors.New("目标清理原创建确认与原来源或规范图像不同")
	}
	return out, pin, nil
}

func verifyIntrusionStartupTargetCleanupSnapshot(p intrusionStartupProtectionModel, createRaw []byte, i intrusionStartupTargetCleanupIntent, coverage intrusionStartupTargetCoverage, origin intrusionStartupProtectionOriginSnapshot) error {
	if err := validateIntrusionStartupProtectionOriginSnapshot(p, createRaw, origin); err != nil {
		return err
	}
	if !reflect.DeepEqual(coverage, i.Coverage) || origin.Table.Generation != coverage.Generation || origin.Table.Handle != i.TableHandle || origin.Shape.Proof.TargetShapeSHA256 != i.TargetShapeSHA256 {
		return errors.New("目标清理前原目标防护或原临时表图像改变")
	}
	return nil
}

func verifyIntrusionStartupTargetCleanupAbsence(g intrusionBackendGuard, i intrusionStartupTargetCleanupIntent, coverage intrusionStartupTargetCoverage, origin intrusionStartupProtectionOriginSnapshot, acknowledged bool) error {
	old := i.Coverage
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || origin.Table.Format != 1 ||
		origin.Table.Table != g.Protection.Table || origin.Table.NetNS != g.Protection.NetNS || origin.Table.Handle != 0 ||
		len(origin.NativeTable) < 20 || len(origin.NativeTable) > 24<<10 || origin.Table.RawSHA256 != hardeningJournalDigest(origin.NativeTable) ||
		!reflect.DeepEqual(origin.Shape, intrusionStartupProtectionShapeSnapshot{}) ||
		!origin.Table.AbsenceConfirmed || origin.Table.Present || origin.Table.MarkerMatched || origin.Table.MutationAuthorized ||
		origin.Table.IntentSHA256 != i.CreateIntentSHA256 || origin.Table.Generation != coverage.Generation ||
		coverage.Generation < old.Generation+1 || !acknowledged && coverage.Generation != old.Generation+1 ||
		coverage.GuardSHA256 != old.GuardSHA256 || coverage.ClaimSHA256 != old.ClaimSHA256 || coverage.PID != old.PID || coverage.Start != old.Start ||
		coverage.DecisionSHA256 != old.DecisionSHA256 || coverage.AcceptedSHA256 != old.AcceptedSHA256 || coverage.LoadedSHA256 != old.LoadedSHA256 || coverage.FactorySHA256 != old.FactorySHA256 {
		return errors.New("目标清理未取得原确切缺失及同一已加载目标，未重发")
	}
	return nil
}

// No public RPC selects this protocol. The original fixed format-4 recovery
// controller must supply the live loaded-target observer and exact records.
// Existing intent always takes the read-only branch, including lost ACKs.
func (c *intrusionNftCAS) recoverStartupLoadedTargetCleanup(ctx context.Context, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords, observe intrusionStartupTargetCleanupObserver) (err error) {
	if c == nil || observe == nil || !ledger.ClaimPin.Exists || c.ns != ledger.Scope.NetNS || c.ns != p.Spec.NetNS {
		return errors.New("目标清理缺原网络和完整当前观察")
	}
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	g, err := intrusionBackendGuardDecode(p.Guard)
	if err != nil || g.Startup == nil || g.Startup.Format != 4 || validateIntrusionStartupProtectionModel(p) != nil {
		return errors.New("目标清理缺原格式4保护模型")
	}
	modelRaw, err := intrusionBackendGuardEncode(p)
	if err != nil || hardeningJournalDigest(modelRaw) != ledger.Scope.ModelSHA {
		return errors.New("目标清理保护模型不是原交接的完整文件图像")
	}
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err = intrusionFileRootCurrent(native, native.Name()); err != nil {
		return err
	}
	if err = intrusionStartupProtectionCleanupInventory(native); err != nil {
		return err
	}
	create, createRaw, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil {
		return err
	}
	confirmed, originPin, err := readIntrusionStartupTargetCleanupOrigin(native, create, createRaw, ledger)
	if err != nil {
		return err
	}
	readIntent := func() (intrusionStartupTargetCleanupIntent, intrusionRejoinPin, error) {
		return readIntrusionStartupTargetCleanupIntent(native, create, createRaw, g, p.Guard, ledger, records)
	}
	i, pin, err := readIntent()
	if err != nil {
		return err
	}
	if pin.Exists && (i.TableHandle != confirmed.TableHandle || i.TargetShapeSHA256 != confirmed.TargetShapeSHA256) {
		return errors.New("目标清理原意图与原创建确认的句柄或图像不同")
	}
	receipt, receiptPin, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
	if err != nil || !pin.Exists && receiptPin.Exists {
		return errors.Join(errors.New("目标清理回执缺同一原意图"), err)
	}
	if receiptPin.Exists {
		if _, err = decodeIntrusionStartupProtectionCleanupReceiptWindow(receipt, i.Coverage.Generation, i.At, pin.SHA256); err != nil {
			return err
		}
	}
	still := func() error {
		if err := intrusionFileRootCurrent(native, native.Name()); err != nil {
			return err
		}
		again, now, err := readIntent()
		if err != nil || now != pin || !reflect.DeepEqual(again, i) {
			return errors.Join(errors.New("目标清理原意图在观察期间改变"), err)
		}
		_, actual, err := readIntrusionStartupProtectionIntent(native, p)
		if err != nil || !bytes.Equal(actual, createRaw) {
			return errors.New("目标清理原创建意图改变")
		}
		_, currentOrigin, err := readIntrusionStartupTargetCleanupOrigin(native, create, createRaw, ledger)
		if err != nil || currentOrigin != originPin {
			return errors.New("目标清理原创建确认身份改变")
		}
		_, now, err = intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
		if err != nil || now != receiptPin {
			return errors.New("目标清理原回执在观察期间改变")
		}
		return bounded.Err()
	}
	if pin.Exists {
		coverage, origin, err := observe(bounded, true)
		if err != nil {
			return err
		}
		if err = qualifyIntrusionStartupTargetCleanupCoverage(g, p.Guard, ledger, records, coverage); err != nil {
			return err
		}
		if err = verifyIntrusionStartupTargetCleanupAbsence(g, i, coverage, origin, receiptPin.Exists); err != nil {
			return err
		}
		return still()
	}
	coverage, origin, err := observe(bounded, false)
	if err != nil {
		return err
	}
	i = intrusionStartupTargetCleanupIntent{3, intrusionStartupTargetCleanupOperation, ledger.Scope.GuardSHA, hardeningJournalDigest(createRaw), ledger.Scope.OriginSHA,
		origin.Table.Handle, origin.Shape.Proof.TargetShapeSHA256, origin.Table.RawSHA256, coverage, core.Now()}
	if err = validateIntrusionStartupTargetCleanupIntent(i, create, createRaw, g, p.Guard, ledger, records); err != nil {
		return err
	}
	if i.TableHandle != confirmed.TableHandle || i.TargetShapeSHA256 != confirmed.TargetShapeSHA256 {
		return errors.New("目标清理当前临时表不是原确认创建的对象")
	}
	if err = verifyIntrusionStartupTargetCleanupSnapshot(p, createRaw, i, coverage, origin); err != nil {
		return err
	}
	raw, err := intrusionBackendGuardEncode(i)
	if err != nil {
		return err
	}
	if err = intrusionBackendExclusiveWrite(native, intrusionStartupProtectionCleanupIntentLeaf, raw); err != nil {
		return err
	}
	_, pin, err = readIntent()
	if err != nil || pin.SHA256 != hardeningJournalDigest(raw) {
		return errors.Join(errors.New("目标清理意图未完整持久保存"), err)
	}
	coverage, origin, err = observe(bounded, false)
	if err != nil {
		return err
	}
	if err = verifyIntrusionStartupTargetCleanupSnapshot(p, createRaw, i, coverage, origin); err != nil {
		return err
	}
	if err = still(); err != nil {
		return err
	}
	if _, err = c.delete(bounded, coverage.Generation, i.TableHandle); err != nil {
		return err
	}
	coverage, origin, err = observe(bounded, true)
	if err != nil {
		return err
	}
	if err = qualifyIntrusionStartupTargetCleanupCoverage(g, p.Guard, ledger, records, coverage); err != nil {
		return err
	}
	if err = verifyIntrusionStartupTargetCleanupAbsence(g, i, coverage, origin, false); err != nil {
		return err
	}
	if err = still(); err != nil {
		return err
	}
	out := intrusionStartupProtectionCleanupReceipt{1, pin.SHA256, "delete_acknowledged_absent", coverage.Generation, origin.Table.RawSHA256, core.Now()}
	encoded, err := intrusionBackendGuardEncode(out)
	if err != nil {
		return err
	}
	if _, err = decodeIntrusionStartupProtectionCleanupReceiptWindow(encoded, i.Coverage.Generation, i.At, pin.SHA256); err != nil {
		return err
	}
	return intrusionBackendExclusiveWrite(native, intrusionStartupProtectionCleanupReceiptLeaf, encoded)
}
