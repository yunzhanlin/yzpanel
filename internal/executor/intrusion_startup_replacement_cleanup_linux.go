//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupReplacementCleanupOperation = "delete-original-startup-protection-after-replacement"

type intrusionStartupReplacementCleanupIntent struct {
	Format             int                               `json:"format"`
	Operation          string                            `json:"operation"`
	GuardSHA256        string                            `json:"guard_sha256"`
	CreateIntentSHA256 string                            `json:"create_intent_sha256"`
	OriginSHA256       string                            `json:"origin_sha256"`
	TableHandle        uint64                            `json:"table_handle"`
	TargetShapeSHA256  string                            `json:"target_shape_sha256"`
	TableRawSHA256     string                            `json:"table_raw_sha256"`
	Coverage           intrusionStartupReplacementKernel `json:"coverage"`
	At                 string                            `json:"at"`
}

type intrusionStartupReplacementCleanupObserver func(context.Context, bool) (intrusionStartupReplacementKernel, intrusionStartupProtectionOriginSnapshot, error)

func validateIntrusionStartupReplacementCleanupIntent(i intrusionStartupReplacementCleanupIntent, create intrusionStartupProtectionCreateIntent, createRaw []byte, scope intrusionStartupHandoffScope, claimSHA string) error {
	c := i.Coverage
	if i.Format != 2 || i.Operation != intrusionStartupReplacementCleanupOperation || i.GuardSHA256 != create.GuardSHA256 ||
		i.GuardSHA256 != scope.GuardSHA || i.CreateIntentSHA256 != hardeningJournalDigest(createRaw) ||
		i.OriginSHA256 != scope.OriginSHA || !intrusionBackendDigestValid(i.OriginSHA256) ||
		create.ID != scope.Job || create.Attempt != scope.Attempt || create.Control != scope.Control ||
		create.Boot != scope.BootID || create.NetNS != scope.NetNS ||
		i.TableHandle == 0 || i.TableHandle > 1<<53-1 || !intrusionBackendDigestValid(i.TargetShapeSHA256) ||
		!intrusionBackendDigestValid(i.TableRawSHA256) || c.ClaimSHA256 != claimSHA || !intrusionBackendDigestValid(claimSHA) ||
		c.Generation < create.BeforeGeneration+1 || c.Generation >= ^uint32(0)-1 ||
		!intrusionBackendDigestValid(c.RulesetSHA256) || !intrusionBackendDigestValid(c.DirectorySHA256) ||
		!intrusionBackendDigestValid(c.IPv4SHA256) || !intrusionBackendDigestValid(c.IPv6SHA256) ||
		c.ActiveAddresses == nil || len(c.ActiveAddresses) > 512 ||
		!hardeningCanonicalTime(i.At) || i.At < create.At {
		return errors.New("替换后清理意图未绑定原创建、接收和当前内核核验")
	}
	return nil
}

func readIntrusionStartupReplacementCleanupIntent(root *os.Root, create intrusionStartupProtectionCreateIntent, createRaw []byte, scope intrusionStartupHandoffScope, claimSHA string) (out intrusionStartupReplacementCleanupIntent, pin intrusionRejoinPin, err error) {
	raw, pin, err := intrusionStartupReadRestartRecord(root, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupHandoffLimit)
	if err != nil || !pin.Exists {
		return out, pin, err
	}
	if decodeIntrusionV2JSON(raw, &out) != nil {
		return out, pin, errors.New("替换后清理意图不完整")
	}
	again, err := intrusionBackendGuardEncode(out)
	if err != nil || !bytes.Equal(again, raw) {
		return out, pin, errors.New("替换后清理意图不是原规范字节")
	}
	return out, pin, validateIntrusionStartupReplacementCleanupIntent(out, create, createRaw, scope, claimSHA)
}

func verifyIntrusionStartupReplacementCleanupSnapshot(p intrusionStartupProtectionModel, createRaw []byte, i intrusionStartupReplacementCleanupIntent, coverage intrusionStartupReplacementKernel, origin intrusionStartupProtectionOriginSnapshot) error {
	if err := validateIntrusionStartupProtectionOriginSnapshot(p, createRaw, origin); err != nil {
		return err
	}
	if !reflect.DeepEqual(coverage, i.Coverage) || origin.Table.Generation != coverage.Generation ||
		origin.Table.Handle != i.TableHandle || origin.Shape.Proof.TargetShapeSHA256 != i.TargetShapeSHA256 {
		return errors.New("替换后当前接替保护或原临时规则已改变，保留清理意图")
	}
	return nil
}

func verifyIntrusionStartupReplacementAbsence(intent intrusionStartupReplacementCleanupIntent, coverage intrusionStartupReplacementKernel, origin intrusionStartupProtectionOriginSnapshot, acknowledged bool) error {
	minimum := intent.Coverage.Generation + 1
	// A confirmed historical deletion remains confirmed. Fresh absence and
	// live coverage can be verified at a later generation. With no ACK, only
	// the original adjacent generation provides the expected observation.
	if !origin.Table.AbsenceConfirmed || origin.Table.Present || origin.Table.MarkerMatched ||
		origin.Table.IntentSHA256 != intent.CreateIntentSHA256 || coverage.ClaimSHA256 != intent.Coverage.ClaimSHA256 ||
		coverage.Generation < minimum || !acknowledged && coverage.Generation != minimum ||
		origin.Table.Generation != coverage.Generation {
		return errors.New("替换后清理缺原确认或当前确切缺失，未重新派发")
	}
	return nil
}

// Existing intent always selects observation. The proof callback must freshly
// verify the original service, native owner and replacement coverage. It may
// admit the original table's exact ENOENT after deletion, never another table.
func (c *intrusionNftCAS) recoverStartupReplacementCleanup(
	ctx context.Context, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, observe intrusionStartupReplacementCleanupObserver,
) (err error) {
	if !ledger.ClaimPin.Exists || c == nil || c.ns != ledger.Scope.NetNS || observe == nil {
		return errors.New("替换后清理缺原接收、原网络或独立观察")
	}
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err = intrusionStartupProtectionCleanupInventory(native); err != nil {
		return err
	}
	create, createRaw, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil {
		return err
	}
	claimSHA, scope := ledger.ClaimPin.SHA256, ledger.Scope
	readIntent := func() (intrusionStartupReplacementCleanupIntent, intrusionRejoinPin, error) {
		return readIntrusionStartupReplacementCleanupIntent(native, create, createRaw, scope, claimSHA)
	}
	intent, pin, err := readIntent()
	if err != nil {
		return err
	}
	receipt, receiptPin, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
	if err != nil {
		return err
	}
	if !pin.Exists && receiptPin.Exists {
		return errors.New("替换后清理有孤立回执，保留原状态")
	}
	if receiptPin.Exists {
		if _, err = decodeIntrusionStartupProtectionCleanupReceiptWindow(receipt, intent.Coverage.Generation, intent.At, pin.SHA256); err != nil {
			return err
		}
	}
	still := func() error {
		again, current, e := readIntent()
		if e != nil || current != pin || !reflect.DeepEqual(again, intent) {
			return errors.New("替换后原清理意图在观察期间改变")
		}
		_, currentCreate, e := readIntrusionStartupProtectionIntent(native, p)
		if e != nil || !bytes.Equal(createRaw, currentCreate) {
			return errors.New("替换后原创建意图在观察期间改变")
		}
		_, currentReceipt, e := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
		if e != nil || currentReceipt != receiptPin {
			return errors.New("替换后原清理回执在观察期间改变")
		}
		return nil
	}
	if pin.Exists {
		coverage, origin, err := observe(bounded, true)
		if err != nil {
			return err
		}
		if err = verifyIntrusionStartupReplacementAbsence(intent, coverage, origin, receiptPin.Exists); err != nil {
			return err
		}
		return still()
	}

	coverage, origin, err := observe(bounded, false)
	if err != nil {
		return err
	}
	intent = intrusionStartupReplacementCleanupIntent{
		Format: 2, Operation: intrusionStartupReplacementCleanupOperation, GuardSHA256: scope.GuardSHA,
		CreateIntentSHA256: hardeningJournalDigest(createRaw), OriginSHA256: scope.OriginSHA,
		TableHandle: origin.Table.Handle, TargetShapeSHA256: origin.Shape.Proof.TargetShapeSHA256,
		TableRawSHA256: origin.Table.RawSHA256, Coverage: coverage, At: core.Now(),
	}
	if err = validateIntrusionStartupReplacementCleanupIntent(intent, create, createRaw, scope, claimSHA); err != nil {
		return err
	}
	if err = verifyIntrusionStartupReplacementCleanupSnapshot(p, createRaw, intent, coverage, origin); err != nil {
		return err
	}
	raw, err := intrusionBackendGuardEncode(intent)
	if err != nil {
		return err
	}
	if err = intrusionBackendExclusiveWrite(native, intrusionStartupProtectionCleanupIntentLeaf, raw); err != nil {
		return err
	}
	_, pin, err = readIntent()
	if err != nil || pin.SHA256 != hardeningJournalDigest(raw) {
		return errors.Join(errors.New("替换后清理意图未完整持久化"), err)
	}
	coverage, origin, err = observe(bounded, false)
	if err != nil {
		return err
	}
	if err = verifyIntrusionStartupReplacementCleanupSnapshot(p, createRaw, intent, coverage, origin); err != nil {
		return err
	}
	if err = still(); err != nil {
		return err
	}
	if _, err = c.delete(bounded, coverage.Generation, intent.TableHandle); err != nil {
		return err
	}
	coverage, origin, err = observe(bounded, true)
	if err != nil {
		return err
	}
	if err = verifyIntrusionStartupReplacementAbsence(intent, coverage, origin, false); err != nil {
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
	return intrusionBackendExclusiveWrite(native, intrusionStartupProtectionCleanupReceiptLeaf, encoded)
}
