//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"time"

	"local/panel/internal/core"
)

type intrusionStartupProtectionCleanupObservation struct {
	State                       string                               `json:"state"`
	CleanupIntentSHA256         string                               `json:"cleanup_intent_sha256"`
	HistoricalDeleteACKVerified bool                                 `json:"historical_delete_ack_verified"`
	ReceiptState                string                               `json:"receipt_state"`
	CurrentAbsent               bool                                 `json:"current_absent"`
	OriginalWindowVerified      bool                                 `json:"original_window_verified"`
	MutationAuthorized          bool                                 `json:"mutation_authorized"`
	Table                       intrusionStartupProtectionTableProof `json:"table"`
	NativeTable                 []byte                               `json:"native_table"`
}

func decodeIntrusionStartupProtectionCleanupReceipt(raw []byte, i intrusionStartupProtectionCleanupIntent, intentSHA string) (out intrusionStartupProtectionCleanupReceipt, err error) {
	return decodeIntrusionStartupProtectionCleanupReceiptWindow(raw, i.Generation, i.At, intentSHA)
}

func decodeIntrusionStartupProtectionCleanupReceiptWindow(raw []byte, generation uint32, at, intentSHA string) (out intrusionStartupProtectionCleanupReceipt, err error) {
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &out) != nil || !intrusionReceiptExactKeys(raw, "format", "cleanup_intent_sha256", "state", "generation", "absence_raw_sha256", "at") {
		return out, errors.New("原保护删除回执字段缺失或未知")
	}
	b, e := intrusionBackendGuardEncode(out)
	if e != nil || !bytes.Equal(raw, b) || out.Format != 1 || out.CleanupIntentSHA256 != intentSHA || out.State != "delete_acknowledged_absent" || out.Generation != generation+1 || !intrusionBackendDigestValid(out.AbsenceRawSHA256) || !hardeningCanonicalTime(out.At) || out.At < at {
		return out, errors.New("原保护删除确认回执身份或代次不同")
	}
	return out, nil
}

// Observation has no dispatch callback and cannot perform a mutation. Unknown
// history stays unknown even when current absence is verified. No generation,
// nonce, receipt, inode or timestamp is refreshed to make an old result green.
func (c *intrusionNftCAS) observeStartupProtectionCleanup(ctx context.Context, root *os.Root, p intrusionStartupProtectionModel) (out intrusionStartupProtectionCleanupObservation, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	i, raw, origin, pin, e := readIntrusionStartupProtectionCleanupIntent(root, p)
	if e != nil {
		return out, e
	}
	out.CleanupIntentSHA256 = core.Hash(string(raw))
	out.ReceiptState = "missing"
	receipt, rpin, e := intrusionRejoinRead(root, intrusionStartupProtectionCleanupReceiptLeaf, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
	if e != nil {
		return out, e
	}
	if rpin.Exists {
		if intrusionTargetCleanupReceiptPartial(receipt) {
			out.ReceiptState = "partial"
		} else {
			if _, e = decodeIntrusionStartupProtectionCleanupReceipt(receipt, i, out.CleanupIntentSHA256); e != nil {
				return out, e
			}
			out.HistoricalDeleteACKVerified = true
			out.ReceiptState = "complete"
		}
	}
	bounded, done := context.WithTimeout(ctx, 12*time.Second)
	defer done()
	g, e := c.generation(bounded)
	if e != nil {
		return out, e
	}
	s, e := c.observeStartupProtectionOrigin(bounded, root, p, g)
	out.Table = s.Table
	out.NativeTable = s.NativeTable
	if e != nil {
		return out, e
	}
	if s.Table.Present {
		if out.HistoricalDeleteACKVerified || s.Table.Handle != i.TableHandle || s.Shape.Proof.TargetShapeSHA256 != i.TargetShapeSHA256 || g != i.Generation {
			return out, errors.New("原清理后对象/完整结构/内核代次改变，未接管或重发")
		}
		out.State = "original_present_delete_unknown"
		out.OriginalWindowVerified = true
	} else {
		out.CurrentAbsent = s.Table.AbsenceConfirmed
		out.OriginalWindowVerified = g == i.Generation+1
		if !out.OriginalWindowVerified {
			out.State = "absent_generation_changed"
		} else if out.HistoricalDeleteACKVerified {
			out.State = "acknowledged_delete_currently_absent"
		} else {
			out.State = "absent_delete_receipt_unknown"
		}
	}
	_, again, againOrigin, againPin, e := readIntrusionStartupProtectionCleanupIntent(root, p)
	if e != nil || againPin != pin || !bytes.Equal(raw, again) || !bytes.Equal(origin, againOrigin) {
		return out, errors.New("只读清理观察期间原意图改变")
	}
	againReceipt, againRP, e := intrusionRejoinRead(root, intrusionStartupProtectionCleanupReceiptLeaf, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
	if e != nil || againRP != rpin || !bytes.Equal(receipt, againReceipt) {
		return out, errors.New("只读清理观察期间原回执改变")
	}
	return out, nil
}
