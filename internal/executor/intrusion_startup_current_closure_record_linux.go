//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupClosures = "intrusion-startup-closures"
const intrusionStartupCloseAuthorizationLeaf = "authorization.json"
const intrusionStartupCloseReceiptLeaf = "closed.json"
const intrusionStartupCloseRecordBytes = 512 << 10

type intrusionStartupCloseObservation struct {
	Manager            intrusionRejoinManagerIdentity `json:"manager"`
	Generation         uint32                         `json:"generation"`
	ActiveAddresses    []string                       `json:"active_addresses"`
	TargetPresent      bool                           `json:"target_present"`
	TargetPolicySHA256 string                         `json:"target_policy_sha256"`
	RulesetSHA256      string                         `json:"ruleset_sha256"`
	DirectorySHA256    string                         `json:"directory_sha256"`
	CurrentTickets     string                         `json:"current_tickets"`
	At                 string                         `json:"at"`
}

type intrusionStartupCloseAuthorization struct {
	Format        int                              `json:"format"`
	Kind          string                           `json:"kind"`
	ID            string                           `json:"id"`
	Attempt       string                           `json:"attempt"`
	GuardSHA256   string                           `json:"guard_sha256"`
	Pending       intrusionRejoinPin               `json:"pending"`
	Terminal      intrusionRejoinPin               `json:"terminal"`
	Observed      intrusionStartupCloseObservation `json:"observed"`
	RecoveryJobID string                           `json:"recovery_job_id,omitempty"`
}

type intrusionStartupCloseReceipt struct {
	Format        int                `json:"format"`
	State         string             `json:"state"`
	ID            string             `json:"id"`
	Attempt       string             `json:"attempt"`
	Authorization intrusionRejoinPin `json:"authorization"`
	ClosedAt      string             `json:"closed_at"`
	ClosedWallNS  int64              `json:"closed_wall_ns"`
}

type intrusionStartupClosureRecords struct {
	Authorization intrusionStartupCloseAuthorization
	AuthPin       intrusionRejoinPin
	AuthRaw       []byte
	Receipt       intrusionStartupCloseReceipt
	ReceiptPin    intrusionRejoinPin
	ReceiptRaw    []byte
}

func intrusionStartupClosureFilePin(p intrusionRejoinPin) bool {
	return p.Exists && p.Mode == 0600 && p.UID == 0 && p.GID == 0 && p.Inode > 0 && p.Device > 0 && p.Size > 0 && p.Modified > 0 && p.Changed > 0 && intrusionBackendDigestValid(p.SHA256)
}

// Whole immutable historical proof only. An authorization without its durable
// post-unlink receipt NEVER opens normal admission. A missing pending file is
// not a substitute for either record.
func intrusionStartupClosureImage(v intrusionBackendHistoryImage, t intrusionStartupTargetTerminal, g intrusionBackendGuard, inProgress bool, allowed map[string]bool) (out intrusionStartupClosureRecords, err error) {
	bad := errors.New("当前终态缺原关闭授权/持久回执或关闭证据被改动")
	if t.Format != 3 || g.Startup == nil || g.Startup.TicketMetadata != 1 {
		return out, bad
	}
	op := intrusionBackendOperationName(g)
	prefix := intrusionStartupClosures + "/" + op + "/"
	dir := v.Pins[prefix]
	if !dir.Exists {
		for name, p := range v.Pins {
			if p.Exists && strings.HasPrefix(name, prefix) {
				return out, bad
			}
		}
		for name := range v.Data {
			if strings.HasPrefix(name, prefix) {
				return out, bad
			}
		}
		if inProgress {
			return out, nil
		}
		return out, bad
	}
	if dir.Label != prefix || dir.Mode != uint32(os.ModeDir|0700) || dir.UID != 0 || dir.GID != 0 || dir.Device == 0 || dir.Inode == 0 {
		return out, bad
	}
	if allowed != nil {
		allowed[prefix] = true
	}
	authName := prefix + intrusionStartupCloseAuthorizationLeaf
	receiptName := prefix + intrusionStartupCloseReceiptLeaf
	authPin := v.Pins[authName]
	receiptPin := v.Pins[receiptName]
	if !authPin.Exists {
		if receiptPin.Exists || len(v.Data[authName]) > 0 || len(v.Data[receiptName]) > 0 || !inProgress {
			return out, bad
		}
		return out, nil
	}
	raw := v.Data[authName]
	var a intrusionStartupCloseAuthorization
	terminalName := intrusionStartupTerminals + "/" + g.ID + ".json"
	terminalPin := v.Pins[terminalName]
	terminalPin.Label = g.ID + ".json"
	if len(raw) > intrusionStartupCloseRecordBytes || !intrusionStartupClosureFilePin(authPin) || authPin.Label != authName || authPin.Size != int64(len(raw)) || authPin.SHA256 != hardeningJournalDigest(raw) || !intrusionStartupRestartCanonical(raw, &a) || !intrusionStartupCloseAuthorizationVersion(a, g) || a.ID != g.ID || a.Attempt != g.Attempt || a.GuardSHA256 != t.Pending.SHA256 || a.Pending != t.Pending || a.Terminal != terminalPin {
		return out, bad
	}
	snapshot, e := qualifyIntrusionStartupCloseAuthorization(a, t, g, terminalPin, v.Data[intrusionStartupArchiveDirectory+"/"+t.Archive.Label])
	if e != nil {
		return out, e
	}

	authPin.Label = intrusionStartupCloseAuthorizationLeaf
	out.Authorization, out.AuthPin, out.AuthRaw = a, authPin, bytes.Clone(raw)
	if allowed != nil {
		allowed[authName] = true
	}
	if !receiptPin.Exists {
		if len(v.Data[receiptName]) > 0 || !inProgress {
			return out, bad
		}
		return out, nil
	}
	raw = v.Data[receiptName]
	var r intrusionStartupCloseReceipt
	if len(raw) > 8192 || !intrusionStartupClosureFilePin(receiptPin) || receiptPin.Label != receiptName || receiptPin.Size != int64(len(raw)) || receiptPin.SHA256 != hardeningJournalDigest(raw) || !intrusionStartupRestartCanonical(raw, &r) || r.Format != 1 || r.State != "pending-removed-synced" || r.ID != g.ID || r.Attempt != g.Attempt || r.Authorization != authPin || r.ClosedWallNS < snapshot.RecordedWallNS || !hardeningCanonicalTime(r.ClosedAt) || time.Unix(0, r.ClosedWallNS).UTC().Format(time.RFC3339) != r.ClosedAt {
		return out, bad
	}
	receiptPin.Label = intrusionStartupCloseReceiptLeaf
	out.Receipt, out.ReceiptPin, out.ReceiptRaw = r, receiptPin, bytes.Clone(raw)
	if allowed != nil {
		allowed[receiptName] = true
	}
	return out, nil
}

func equalIntrusionStartupCloseAddresses(a, b []string) bool {
	if a == nil || b == nil || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func intrusionStartupCloseAuthorizationVersion(a intrusionStartupCloseAuthorization, g intrusionBackendGuard) bool {
	return a.Format == 1 && a.Kind == "current-target-close-v1" && a.RecoveryJobID == "" || a.Format == 2 && a.Kind == "current-target-close-v2" && core.ValidID(a.RecoveryJobID) && a.RecoveryJobID != g.ID && a.RecoveryJobID != g.Attempt
}
func intrusionStartupRecoveryOwner(ctx context.Context, g intrusionBackendGuard) (string, error) {
	raw := ctx.Value(intrusionJobContextKey{})
	if raw == nil {
		return "", nil
	}
	id, ok := raw.(string)
	if !ok || !core.ValidID(id) || id == g.ID || id == g.Attempt {
		return "", errors.New("目标关闭缺独立原恢复任务身份")
	}
	return id, nil
}
func intrusionStartupCloseOwnerCurrent(ctx context.Context, g intrusionBackendGuard, r intrusionStartupClosureRecords) error {
	owner, e := intrusionStartupRecoveryOwner(ctx, g)
	if e != nil {
		return e
	}
	if owner == "" || !r.AuthPin.Exists {
		return nil
	}
	if r.Authorization.Format != 2 || r.Authorization.RecoveryJobID != owner {
		return errors.New("关闭授权属于另一恢复任务或未登记原恢复身份，未接管或改写")
	}
	return nil
}

func intrusionStartupCloseAuthorizationBody(g intrusionBackendGuard, p intrusionStartupPublishedCurrentTargetTerminal, h intrusionStartupCurrentTargetHealth) ([]byte, error) {
	return intrusionStartupCloseAuthorizationBodyForRecovery(g, p, h, "")
}
func intrusionStartupCloseAuthorizationBodyForRecovery(g intrusionBackendGuard, p intrusionStartupPublishedCurrentTargetTerminal, h intrusionStartupCurrentTargetHealth, recovery string) ([]byte, error) {
	now := time.Now()
	w, e := intrusionStartupCurrentRetirementWitness(&h, now.UnixNano())
	if e != nil {
		return nil, e
	}
	r := h.Runtime
	a := intrusionStartupCloseAuthorization{Format: 1, Kind: "current-target-close-v1", ID: g.ID, Attempt: g.Attempt, GuardSHA256: p.candidate.record.Pending.SHA256, Pending: p.candidate.record.Pending, Terminal: p.pin, Observed: intrusionStartupCloseObservation{r.Manager, r.Generation, r.ActiveAddresses, r.TargetPresent, r.TargetPolicySHA256, r.RulesetSHA256, r.DirectorySHA256, w, now.UTC().Format(time.RFC3339)}}
	if recovery != "" {
		a.Format = 2
		a.Kind = "current-target-close-v2"
		a.RecoveryJobID = recovery
	}
	if !intrusionStartupCloseAuthorizationVersion(a, g) {
		return nil, errors.New("关闭授权恢复身份无效")
	}
	raw, e := json.Marshal(a)
	if e != nil {
		return nil, e
	}
	raw = append(raw, '\n')
	if len(raw) > intrusionStartupCloseRecordBytes {
		return nil, errors.New("关闭授权超过固定容量")
	}
	return raw, nil
}

func qualifyIntrusionStartupCloseAuthorization(a intrusionStartupCloseAuthorization, t intrusionStartupTargetTerminal, g intrusionBackendGuard, terminalPin intrusionRejoinPin, archiveBody []byte) (w intrusionStartupCurrentRetirementTickets, err error) {
	bad := errors.New("关闭授权未绑定原终态与当前完整观察")
	if !intrusionStartupCloseAuthorizationVersion(a, g) || a.ID != g.ID || a.Attempt != g.Attempt || a.GuardSHA256 != t.Pending.SHA256 || a.Pending != t.Pending || a.Terminal != terminalPin {
		return w, bad
	}
	archive, e := decodeIntrusionStartupTargetArchiveProtocol(archiveBody)
	if e != nil {
		return w, e
	}
	original := intrusionStartupProtocolTargetArchive{archive, t.Archive}
	o := a.Observed
	h := intrusionStartupLaterTargetHealth{Manager: o.Manager, Generation: o.Generation, ActiveAddresses: o.ActiveAddresses, TargetPresent: o.TargetPresent, TargetPolicySHA256: o.TargetPolicySHA256, RulesetSHA256: o.RulesetSHA256, DirectorySHA256: o.DirectorySHA256, Archive: t.Archive, Factory: archive.Factory}
	if e = qualifyIntrusionStartupTargetRetirementRuntime(g, t.Guard, original, h, true); e != nil {
		return w, e
	}
	proof, w, e := qualifyIntrusionStartupCurrentWitness(g, original, o.Manager, o.CurrentTickets, o.At)
	_, prior, e2 := qualifyIntrusionStartupCurrentWitness(g, original, t.Manager, t.CurrentTickets, t.FinishedAt)
	if e != nil || e2 != nil || !intrusionStartupTerminalLifetimeFollows(t.Manager, o.Manager) || o.Generation < t.Generation || w.RecordedWallNS < prior.RecordedWallNS || w.Samples[0].WallNS < prior.RecordedWallNS || !equalIntrusionStartupCloseAddresses(proof.Addresses, o.ActiveAddresses) {
		return w, errors.Join(bad, e, e2)
	}
	return w, nil
}
