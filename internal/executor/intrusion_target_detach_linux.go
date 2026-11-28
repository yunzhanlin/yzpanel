//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// A single durable decision authorizes only the exact in-process reference
// exchange. It never authorizes native deletion, stop, ticket replay or final
// rollback. Cleanup history is carried forward without filling missing bytes.
type intrusionTargetDetachDecision struct {
	Format                     int    `json:"format"`
	ID                         string `json:"id"`
	Attempt                    string `json:"attempt"`
	GuardSHA256                string `json:"guard_sha256"`
	ModuleSHA256               string `json:"module_sha256"`
	ArmSHA256                  string `json:"arm_sha256"`
	FenceSHA256                string `json:"fence_sha256"`
	ObservationSHA256          string `json:"observation_sha256"`
	CleanupIntentSHA256        string `json:"cleanup_intent_sha256"`
	CleanupReceiptSHA256       string `json:"cleanup_receipt_sha256"`
	CleanupReceiptState        string `json:"cleanup_receipt_state"`
	HistoricalCleanupConfirmed bool   `json:"historical_cleanup_confirmed"`
	ContinuationBasis          string `json:"continuation_basis"`
	CurrentPhaseSHA256         string `json:"current_phase_sha256"`
	NetNS                      uint64 `json:"netns"`
	At                         string `json:"at"`
}

func intrusionTargetDetachDecisionDecode(raw []byte, g intrusionBackendGuard) (v intrusionTargetDetachDecision, err error) {
	bad := errors.New("原动作移除决定不完整、非规范或身份不匹配")
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &v) != nil || !intrusionReceiptExactKeys(raw, "format", "id", "attempt", "guard_sha256", "module_sha256", "arm_sha256", "fence_sha256", "observation_sha256", "cleanup_intent_sha256", "cleanup_receipt_sha256", "cleanup_receipt_state", "historical_cleanup_confirmed", "continuation_basis", "current_phase_sha256", "netns", "at") {
		return v, bad
	}
	if v.Format != 1 || v.ID != g.ID || v.Attempt != g.Attempt || v.NetNS == 0 || !intrusionCleanupCanonicalTime(v.At) {
		return v, bad
	}
	for _, digest := range []string{v.GuardSHA256, v.ModuleSHA256, v.ArmSHA256, v.FenceSHA256, v.ObservationSHA256, v.CleanupIntentSHA256, v.CurrentPhaseSHA256} {
		if !intrusionBackendDigestValid(digest) {
			return v, bad
		}
	}
	switch v.CleanupReceiptState {
	case "missing":
		if v.CleanupReceiptSHA256 != "" || v.HistoricalCleanupConfirmed {
			return v, bad
		}
	case "partial_unknown":
		if !intrusionBackendDigestValid(v.CleanupReceiptSHA256) || v.HistoricalCleanupConfirmed {
			return v, bad
		}
	case "confirmed":
		if !intrusionBackendDigestValid(v.CleanupReceiptSHA256) || !v.HistoricalCleanupConfirmed {
			return v, bad
		}
	default:
		return v, bad
	}
	basis := "current_absence_and_legacy_coverage_not_commit_history"
	if v.HistoricalCleanupConfirmed {
		basis = "original_receipt_and_current_legacy_coverage"
	}
	if v.ContinuationBasis != basis {
		return v, bad
	}
	at, _ := time.Parse(time.RFC3339Nano, v.At)
	start, _ := time.Parse(time.RFC3339Nano, g.StartedAt)
	if at.Before(start) {
		return v, bad
	}
	canonical, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(canonical, raw) {
		return v, bad
	}
	return v, nil
}

type intrusionTargetDetachResult struct {
	Format              int                                `json:"format"`
	ID                  string                             `json:"id"`
	Attempt             string                             `json:"attempt"`
	DecisionSHA256      string                             `json:"decision_sha256"`
	ModuleSHA256        string                             `json:"module_sha256"`
	PID                 string                             `json:"pid"`
	Start               string                             `json:"start"`
	NetNS               uint64                             `json:"netns"`
	State               string                             `json:"state"`
	BeforeMapping       uint64                             `json:"before_mapping"`
	AfterMapping        uint64                             `json:"after_mapping"`
	LegacyObject        uint64                             `json:"legacy_object"`
	OldMappingUnchanged bool                               `json:"old_mapping_unchanged"`
	NativeCalled        bool                               `json:"native_called"`
	TicketsMutated      bool                               `json:"tickets_mutated"`
	Resume              *intrusionTargetDetachResultResume `json:"resume,omitempty"`
}

type intrusionTargetDetachResultResume struct {
	ControlID    string `json:"control_id"`
	IntentSHA256 string `json:"intent_sha256"`
}

func intrusionTargetDetachResultDecode(raw []byte, d intrusionTargetDetachDecision, decisionSHA string, g intrusionBackendGuard) (v intrusionTargetDetachResult, err error) {
	return intrusionTargetDetachResultDecodeWithResume(raw, d, decisionSHA, g, nil)
}

func intrusionTargetDetachResultDecodeWithResume(raw []byte, d intrusionTargetDetachDecision, decisionSHA string, g intrusionBackendGuard, resume *intrusionTargetDetachResumeEvidence) (v intrusionTargetDetachResult, err error) {
	bad := errors.New("原动作移除结果不完整或冲突")
	keys := []string{"format", "id", "attempt", "decision_sha256", "module_sha256", "pid", "start", "netns", "state", "before_mapping", "after_mapping", "legacy_object", "old_mapping_unchanged", "native_called", "tickets_mutated"}
	format := 1
	if resume != nil {
		keys = append(keys, "resume")
		format = 2
	}
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &v) != nil || !intrusionReceiptExactKeys(raw, keys...) {
		return v, bad
	}
	if v.Format != format || v.ID != d.ID || v.Attempt != d.Attempt || v.DecisionSHA256 != decisionSHA || v.ModuleSHA256 != d.ModuleSHA256 || v.NetNS != d.NetNS || v.PID != g.Kernel.CurrentTiming.PID || v.Start != g.Kernel.CurrentTiming.ProcessStart || v.State != "exact_original_target_action_detached_legacy_retained" || !v.OldMappingUnchanged || v.NativeCalled || v.TicketsMutated || v.BeforeMapping == v.AfterMapping {
		return v, bad
	}
	if resume != nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || !intrusionReceiptExactKeys(fields["resume"], "control_id", "intent_sha256") || v.Resume == nil || v.Resume.ControlID != resume.Intent.ControlID || v.Resume.IntentSHA256 != resume.SHA256 {
			return v, bad
		}
	} else if v.Resume != nil {
		return v, bad
	}
	for _, id := range []uint64{v.BeforeMapping, v.AfterMapping, v.LegacyObject} {
		if id == 0 || id >= 1<<53 {
			return v, bad
		}
	}
	// Python emits sorted compact JSON. Re-encode a map for that exact contract.
	var m map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&m) != nil {
		return v, bad
	}
	for _, key := range []string{"old_mapping_unchanged", "native_called", "tickets_mutated"} {
		if _, ok := m[key].(bool); !ok {
			return v, bad
		}
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return v, bad
	}
	return v, nil
}

type intrusionTargetDetachObservation struct {
	Decision                  intrusionTargetDetachDecision         `json:"decision"`
	DecisionSHA256            string                                `json:"decision_sha256"`
	Result                    *intrusionTargetDetachResult          `json:"result,omitempty"`
	ResultState               string                                `json:"result_state"`
	ResultSHA256              string                                `json:"result_sha256,omitempty"`
	State                     string                                `json:"state"`
	Current                   intrusionTargetCleanupObservation     `json:"current"`
	Resume                    *intrusionTargetDetachResumeIntent    `json:"resume,omitempty"`
	ResumeSHA256              string                                `json:"resume_sha256,omitempty"`
	ResumeChain               []intrusionTargetDetachResumeEvidence `json:"resume_chain,omitempty"`
	CurrentConfirmation       *intrusionTargetDetachCurrent         `json:"current_confirmation,omitempty"`
	CurrentConfirmationSHA256 string                                `json:"current_confirmation_sha256,omitempty"`
	resumeSnapshot            intrusionDetachResumeChain
	records                   map[string]intrusionDetachResumeRecord
}

func (o *intrusionTargetDetachObservation) Close() error { return o.Current.Close() }

func (s *Service) observeIntrusionTargetDetachment(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (out intrusionTargetDetachObservation, err error) {
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	identities := map[string]os.FileInfo{}
	for _, leaf := range []string{"target-detach.intent.json", "target-detach.result.json", intrusionDetachCurrentName} {
		i, e := module.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		identities[leaf] = i
	}
	decision, err := hardeningReadBackupLimit(module, "target-detach.intent.json", filepath.Join(base, "target-detach.intent.json"), true, 8192)
	if err != nil {
		return out, err
	}
	if !decision.existed || decision.mode != 0600 {
		return out, errors.New("缺原动作移除决定")
	}
	out.Decision, err = intrusionTargetDetachDecisionDecode(decision.data, g)
	if err != nil {
		return out, err
	}
	out.DecisionSHA256 = hardeningJournalDigest(decision.data)
	chain, err := intrusionReadDetachResumeChain(module, base, out.Decision, out.DecisionSHA256)
	if err != nil {
		return out, err
	}
	var evidence *intrusionTargetDetachResumeEvidence
	if len(chain.Nodes) > 0 {
		latest := chain.Nodes[len(chain.Nodes)-1]
		out.Resume = &latest.Intent
		out.ResumeSHA256 = latest.SHA256
		evidence = &latest
		out.ResumeChain = chain.Nodes
	}
	result, err := intrusionRecoveryReadResult(module, filepath.Join(base, "target-detach.result.json"), "target-detach.result.json")
	if err != nil {
		return out, err
	}
	confirmation, err := hardeningReadBackupLimit(module, intrusionDetachCurrentName, filepath.Join(base, intrusionDetachCurrentName), true, 8192)
	if err != nil {
		return out, err
	}
	for _, leaf := range []string{"target-detach.intent.json", "target-detach.result.json", intrusionDetachCurrentName} {
		i, e := module.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		if !intrusionCleanupRecordSame(identities[leaf], i) {
			return out, errors.New("读原移除决定/结果/当前确认期间记录身份改变")
		}
	}
	current, err := s.observeIntrusionTargetCleanup(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			current.Close()
		}
	}()
	d := out.Decision
	b := current.boundary
	binding, e := s.readIntrusionTicketBinding(module, g, raw)
	if e != nil {
		return out, e
	}
	if !current.ContinueWithoutDelete || d.GuardSHA256 != b.GuardSHA256 || d.ModuleSHA256 != binding.ModuleSHA256 || d.ArmSHA256 != b.ArmSHA256 || d.FenceSHA256 != b.FenceSHA256 || d.ObservationSHA256 != b.ObservationSHA256 || d.CleanupIntentSHA256 != current.IntentSHA256 || d.CleanupReceiptSHA256 != current.ReceiptSHA256 || d.CleanupReceiptState != current.ReceiptState || d.HistoricalCleanupConfirmed != current.HistoricalCommitConfirmed || d.ContinuationBasis != current.ContinuationBasis || d.NetNS != intrusionTargetNetNS() {
		return out, errors.New("当前原移除决定/清理历史/完整保护边界改变")
	}
	out.ResultState = "missing"
	if result.existed {
		out.ResultSHA256 = hardeningJournalDigest(result.data)
		if intrusionTargetCleanupReceiptPartial(result.data) {
			out.ResultState = "partial_unknown"
		} else {
			v, e := intrusionTargetDetachResultDecodeWithResume(result.data, d, out.DecisionSHA256, g, evidence)
			if e != nil {
				return out, e
			}
			out.Result = &v
			out.ResultState = "confirmed"
		}
	}
	detached := len(current.Current.Live.Actions.Actions) == 1
	if detached {
		out.State = "current_detached_result_unknown"
		if out.Result != nil {
			out.State = "confirmed_current_detached"
		}
	} else {
		out.State = "current_registered_result_unknown"
		if out.Result != nil {
			out.State = "result_conflicts_current_registered"
		}
	}
	if confirmation.existed {
		v, e := intrusionDetachCurrentDecode(confirmation.data, out, g)
		if e != nil {
			return out, e
		}
		if !detached {
			return out, errors.New("原当前确认与当前动作登记冲突")
		}
		out.CurrentConfirmation = &v
		out.CurrentConfirmationSHA256 = hardeningJournalDigest(confirmation.data)
		out.State = "confirmed_current_detached_by_explicit_observation"
	}
	out.records = map[string]intrusionDetachResumeRecord{}
	for _, pair := range []struct {
		leaf   string
		before fileBackup
	}{{"target-detach.intent.json", decision}, {"target-detach.result.json", result}, {intrusionDetachCurrentName, confirmation}} {
		i, e := module.Lstat(pair.leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		if !intrusionCleanupRecordSame(identities[pair.leaf], i) {
			return out, errors.New("移除续查期间原记录身份改变")
		}
		var now fileBackup
		if pair.leaf == "target-detach.result.json" {
			now, e = intrusionRecoveryReadResult(module, filepath.Join(base, pair.leaf), pair.leaf)
		} else {
			now, e = hardeningReadBackupLimit(module, pair.leaf, filepath.Join(base, pair.leaf), true, 8192)
		}
		if e != nil || !hardeningBackupSame(pair.before, now) {
			return out, errors.New("移除续查期间原记录改变")
		}
		out.records[pair.leaf] = intrusionDetachResumeRecord{pair.leaf, pair.before, identities[pair.leaf]}
	}
	againChain, e := intrusionReadDetachResumeChain(module, base, out.Decision, out.DecisionSHA256)
	if e != nil || !intrusionDetachResumeChainSame(chain, againChain) {
		return out, errors.New("移除续查期间原控制链内容/身份或缺失槽位改变")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	named, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		return out, e
	}
	visible, ve := named.Stat(".")
	named.Close()
	opened, oe := module.Stat(".")
	if ve != nil || oe != nil || !os.SameFile(visible, opened) {
		return out, errors.New("原动作移除命名目录改变")
	}
	out.Current = current
	out.resumeSnapshot = chain
	return out, ctx.Err()
}

// Single original RPC only. A previous decision, even with no result, is an
// observation-only state. Transport success alone is never a commit receipt.
// Caller retains the global mutation lock; returned observation retains EX.
func (s *Service) detachIntrusionTarget(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (out intrusionTargetDetachObservation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	names, e := intrusionDetachResumeInventory(module)
	if e != nil || len(names) > 0 {
		return out, errors.New("原控制链已存在或未知，只能观察，不重发原移除")
	}
	for _, leaf := range []string{"target-detach.intent.json", "target-detach.result.json", "target-detach.resume.json", intrusionDetachCurrentName} {
		if _, e := module.Lstat(leaf); !errors.Is(e, os.ErrNotExist) {
			return out, errors.New("原移除决定/结果已存在或未知，只能观察，不重发")
		}
	}
	current, err := s.observeIntrusionTargetCleanup(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	defer current.Close()
	if !current.ContinueWithoutDelete || len(current.Current.Live.Actions.Actions) != 2 {
		return out, errors.New("没有同原目标动作或当前完整旧保护，拒绝移除")
	}
	binding, err := s.readIntrusionTicketBinding(module, g, raw)
	if err != nil {
		return out, err
	}
	phase, err := intrusionBackendGuardEncode(current.Current)
	if err != nil {
		return out, err
	}
	b := current.boundary
	d := intrusionTargetDetachDecision{1, g.ID, g.Attempt, b.GuardSHA256, binding.ModuleSHA256, b.ArmSHA256, b.FenceSHA256, b.ObservationSHA256, current.IntentSHA256, current.ReceiptSHA256, current.ReceiptState, current.HistoricalCommitConfirmed, current.ContinuationBasis, hardeningJournalDigest(phase), intrusionTargetNetNS(), time.Now().UTC().Format(time.RFC3339Nano)}
	decision, err := intrusionBackendGuardEncode(d)
	if err != nil {
		return out, err
	}
	if _, err = intrusionTargetDetachDecisionDecode(decision, g); err != nil {
		return out, err
	}
	if err = intrusionBackendExclusiveWrite(module, "target-detach.intent.json", decision); err != nil {
		return out, err
	}
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	again, e := hardeningReadBackupLimit(module, "target-detach.intent.json", filepath.Join(base, "target-detach.intent.json"), true, 8192)
	if e != nil || !again.existed || !bytes.Equal(again.data, decision) {
		return out, errors.New("原移除决定发布不确定，只能观察")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	// Python acquires this same EX before its private gates. Never hold it
	// while waiting for that RPC; cleanup quarantine remains durable throughout.
	current.Close()
	_, rpcErr := s.Config.Run(ctx, "/usr/bin/fail2ban-client", "set", "sshd", "action", "nftables", "_panel_detach")
	out, err = s.observeIntrusionTargetDetachment(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	if out.State != "confirmed_current_detached" {
		out.Close()
		return out, errors.New("原移除未有完整结果及当前已移除证明，保留原决定，仅可续查")
	}
	_ = rpcErr // A lost reply is resolved only by the bound durable/current proof.
	return out, nil
}
