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

	"local/panel/internal/core"
)

// Explicit control identity under the ORIGINAL job/attempt. Publication while
// holding EX fences any late original RPC; it is not an automatic replay and
// never replaces the original decision or its missing-result history.
type intrusionTargetDetachResumeIntent struct {
	Format             int    `json:"format"`
	ID                 string `json:"id"`
	Attempt            string `json:"attempt"`
	ControlID          string `json:"control_id"`
	DecisionSHA256     string `json:"decision_sha256"`
	CurrentPhaseSHA256 string `json:"current_phase_sha256"`
	NetNS              uint64 `json:"netns"`
	At                 string `json:"at"`
	Sequence           int    `json:"sequence,omitempty"`
	PreviousControlID  string `json:"previous_control_id,omitempty"`
	PreviousSHA256     string `json:"previous_sha256,omitempty"`
}
type intrusionTargetDetachResumeEvidence struct {
	Intent intrusionTargetDetachResumeIntent `json:"intent"`
	SHA256 string                            `json:"sha256"`
}

func intrusionTargetDetachResumeDecode(raw []byte, d intrusionTargetDetachDecision, decisionSHA string) (v intrusionTargetDetachResumeIntent, err error) {
	bad := errors.New("原移除接续控制不完整、非规范或绑定冲突")
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &v) != nil {
		return v, bad
	}
	keys := []string{"format", "id", "attempt", "control_id", "decision_sha256", "current_phase_sha256", "netns", "at"}
	if v.Format == 1 {
		if v.Sequence != 0 || v.PreviousControlID != "" || v.PreviousSHA256 != "" {
			return v, bad
		}
	} else if v.Format == 2 {
		keys = append(keys, "sequence", "previous_control_id", "previous_sha256")
		if v.Sequence < 2 || v.Sequence > intrusionDetachResumeLimit || !core.ValidID(v.PreviousControlID) || v.PreviousControlID == v.ControlID || !intrusionBackendDigestValid(v.PreviousSHA256) {
			return v, bad
		}
	} else {
		return v, bad
	}
	if !intrusionReceiptExactKeys(raw, keys...) || v.ID != d.ID || v.Attempt != d.Attempt || !core.ValidID(v.ControlID) || v.ControlID == v.ID || v.ControlID == v.Attempt || v.DecisionSHA256 != decisionSHA || !intrusionBackendDigestValid(v.CurrentPhaseSHA256) || v.NetNS != d.NetNS || !intrusionCleanupCanonicalTime(v.At) {
		return v, bad
	}
	at, _ := time.Parse(time.RFC3339Nano, v.At)
	start, _ := time.Parse(time.RFC3339Nano, d.At)
	if at.Before(start) {
		return v, bad
	}
	canonical, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(canonical, raw) {
		return v, bad
	}
	return v, nil
}

// Called only for a new explicit control after observation of the original
// registered self with a MISSING result and current complete legacy coverage.
// Even this control is dispatched at most once. Same-control retries observe;
// they do not write a new At/decision/attempt or repeat an unknown RPC.
func (s *Service) resumeIntrusionTargetDetachment(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, control string) (out intrusionTargetDetachObservation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !core.ValidID(control) || control == g.ID || control == g.Attempt {
		return out, errors.New("移除接续需要独立明确控制身份")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	if _, e := module.Lstat(intrusionDetachCurrentName); !errors.Is(e, os.ErrNotExist) {
		return out, errors.New("原当前确认已存在或未知，只能观察，未再派发")
	}
	if _, e := module.Lstat("target-detach.result.json"); !errors.Is(e, os.ErrNotExist) {
		return out, errors.New("原结果已存在或未知，只能观察，不重发")
	}
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	decision, e := hardeningReadBackupLimit(module, "target-detach.intent.json", filepath.Join(base, "target-detach.intent.json"), true, 8192)
	if e != nil || !decision.existed {
		return out, errors.New("缺完整原移除决定，未接续")
	}
	d, e := intrusionTargetDetachDecisionDecode(decision.data, g)
	if e != nil {
		return out, e
	}
	prechain, e := intrusionReadDetachResumeChain(module, base, d, hardeningJournalDigest(decision.data))
	if e != nil {
		return out, e
	}
	for _, node := range prechain.Nodes {
		if node.Intent.ControlID == control {
			return out, errors.New("原控制身份已存在，只能观察，不重发")
		}
	}
	if len(prechain.Nodes) >= intrusionDetachResumeLimit {
		return out, errors.New("原控制链已到固定容量，保留全部原件，未派发")
	}
	current, err := s.observeIntrusionTargetDetachment(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	defer current.Close()
	if !intrusionDetachResumeChainSame(prechain, current.resumeSnapshot) {
		return out, errors.New("接续准入期间原控制链内容或身份改变")
	}
	if current.State != "current_registered_result_unknown" || current.ResultState != "missing" || current.Result != nil || len(current.Current.Current.Live.Actions.Actions) != 2 {
		return out, errors.New("原移除不是同原登记/缺失结果/完整旧保护的可接续状态")
	}
	for _, node := range current.ResumeChain {
		if node.Intent.ControlID == control {
			return out, errors.New("原控制身份已存在，只能观察，不重发")
		}
	}
	if len(current.ResumeChain) >= intrusionDetachResumeLimit {
		return out, errors.New("原控制链已到固定容量，保留全部原件，未派发")
	}
	phase, err := intrusionBackendGuardEncode(current.Current.Current)
	if err != nil {
		return out, err
	}
	sequence := len(current.ResumeChain) + 1
	intent := intrusionTargetDetachResumeIntent{Format: 1, ID: g.ID, Attempt: g.Attempt, ControlID: control, DecisionSHA256: current.DecisionSHA256, CurrentPhaseSHA256: hardeningJournalDigest(phase), NetNS: intrusionTargetNetNS(), At: time.Now().UTC().Format(time.RFC3339Nano)}
	if sequence > 1 {
		previous := current.ResumeChain[len(current.ResumeChain)-1]
		intent.Format = 2
		intent.Sequence = sequence
		intent.PreviousControlID = previous.Intent.ControlID
		intent.PreviousSHA256 = previous.SHA256
	}
	leaf, err := intrusionDetachResumeName(sequence)
	if err != nil {
		return out, err
	}
	encoded, err := intrusionBackendGuardEncode(intent)
	if err != nil {
		return out, err
	}
	if _, err = intrusionTargetDetachResumeDecode(encoded, current.Decision, current.DecisionSHA256); err != nil {
		return out, err
	}
	if err = intrusionBackendExclusiveWrite(module, leaf, encoded); err != nil {
		return out, err
	}
	again, e := hardeningReadBackupLimit(module, leaf, filepath.Join(base, leaf), true, 8192)
	if e != nil || !again.existed || !bytes.Equal(again.data, encoded) {
		return out, errors.New("原接续控制发布不确定，只能观察")
	}
	chain, e := intrusionReadDetachResumeChain(module, base, current.Decision, current.DecisionSHA256)
	if e != nil || len(chain.Nodes) != sequence {
		return out, errors.New("原控制链发布或绑定不确定，仅可续查")
	}
	for i, node := range current.ResumeChain {
		if chain.Nodes[i] != node {
			return out, errors.New("发布期间先前原控制内容改变")
		}
	}
	for i, record := range current.resumeSnapshot.records {
		if i == sequence-1 {
			continue
		}
		next := chain.records[i]
		if record.leaf != next.leaf || !hardeningBackupSame(record.backup, next.backup) || !intrusionCleanupRecordSame(record.info, next.info) {
			return out, errors.New("发布期间先前原控制身份或其它槽位改变")
		}
	}
	if chain.Nodes[sequence-1].Intent != intent || chain.Nodes[sequence-1].SHA256 != hardeningJournalDigest(encoded) {
		return out, errors.New("新原控制链末端改变")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	// The durable resume fence is already visible to late original callbacks.
	// Release EX before the daemon reacquires it; keep the global mutex held.
	current.Close()
	args := []string{"set", "sshd", "action", "nftables", "_panel_resume_detach"}
	if sequence > 1 {
		// Fail2ban's fixed callable-action ABI decodes this one JSON object
		// and invokes the method with keyword arguments, not a positional token.
		payload, e := json.Marshal(map[string]string{"control": control})
		if e != nil {
			return out, e
		}
		args = []string{"set", "sshd", "action", "nftables", "_panel_continue_detach", string(payload)}
	}
	_, _ = s.Config.Run(ctx, "/usr/bin/fail2ban-client", args...)
	out, err = s.observeIntrusionTargetDetachment(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	if out.State != "confirmed_current_detached" || out.Resume == nil || out.Resume.ControlID != control || out.Result == nil || out.Result.Resume == nil {
		out.Close()
		return out, errors.New("原接续结果未知，保留原控制，仅可续查")
	}
	return out, nil
}
