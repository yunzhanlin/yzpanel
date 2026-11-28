//go:build linux

package executor

import (
	"bytes"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionBackendTerminals = "intrusion-backend-terminals"

// This closes recovery of the previous backend, NOT successful migration of
// the original job. Its unknown result is retained verbatim in the checkpoint.
// All embedded images are audit data; the decoder never executes them.
type intrusionBackendTerminal struct {
	Format        int                            `json:"format"`
	State         string                         `json:"state"`
	ID            string                         `json:"id"`
	Attempt       string                         `json:"attempt"`
	GuardSHA256   string                         `json:"guard_sha256"`
	Guard         []byte                         `json:"guard"`
	RecoveryJobID string                         `json:"recovery_job_id"`
	Checkpoint    []byte                         `json:"checkpoint"`
	Dispatch      []byte                         `json:"dispatch"`
	Result        []byte                         `json:"result"`
	Current       intrusionBackendObservation    `json:"current"`
	Manager       intrusionRejoinManagerIdentity `json:"manager"`
	Image         intrusionRejoinImage           `json:"image"`
	Generation    uint32                         `json:"generation"`
	OriginalPins  []intrusionRejoinPin           `json:"original_pins"`
	ControlPins   []intrusionRejoinPin           `json:"control_pins"`
	ModulePins    []intrusionRejoinPin           `json:"module_pins"`
	FinishedAt    string                         `json:"finished_at"`
}

// Complete closed triplet, independent of processes, the current clock and
// executable history. In particular a dispatched/partial result cannot close
// a guard merely because its projected model happens to look healthy now.
func intrusionBackendRecoveryTriplet(g intrusionBackendGuard, guard []byte, control string, checkpoint, dispatch, result []byte) (cp intrusionRejoinCheckpoint, err error) {
	cp, err = intrusionRejoinCheckpointDecode(checkpoint, g, guard, control)
	if err != nil || cp.Format != 2 {
		return cp, errors.New("后端恢复终态缺完整协调checkpoint")
	}
	var d intrusionRejoinDispatch
	var r intrusionRejoinResult
	bad := errors.New("后端恢复终态缺同一次尝试的完整派发和结果")
	if len(dispatch) == 0 || len(dispatch) > 8192 || len(result) == 0 || len(result) > 8192 || decodeIntrusionV2JSON(dispatch, &d) != nil || decodeIntrusionV2JSON(result, &r) != nil {
		return cp, bad
	}
	draw, de := intrusionBackendGuardEncode(d)
	rraw, re := intrusionBackendGuardEncode(r)
	wantGeneration := cp.Generation
	if intrusionRejoinNativeOperation(cp.Operation) {
		wantGeneration++
	}
	if de != nil || re != nil || !bytes.Equal(draw, dispatch) || !bytes.Equal(rraw, result) || d.Format != 1 || d.ID != g.ID || d.Attempt != g.Attempt || d.ControlID != control || d.CheckpointSHA256 != hardeningJournalDigest(checkpoint) || d.Operation != cp.Operation || d.Generation != cp.Generation || !intrusionCleanupCanonicalTime(d.At) || r.Format != 1 || r.ID != g.ID || r.Attempt != g.Attempt || r.ControlID != control || r.CheckpointSHA256 != d.CheckpointSHA256 || r.DispatchSHA256 != hardeningJournalDigest(dispatch) || r.State != "current_legacy_unique_pending_original_recovery" || r.Manager != cp.Manager || r.Generation != wantGeneration || r.NativeCommitConfirmed != intrusionRejoinNativeOperation(cp.Operation) || r.OriginalResultState != cp.OriginalResultState || r.OriginalResultSHA256 != cp.OriginalResultSHA256 || r.RulesetSHA256 != cp.Model.RulesetSHA256 || !intrusionCleanupCanonicalTime(r.At) {
		return cp, bad
	}
	t0, _ := time.Parse(time.RFC3339Nano, cp.At)
	t1, _ := time.Parse(time.RFC3339Nano, d.At)
	t2, _ := time.Parse(time.RFC3339Nano, r.At)
	if t1.Before(t0) || t2.Before(t1) {
		return cp, bad
	}
	return cp, nil
}

func intrusionBackendTerminalDecode(raw []byte, id string) (v intrusionBackendTerminal, err error) {
	bad := errors.New("后端恢复不可变终态不完整、非规范或未绑定原任务")
	if len(raw) == 0 || len(raw) > intrusionBackendGuardBytes || decodeIntrusionV2JSON(raw, &v) != nil || v.Format != 1 || v.State != "previous_backend_recovered" || !core.ValidID(id) || v.ID != id || !core.ValidID(v.RecoveryJobID) || v.RecoveryJobID == id || v.RecoveryJobID == v.Attempt || !intrusionCleanupCanonicalTime(v.FinishedAt) || v.Generation == 0 || v.Generation == ^uint32(0) {
		return v, bad
	}
	g, e := intrusionBackendGuardDecode(v.Guard)
	if e != nil || g.ID != id || g.Attempt != v.Attempt || v.GuardSHA256 != hardeningJournalDigest(v.Guard) {
		return v, bad
	}
	cp, e := intrusionBackendRecoveryTriplet(g, v.Guard, v.RecoveryJobID, v.Checkpoint, v.Dispatch, v.Result)
	if e != nil || v.Manager != cp.Manager || !intrusionRejoinManagerValid(v.Manager, v.Current) || !intrusionRejoinPinsValid(v.OriginalPins, 256) || !intrusionRejoinPriorPinsValid(v.ControlPins) || !intrusionRejoinPinsValid(v.ModulePins, 6*intrusionRejoinControlLimit) {
		return v, bad
	}
	if !reflect.DeepEqual(v.OriginalPins, cp.OriginalPins) {
		return v, bad
	}
	controls := map[string]intrusionRejoinPin{}
	for _, pin := range v.ControlPins {
		controls[pin.Label] = pin
	}
	for _, pin := range cp.PriorPins {
		if controls[pin.Label] != pin {
			return v, bad
		}
	}
	prefix := "prior/" + v.RecoveryJobID + "/"
	if len(v.ControlPins) != len(cp.PriorPins)+9 || !controls[prefix].Exists {
		return v, bad
	}
	for name, body := range map[string][]byte{"checkpoint.json": v.Checkpoint, "dispatch.json": v.Dispatch, "result.json": v.Result} {
		pin := controls[prefix+name]
		if !pin.Exists || pin.SHA256 != hardeningJournalDigest(body) || pin.Size != int64(len(body)) {
			return v, bad
		}
	}
	for _, record := range cp.CurrentGate.Records {
		pin := controls[prefix+record.Leaf]
		want := record.Pin
		want.Label = pin.Label
		if pin != want {
			return v, bad
		}
	}
	modules := map[string]intrusionRejoinPin{}
	for _, pin := range v.ModulePins {
		modules[pin.Label] = pin
	}
	for _, pin := range cp.CurrentGate.SourcePins {
		if modules[pin.Label] != pin {
			return v, bad
		}
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, id)
	if e != nil || !intrusionRejoinedStaticEqual(p.Observation, v.Current) {
		return v, bad
	}
	model, op, e := intrusionRejoinModel(v.Image, v.Current, p.TargetPolicy.Table)
	if e != nil || op != "acknowledge-current-unique" {
		return v, bad
	}
	bans, e := intrusionRejoinBans(v.Current)
	if e != nil {
		return v, bad
	}
	phase, e := inspectIntrusionBackendPhaseKernel(g, model.ProjectedIPv4, model.ProjectedIPv6, model.ProjectedNft, v.Image.Tables, bans, "staged")
	if e != nil || phase.TargetPresent {
		return v, bad
	}
	var r intrusionRejoinResult
	_ = decodeIntrusionV2JSON(v.Result, &r)
	finished, _ := time.Parse(time.RFC3339Nano, v.FinishedAt)
	resultAt, _ := time.Parse(time.RFC3339Nano, r.At)
	encoded, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(encoded, raw) || finished.Before(resultAt) {
		return v, bad
	}
	return v, nil
}

func (s *Service) intrusionBackendTerminalRoot(create bool) (*os.Root, error) {
	parent, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	root, _, err := intrusionBackendOpenPrivate(parent, intrusionBackendTerminals, create)
	if err != nil {
		return nil, err
	}
	opened, oe := root.Stat(".")
	visible, ve := parent.Lstat(intrusionBackendTerminals)
	if oe != nil || ve != nil || !os.SameFile(opened, visible) || !s.intrusionManifestAnchorCurrent(parent) {
		root.Close()
		return nil, errors.New("后端恢复终态归档祖先改变")
	}
	return root, nil
}

func (s *Service) intrusionBackendTerminalRead(id string) (v intrusionBackendTerminal, raw []byte, err error) {
	if !core.ValidID(id) {
		return v, nil, errors.New("后端恢复终态缺原任务")
	}
	root, err := s.intrusionBackendTerminalRoot(false)
	if err != nil {
		return v, nil, err
	}
	defer root.Close()
	raw, pin, err := intrusionRejoinRead(root, id+".json", "terminal", intrusionBackendGuardBytes)
	if err != nil {
		return v, nil, err
	}
	if !pin.Exists {
		return v, nil, os.ErrNotExist
	}
	v, err = intrusionBackendTerminalDecode(raw, id)
	return v, raw, err
}

// Bounded retained stages are unknown evidence. Publication never overwrites
// an existing terminal or deletes a failed/partial stage to make room.
func intrusionBackendTerminalBudget(root *os.Root, additional int64) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(129)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) >= 128 {
		return errors.New("后端恢复终态归档件数已满")
	}
	total := additional
	for _, entry := range entries {
		name := entry.Name()
		id := strings.TrimSuffix(name, ".json")
		stage := strings.TrimSuffix(strings.TrimPrefix(name, ".backend-terminal-"), ".tmp")
		if !(name == id+".json" && core.ValidID(id) || name == ".backend-terminal-"+stage+".tmp" && core.ValidID(stage)) {
			return errors.New("后端恢复终态归档含未知名称")
		}
		_, pin, e := intrusionRejoinRead(root, name, name, intrusionBackendGuardBytes)
		if e != nil || !pin.Exists || pin.Mode != 0600 {
			return errors.New("后端恢复归档含不安全原记录")
		}
		total += pin.Size
		if total > 16<<20 {
			return errors.New("后端恢复终态归档超过固定字节预算")
		}
	}
	return nil
}

func (s *Service) intrusionBackendTerminalPublish(v intrusionBackendTerminal) error {
	raw, err := intrusionBackendGuardEncode(v)
	if err != nil {
		return err
	}
	if _, err = intrusionBackendTerminalDecode(raw, v.ID); err != nil {
		return err
	}
	root, err := s.intrusionBackendTerminalRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = intrusionBackendTerminalBudget(root, int64(len(raw))); err != nil {
		return err
	}
	stage := ".backend-terminal-" + core.ID() + ".tmp"
	if err = intrusionBackendExclusiveWrite(root, stage, raw); err != nil {
		return err
	}
	saved, pin, err := intrusionRejoinRead(root, stage, "stage", intrusionBackendGuardBytes)
	if err != nil || !pin.Exists || !bytes.Equal(saved, raw) {
		return errors.New("后端恢复新终态暂存读回失败，保留原件")
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = unix.Renameat2(int(dir.Fd()), stage, int(dir.Fd()), v.ID+".json", unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err = hardeningJournalSync(root); err != nil {
		return err
	}
	_, stored, err := s.intrusionBackendTerminalRead(v.ID)
	if err != nil || !bytes.Equal(stored, raw) {
		return errors.New("后端恢复终态发布后不能完整核对")
	}
	return nil
}
