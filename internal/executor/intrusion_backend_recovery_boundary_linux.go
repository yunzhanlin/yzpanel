//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

type intrusionTicketReceipt struct {
	Format       int                          `json:"format"`
	ID           string                       `json:"id"`
	Attempt      string                       `json:"attempt"`
	GuardSHA256  string                       `json:"guard_sha256"`
	ModuleSHA256 string                       `json:"module_sha256"`
	State        string                       `json:"state"`
	Tickets      []map[string]json.RawMessage `json:"tickets"`
	Completed    []string                     `json:"completed"`
	Dispatching  json.RawMessage              `json:"dispatching"`
	Error        json.RawMessage              `json:"error,omitempty"`
}

func intrusionReceiptExactKeys(raw []byte, keys ...string) bool {
	var object map[string]json.RawMessage
	if decodeIntrusionV2JSON(raw, &object) != nil || len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

// Historical receipt fields are evidence ONLY. No field in this decoder is
// used to rebuild a ticket, choose a native address, extend time or run SQL.
func intrusionTicketReceiptDecode(raw []byte, g intrusionBackendGuard, binding intrusionTicketBinding) (intrusionTicketReceipt, error) {
	var r intrusionTicketReceipt
	bad := func() (intrusionTicketReceipt, error) {
		return r, errors.New("原封禁交接回执未知、缺字段或未绑定原尝试")
	}
	if len(raw) == 0 || len(raw) > 256<<10 || decodeIntrusionV2JSON(raw, &r) != nil || r.Format != 1 || r.ID != g.ID || r.Attempt != g.Attempt || r.GuardSHA256 != binding.GuardSHA256 || r.ModuleSHA256 != binding.ModuleSHA256 || r.Tickets == nil || len(r.Tickets) > 512 || r.Completed == nil {
		return bad()
	}
	keys := []string{"format", "id", "attempt", "guard_sha256", "module_sha256", "state", "tickets", "completed", "dispatching"}
	if r.State == "needs_attention" {
		keys = append(keys, "error")
	} else if r.State != "applying" && r.State != "transferred" {
		return bad()
	}
	if !intrusionReceiptExactKeys(raw, keys...) {
		return bad()
	}
	timing, err := json.Marshal(g.Kernel.CurrentTiming)
	p, pe := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil || pe != nil {
		return bad()
	}
	history, err := intrusionLiveBansDecode(timing, p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart)
	if err != nil || len(history) != len(r.Tickets) {
		return bad()
	}
	wanted := make([]netip.Addr, 0, len(history))
	for _, row := range history {
		wanted = append(wanted, row.Address)
	}
	slices.SortFunc(wanted, func(a, b netip.Addr) int { return a.Compare(b) })
	objects := map[uint64]bool{}
	for i, row := range r.Tickets {
		if len(row) != 9 {
			return bad()
		}
		for _, key := range []string{"ip", "object", "start", "duration", "end", "bancount", "epoch", "banned", "restored"} {
			if _, ok := row[key]; !ok {
				return bad()
			}
		}
		var address string
		if json.Unmarshal(row["ip"], &address) != nil || address != wanted[i].String() {
			return bad()
		}
		object, e := strconv.ParseUint(string(row["object"]), 10, 64)
		if e != nil || object == 0 || objects[object] || strconv.FormatUint(object, 10) != string(row["object"]) {
			return bad()
		}
		objects[object] = true
		for _, field := range []string{"start", "end"} {
			n, e := strconv.ParseFloat(string(row[field]), 64)
			if e != nil || math.IsNaN(n) || math.IsInf(n, 0) {
				return bad()
			}
		}
		duration, e := strconv.ParseInt(string(row["duration"]), 10, 54)
		if e != nil || duration == 0 || duration < -1 || duration > 1<<53-1 || strconv.FormatInt(duration, 10) != string(row["duration"]) {
			return bad()
		}
		for _, field := range []string{"bancount", "epoch"} {
			n, e := strconv.ParseUint(string(row[field]), 10, 53)
			if e != nil || strconv.FormatUint(n, 10) != string(row[field]) {
				return bad()
			}
		}
		if !slices.Contains([]string{"true", "8"}, string(row["banned"])) || !slices.Contains([]string{"true", "false", "0", "1"}, string(row["restored"])) {
			return bad()
		}
	}
	if len(r.Completed) > len(wanted) {
		return bad()
	}
	for i, address := range r.Completed {
		if address != wanted[i].String() {
			return bad()
		}
	}
	if string(r.Dispatching) != "null" {
		var address string
		if json.Unmarshal(r.Dispatching, &address) != nil || len(r.Completed) == len(wanted) || address != wanted[len(r.Completed)].String() {
			return bad()
		}
	}
	if r.State == "transferred" && (len(r.Completed) != len(wanted) || string(r.Dispatching) != "null") {
		return bad()
	}
	if r.State == "needs_attention" {
		var cause map[string]json.RawMessage
		if decodeIntrusionV2JSON(r.Error, &cause) != nil {
			return bad()
		}
		var typ string
		if json.Unmarshal(cause["type"], &typ) != nil || len(typ) == 0 || len(typ) > 4096 {
			return bad()
		}
		if unavailable, ok := cause["message_unavailable"]; ok {
			if len(cause) != 2 || string(unavailable) != "true" {
				return bad()
			}
		} else {
			if !intrusionReceiptExactKeys(r.Error, "type", "message", "message_bytes", "message_sha256", "message_truncated", "errno") {
				return bad()
			}
			var message, digest string
			var truncated bool
			if json.Unmarshal(cause["message"], &message) != nil || len(message) > 8192 || json.Unmarshal(cause["message_sha256"], &digest) != nil || !intrusionBackendDigestValid(digest) || json.Unmarshal(cause["message_truncated"], &truncated) != nil {
				return bad()
			}
			n, e := strconv.ParseUint(string(cause["message_bytes"]), 10, 64)
			if e != nil || strconv.FormatUint(n, 10) != string(cause["message_bytes"]) || n < uint64(len(message)) || truncated != (n > 8192) || truncated && len(message) < 8189 || !truncated && (n != uint64(len(message)) || hardeningJournalDigest([]byte(message)) != digest) {
				return bad()
			}
			if string(cause["errno"]) != "null" {
				if _, e := strconv.ParseInt(string(cause["errno"]), 10, 64); e != nil {
					return bad()
				}
			}
		}
	}
	return r, nil
}

// An ephemeral, read-only boundary. Original ticket data is never an action
// input. The future native reconciler must keep this EX lease and perform its
// own immediate pre/post CAS; this object alone is NOT mutation permission or
// a durable recovered/rolled_back result. Close is always required.
type intrusionBackendRecoveryBoundary struct {
	Phase                                                                 intrusionBackendPhaseObservation
	Receipt                                                               intrusionTicketReceipt
	GuardSHA256, ArmSHA256, FenceSHA256, ObservationSHA256, ReceiptSHA256 string
	lease                                                                 *os.File
	Origin                                                                *intrusionTargetOriginEvidence
}

func (b *intrusionBackendRecoveryBoundary) Close() error {
	if b.lease == nil {
		return nil
	}
	err := b.lease.Close()
	b.lease = nil
	return err
}

func (s *Service) readIntrusionBackendRecoveryRecords(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, sample func(*os.Root, intrusionTicketBinding) (intrusionBackendPhaseObservation, *intrusionTargetOriginEvidence, error)) (out intrusionBackendRecoveryBoundary, err error) {
	if sample == nil {
		return out, errors.New("缺完整当前状态观察器")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	recovery, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		return out, err
	}
	defer recovery.Close()
	armRaw, err := intrusionBackendObserverRead(recovery, "arm.json")
	if err != nil {
		return out, err
	}
	arm, err := intrusionBackendArmDecode(armRaw)
	if err != nil || arm.GuardSHA256 != hardeningJournalDigest(raw) {
		return out, errors.New("恢复边界缺少同原guard的完整arm")
	}
	program, err := intrusionBackendProgramRead(arm.Program.Path, false)
	if err != nil || program != arm.Program {
		return out, errors.New("恢复边界原观察程序改变")
	}
	fence, err := intrusionBackendObserverRead(recovery, "fence.json")
	if err != nil {
		return out, err
	}
	if _, err = intrusionBackendObserverRecordDecode(fence, arm, "fenced"); err != nil {
		return out, err
	}
	observation, err := intrusionBackendObserverRead(recovery, "observation.json")
	if err != nil {
		return out, err
	}
	if _, err = intrusionBackendObserverRecordDecode(observation, arm, "needs_attention"); err != nil {
		return out, err
	}
	lease, err := s.drainIntrusionTicketDispatch(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	if lease == nil {
		return out, errors.New("恢复边界缺少原已发布执行锁")
	}
	defer func() {
		if err != nil {
			lease.Close()
		}
	}()
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	binding, err := s.readIntrusionTicketBinding(module, g, raw)
	if err != nil {
		return out, err
	}
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	receipt, err := hardeningReadBackupLimit(module, "ticket-handoff.json", filepath.Join(base, "ticket-handoff.json"), true, 256<<10)
	if err != nil || !receipt.existed || receipt.mode != 0600 {
		return out, errors.New("恢复边界缺少原完整交接结果")
	}
	out.Receipt, err = intrusionTicketReceiptDecode(receipt.data, g, binding)
	if err != nil {
		return out, err
	}
	if out.Receipt.State != "needs_attention" {
		return out, errors.New("该恢复边界仅处理已结束的原needs_attention；未知/成功另行核对")
	}
	intents, err := s.intrusionBackendIntentsRead(lock, g, raw)
	if err != nil || len(intents) != 2 || intents[0].Step != "stage" || intents[1].Step != "transfer" {
		return out, errors.New("恢复边界已有退出旧动作/持久化意图或历史不完整")
	}
	out.Phase, out.Origin, err = sample(module, binding)
	if err != nil {
		return out, err
	}
	// These rereads include their original ancestors and inode identities. Do
	// not accept an old descriptor after somebody replaced its named directory.
	for _, pair := range []struct {
		name   string
		before []byte
	}{{"arm.json", armRaw}, {"fence.json", fence}, {"observation.json", observation}} {
		now, e := intrusionBackendObserverRead(recovery, pair.name)
		if e != nil || !bytes.Equal(now, pair.before) {
			return out, errors.New("恢复采样期间原独立记录改变")
		}
	}
	current, _, e := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if e != nil {
		return out, e
	}
	visible, ve := current.Stat(".")
	current.Close()
	opened, oe := recovery.Stat(".")
	if ve != nil || oe != nil || !os.SameFile(visible, opened) {
		return out, errors.New("恢复原独立目录命名改变")
	}
	current, _, e = s.intrusionTicketRoot(g, false)
	if e != nil {
		return out, e
	}
	visible, ve = current.Stat(".")
	current.Close()
	opened, oe = module.Stat(".")
	if ve != nil || oe != nil || !os.SameFile(visible, opened) {
		return out, errors.New("恢复原交接目录命名改变")
	}
	again, e := hardeningReadBackupLimit(module, "ticket-handoff.json", filepath.Join(base, "ticket-handoff.json"), true, 256<<10)
	if e != nil || !hardeningBackupSame(receipt, again) {
		return out, errors.New("恢复采样期间原交接结果改变")
	}
	if _, err = s.readIntrusionTicketBinding(module, g, raw); err != nil {
		return out, err
	}
	if currentProgram, e := intrusionBackendProgramRead(arm.Program.Path, false); e != nil || currentProgram != program {
		return out, errors.New("恢复采样期间原独立程序改变")
	}
	info, e := module.Lstat("dispatch.lock")
	held, he := lease.Stat()
	if e != nil || he != nil || !intrusionTicketLeaseInfo(info, binding) || !intrusionTicketLeaseInfo(held, binding) {
		return out, errors.New("恢复边界原执行锁身份改变")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	out.GuardSHA256 = hardeningJournalDigest(raw)
	out.ArmSHA256 = hardeningJournalDigest(armRaw)
	out.FenceSHA256 = hardeningJournalDigest(fence)
	out.ObservationSHA256 = hardeningJournalDigest(observation)
	out.ReceiptSHA256 = hardeningJournalDigest(receipt.data)
	out.lease = lease
	return out, nil
}

// Ordinary same-process recovery keeps its complete phase and original target
// ownership checks. The record helper never substitutes a new PID for this.
func (s *Service) readIntrusionBackendRecoveryBoundary(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (intrusionBackendRecoveryBoundary, error) {
	return s.readIntrusionBackendRecoveryRecords(ctx, lock, g, raw, func(module *os.Root, binding intrusionTicketBinding) (phase intrusionBackendPhaseObservation, origin *intrusionTargetOriginEvidence, err error) {
		phase, err = s.readIntrusionBackendPhase(ctx, lock, g, raw, "staged")
		if err != nil {
			return phase, nil, err
		}
		if phase.Kernel.TargetPresent {
			v, e := s.readIntrusionTargetOrigin(module, g, binding, phase)
			if e != nil {
				return phase, nil, e
			}
			origin = &v
		}
		return phase, origin, nil
	})
}
