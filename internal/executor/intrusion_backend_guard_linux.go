//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"

	"local/panel/internal/core"
)

const intrusionBackendGuardBytes = 2 << 20
const intrusionBackendOperations = "intrusion-backend-operations"

// The preparation stays immutable and unauthorized. This separate execution
// guard binds its exact bytes to one attempt and a CURRENT paired observation.
// Historical addresses, SAVE and nft documents are audit data, never replay
// input. A persisted guard alone is not permission to run any command.
type intrusionBackendGuard struct {
	Format      int                                 `json:"format"`
	Kind        string                              `json:"kind"`
	ID          string                              `json:"id"`
	Attempt     string                              `json:"attempt"`
	StartedAt   string                              `json:"started_at"`
	Preparation []byte                              `json:"preparation"`
	Kernel      intrusionBackendKernelObservation   `json:"kernel"`
	Startup     *intrusionStartupPlan               `json:"startup,omitempty"`
	Protection  *intrusionStartupProtectionContract `json:"startup_protection,omitempty"`
}

func intrusionBackendGuardEncode(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > intrusionBackendGuardBytes {
		return nil, errors.New("旧动作执行记录超过固定私有容量")
	}
	return raw, nil
}

func intrusionBackendGuardDerive(g intrusionBackendGuard) (intrusionBackendGuard, error) {
	if (g.Format != 1 && g.Format != 2) || g.Format == 1 && g.Protection != nil || g.Format == 2 && (g.Startup == nil || g.Protection == nil) || g.Kind != "legacy-iptables-to-nftables" || !core.ValidID(g.ID) || !core.ValidID(g.Attempt) || g.ID == g.Attempt || !hardeningCanonicalTime(g.StartedAt) {
		return g, errors.New("旧动作执行记录格式、原任务或独立尝试身份无效")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil || g.StartedAt < p.StartedAt {
		return g, errors.New("旧动作执行记录未绑定原完整准备记录或时间")
	}
	if g.Startup != nil {
		startup, e := intrusionStartupDerive(g, *g.Startup)
		if e != nil {
			return g, e
		}
		g.Startup = &startup
	}
	if g.Protection != nil {
		if err := validateIntrusionStartupProtectionContract(g, *g.Protection); err != nil {
			return g, err
		}
	}
	timing, err := json.Marshal(g.Kernel.CurrentTiming)
	if err != nil || g.Kernel.CurrentTiming.Version != p.Observation.Legacy.Version {
		return g, errors.New("旧动作执行记录缺少当前原进程计时")
	}
	rows, err := intrusionLiveBansDecode(timing, p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart)
	if err != nil {
		return g, err
	}
	bans := make([]netip.Addr, 0, len(rows))
	for _, row := range rows {
		bans = append(bans, row.Address)
	}
	if err = intrusionNftTableKnownAbsent(g.Kernel.NftTables, p.TargetPolicy.Table); err != nil {
		return g, err
	}
	g.Kernel.IPv4, err = inspectIntrusionLegacySave(g.Kernel.SaveIPv4, "ip", p.Observation.SSHPorts, bans, "active")
	if err != nil {
		return g, err
	}
	g.Kernel.IPv6, err = inspectIntrusionLegacySave(g.Kernel.SaveIPv6, "ip6", p.Observation.SSHPorts, bans, "active")
	if err != nil {
		return g, err
	}
	g.Kernel.RulesetSHA256, err = intrusionBackendRulesetIdentity(g.Kernel.NftRuleset, p.TargetPolicy.Table, g.Kernel.IPv4, g.Kernel.IPv6)
	if err != nil {
		return g, err
	}
	g.Kernel.DirectorySHA256, err = intrusionDirectoryIdentity(g.Kernel.NftTables, p.TargetPolicy.Table)
	return g, err
}

func intrusionBackendGuardDecode(raw []byte) (intrusionBackendGuard, error) {
	return intrusionBackendGuardShapes.decode(raw)
}

// Pure structural/canonical validation. Runtime, filesystem, process and
// kernel admission remain in their original callers and are never cached.
func intrusionBackendGuardDecodeUncached(raw []byte) (intrusionBackendGuard, error) {
	var g intrusionBackendGuard
	if len(raw) == 0 || len(raw) > intrusionBackendGuardBytes || decodeIntrusionV2JSON(raw, &g) != nil {
		return g, errors.New("旧动作执行记录未知、不完整或超限，未作为缺失处理")
	}
	derived, err := intrusionBackendGuardDerive(g)
	if err != nil {
		return g, err
	}
	canonical, err := intrusionBackendGuardEncode(derived)
	if err != nil || !bytes.Equal(raw, canonical) {
		return g, errors.New("旧动作执行记录不是原完整规范图像，未修补摘要或范围")
	}
	return g, nil
}

func (s *Service) intrusionBackendGuardPending() (intrusionBackendGuard, []byte, error) {
	var g intrusionBackendGuard
	raw, err := s.intrusionBackendGuardRawPending()
	if err != nil {
		return g, nil, err
	}
	g, err = intrusionBackendGuardDecode(raw)
	return g, raw, err
}

func (s *Service) intrusionBackendGuardRawPending() ([]byte, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := intrusionBackendReadGuard(root, intrusionPendingName)
	if err != nil {
		return nil, err
	}
	if !f.existed {
		return nil, os.ErrNotExist
	}
	if f.mode != 0600 {
		return nil, errors.New("旧动作执行记录不是0600，未修复")
	}
	return f.data, nil
}

func (s *Service) intrusionBackendGuardRequire(lock *os.File, g intrusionBackendGuard, raw []byte) error {
	if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
		return err
	}
	return s.intrusionStartupRequireBefore(context.Background(), g)
}

// Structural original identity only. Startup publication additionally needs
// its sealed control and current projection; all older paths keep Require.
func (s *Service) intrusionBackendGuardIdentity(lock *os.File, g intrusionBackendGuard, raw []byte) error {
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return err
	}
	stored, current, err := s.intrusionBackendGuardPending()
	encoded, encodeErr := intrusionBackendGuardEncode(g)
	if err != nil || encodeErr != nil || !bytes.Equal(current, raw) || !bytes.Equal(encoded, raw) || !reflect.DeepEqual(stored, g) {
		return errors.Join(errors.New("旧动作变更没有匹配原完整执行记录与尝试"), err, encodeErr)
	}
	return s.intrusionBackendGuardPreparedCurrent(g)
}

// Only used to bracket a check that already validated the same in-memory
// guard under this lock. Re-read the original bytes, preparation and boot;
// re-encoding and decoding the identical bytes adds no second observation.
func (s *Service) intrusionBackendGuardStillCurrent(lock *os.File, g intrusionBackendGuard, raw []byte) error {
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return err
	}
	current, err := s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(current, raw) {
		return errors.Join(errors.New("旧动作原执行记录在闭合观察期间改变"), err)
	}
	return s.intrusionBackendGuardPreparedCurrent(g)
}

func (s *Service) intrusionBackendGuardPreparedCurrent(g intrusionBackendGuard) error {
	// PlanRead strictly decodes the original record. Once its bytes match the
	// guard, a second decode of the embedded copy adds no identity check.
	p, prepared, err := s.intrusionBackendPlanRead(g.ID)
	if err != nil || !bytes.Equal(prepared, g.Preparation) {
		return errors.New("旧动作原准备记录已改变或缺失，未执行变更")
	}
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || string(boot) != p.BootID+"\n" {
		return errors.New("旧动作执行记录的启动身份已改变，未接管旧句柄")
	}
	return nil
}

// Only the fixed controller calls this after independently arming recovery.
// O_EXCL + sync retains partial writes and ambiguous sync failures as a latch.
// It shares the existing pending pathname, so all old cross-module admission
// and installer presence checks fail closed without a second bypassable latch.
func (s *Service) intrusionBackendGuardStore(lock *os.File, g intrusionBackendGuard) ([]byte, error) {
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return nil, err
	}
	if err := s.intrusionStartupRequireBefore(context.Background(), g); err != nil {
		return nil, err
	}
	// The original arm precedes Save, so generic historical admission would
	// reject this task's own observer. Check pending here; the exact locked
	// arm exception and every OTHER history are validated below.
	if _, _, err := s.intrusionJournalPending(); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("存在未闭合的入侵防护事务，未重新发布guard")
	}
	check, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return nil, err
	}
	if err = s.intrusionBackendObserverDispatchAdmission(g, check); err != nil {
		return nil, err
	}
	if err = s.intrusionBackendNewGuardHistoryAdmission(lock, g, check); err != nil {
		return nil, err
	}
	// The original publisher alone has the exact armed-observer exception.
	// General inventory readers retain full historical admission.
	previous, err := s.intrusionJournalInventoryObserve()
	if err != nil {
		return nil, err
	}
	if _, exists := previous.Records[g.ID]; exists {
		return nil, errors.New("旧动作原任务已属于另一已闭合事务，未重用")
	}
	old, _, err := s.intrusionBackendOperationRoot(g, false)
	if err == nil {
		old.Close()
		return nil, errors.New("旧动作原尝试已有证据，未重新发布")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return nil, err
	}
	if _, err = intrusionBackendGuardDecode(raw); err != nil {
		return nil, err
	}
	_, prepared, err := s.intrusionBackendPlanRead(g.ID)
	if err != nil || !bytes.Equal(prepared, g.Preparation) {
		return nil, errors.New("旧动作执行记录没有原不可变准备图像")
	}
	p, _ := intrusionBackendPlanDecode(prepared, g.ID)
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || string(boot) != p.BootID+"\n" {
		return nil, errors.New("发布旧动作执行记录前启动身份改变")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if !s.intrusionManifestAnchorCurrent(root) {
		return nil, errors.New("旧动作执行记录目录命名身份改变")
	}
	if err = intrusionBackendExclusiveWrite(root, intrusionPendingName, raw); err != nil {
		return nil, err
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return nil, err
	}
	if err = s.intrusionBackendOperationInitialize(lock, g, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// No API or request can provide these adapters. They express the required
// durable ordering for the fixed native controller. Mixed-state qualification
// and the independent reconciler must be bound before wiring a normal route.
type intrusionBackendTransactionActions struct {
	Arm      func(context.Context) error
	Save     func() error
	Boundary func(context.Context, string) error
	Intent   func(string) error
	Stage    func(context.Context) error
	Transfer func(context.Context) error
	Retire   func(context.Context) error
	Persist  func(context.Context) error
	Verify   func(context.Context) error
	Commit   func() error
	Disarm   func(context.Context) error
}

// An ambiguous RPC/SET or a failed durable boundary is never replayed or
// automatically rolled back. The original independent recovery stays armed.
// Its own reconciler must observe actual mixed runtime/kernel/configuration.
func executeIntrusionBackendTransaction(ctx context.Context, a intrusionBackendTransactionActions) error {
	if a.Arm == nil || a.Save == nil || a.Boundary == nil || a.Intent == nil || a.Stage == nil || a.Transfer == nil || a.Retire == nil || a.Persist == nil || a.Verify == nil || a.Commit == nil || a.Disarm == nil {
		return errors.New("旧动作变更缺少完整持久控制与独立恢复，未开始")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.Boundary(ctx, "before-arm"); err != nil {
		return err
	}
	if err := a.Arm(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.Save(); err != nil {
		return err
	}
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{{"stage", a.Stage}, {"transfer", a.Transfer}, {"retire", a.Retire}, {"persist", a.Persist}} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.Boundary(ctx, step.name); err != nil {
			return err
		}
		if err := a.Intent(step.name); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := step.run(ctx); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.Verify(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.Commit(); err != nil {
		return err
	}
	// Failure to disarm does not change the durable committed result. Return
	// the error; the independent reader must honor that immutable terminal.
	return a.Disarm(ctx)
}

var intrusionBackendSteps = []string{"stage", "transfer", "retire", "persist"}

func intrusionBackendStepIndex(step string) int {
	for i, name := range intrusionBackendSteps {
		if name == step {
			return i
		}
	}
	return -1
}

func intrusionBackendOperationName(g intrusionBackendGuard) string {
	return g.ID + "-" + g.Attempt
}

func intrusionBackendDigestValid(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}
