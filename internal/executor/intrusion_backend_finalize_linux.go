//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"time"

	"local/panel/internal/core"
)

// Inspect only the discriminator. A present unknown/corrupt backend guard is
// never reinterpreted as a missing legacy journal or a completed operation.
func (s *Service) intrusionBackendPendingKind() (bool, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return false, err
	}
	defer root.Close()
	f, err := intrusionBackendReadGuard(root, intrusionPendingName)
	if err != nil || !f.existed {
		return false, err
	}
	var fields map[string]json.RawMessage
	if decodeIntrusionV2JSON(f.data, &fields) != nil {
		return false, errors.New("入侵防护待恢复记录格式未知；未回退其他协议")
	}
	kind, exists := fields["kind"]
	if !exists {
		return false, nil
	}
	if string(kind) != `"legacy-iptables-to-nftables"` {
		return false, errors.New("入侵防护待恢复记录后端类型未知")
	}
	return true, nil
}

func (s *Service) intrusionBackendWaitLegacy(ctx context.Context, cp intrusionRejoinCheckpoint) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		out, err := s.Config.Inspect(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, cp.Current.Legacy.PID, "legacy-action")
		if err == nil {
			current, e := intrusionLegacyActionDecode([]byte(out), cp.Current.Legacy.PID, cp.Current.Legacy.ProcessStart)
			if e == nil && reflect.DeepEqual(current, cp.Current.Legacy) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("临时协调动作尚未释放，保留原guard与结果；未重载或手工移除动作")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// The original EX fence remains held by candidate until its caller closes it.
// No native rule action, old ticket replay, SQL write or service restart occurs.
func (s *Service) intrusionBackendTerminalSample(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, cp intrusionRejoinCheckpoint) (candidate intrusionRejoinCandidate, controls, modules []intrusionRejoinPin, generation uint32, err error) {
	if s.Config.Inspect == nil || cp.NetNS != intrusionTargetNetNS() {
		return candidate, nil, nil, 0, errors.New("后端恢复闭合缺当前只读管理器或网络身份")
	}
	if err = s.intrusionBackendWaitLegacy(ctx, cp); err != nil {
		return
	}
	channel, err := openIntrusionNftCAS()
	if err != nil {
		return
	}
	defer channel.Close()
	generation, err = channel.generation(ctx)
	if err != nil {
		return
	}
	candidate, err = s.observeIntrusionRejoinCandidate(ctx, lock, g, guard, s.readIntrusionRejoinManager)
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			candidate.Close()
		}
	}()
	if candidate.Operation != "acknowledge-current-unique" || candidate.Manager != cp.Manager || !reflect.DeepEqual(candidate.Pins, cp.OriginalPins) || candidate.Original.ResultState != cp.OriginalResultState || candidate.Original.ResultSHA256 != cp.OriginalResultSHA256 {
		err = errors.New("后端恢复闭合未保持原未知结果、原历史或当前唯一旧防护")
		return
	}
	parent, err := s.intrusionRejoinRoot(g, false)
	if err != nil {
		return
	}
	defer parent.Close()
	controls, err = intrusionRejoinInventory(parent, "")
	if err != nil {
		return
	}
	modules, err = s.intrusionCurrentModuleInventory(g, "")
	if err != nil {
		return
	}
	if err = s.requireIntrusionRejoinControlCurrent(ctx, lock, g, guard, parent, cp, &candidate, s.readIntrusionRejoinManager); err != nil {
		return
	}
	final, e := channel.generation(ctx)
	if e != nil || final != generation {
		err = errors.New("后端恢复闭合成对采样期间完整内核代次改变")
	}
	return
}

func (s *Service) intrusionBackendCloseTerminal(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, terminal intrusionBackendTerminal) error {
	if err := s.intrusionStartupFilesRequireClosed(); err != nil {
		return err
	}
	cp, err := intrusionBackendRecoveryTriplet(g, guard, terminal.RecoveryJobID, terminal.Checkpoint, terminal.Dispatch, terminal.Result)
	if err != nil || !bytes.Equal(terminal.Guard, guard) {
		return errors.New("后端恢复闭合未绑定原不可变终态")
	}
	fresh, controls, modules, generation, err := s.intrusionBackendTerminalSample(ctx, lock, g, guard, cp)
	if err != nil {
		return err
	}
	defer fresh.Close()
	if !reflect.DeepEqual(controls, terminal.ControlPins) || !reflect.DeepEqual(modules, terminal.ModulePins) {
		return errors.New("后端恢复终态发布后原控制或协调器历史改变")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	current, stored, err := s.intrusionBackendTerminalRead(g.ID)
	want, encodeErr := intrusionBackendGuardEncode(terminal)
	if err != nil || encodeErr != nil || !bytes.Equal(stored, want) || current.GuardSHA256 != hardeningJournalDigest(guard) {
		return errors.New("关闭后端guard前原不可变终态改变")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, guard); err != nil {
		return err
	}
	channel, err := openIntrusionNftCAS()
	if err != nil {
		return err
	}
	defer channel.Close()
	final, err := channel.generation(ctx)
	if err != nil || final != generation || ctx.Err() != nil || !s.intrusionManifestAnchorCurrent(root) {
		return errors.New("关闭后端guard前当前完整内核或根目录改变")
	}
	if err = root.Remove(intrusionPendingName); err != nil {
		return err
	}
	if err = hardeningJournalSync(root); err != nil {
		return err
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return errors.New("关闭后端guard后命名根目录改变")
	}
	if _, _, err = s.intrusionBackendGuardPending(); !errors.Is(err, os.ErrNotExist) {
		return errors.New("后端guard关闭后出现新记录，未报告成功")
	}
	_, after, err := s.intrusionBackendTerminalRead(g.ID)
	if err != nil || !bytes.Equal(stored, after) {
		return errors.New("后端guard关闭后原终态不能完整核对")
	}
	return nil
}

// Called under the existing compatibility and mutation locks. The original
// job is never replaced or fabricated in Core. Only the separately queued
// recovery job may succeed after this complete Root protocol succeeds.
func (s *Service) recoverIntrusionBackendOperation(ctx context.Context, lock *os.File, id, digest, recovery string, add func(string)) (bool, error) {
	backend, err := s.intrusionBackendPendingKind()
	if err != nil {
		return true, err
	}
	format, formatErr := s.intrusionStartupRecoveryTerminalFormat(id)
	if formatErr != nil {
		return true, formatErr
	}
	if backend || format == 3 {
		if handled, e := s.recoverIntrusionStartupCurrentTargetOperation(ctx, lock, id, digest, recovery, add); handled {
			return true, e
		}
	}
	previous, _, readErr := s.intrusionBackendTerminalRead(id)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return true, readErr
	}
	startupTerminal, _, startupErr := s.intrusionStartupTerminalRead(id)
	if startupErr != nil && !errors.Is(startupErr, os.ErrNotExist) {
		return true, startupErr
	}
	if startupErr == nil && readErr == nil {
		return true, errors.New("原后端任务出现两个冲突终态")
	}
	if !backend {
		if startupErr == nil {
			if startupTerminal.Pending.SHA256 != digest {
				return true, errors.New("原启动终态与恢复请求不符")
			}
			if err = s.confirmIntrusionStartupClosed(startupTerminal); err != nil {
				return true, err
			}
			add("原启动恢复已闭合，已核对原终态和归档")
			return true, nil
		}
		if readErr != nil {
			return false, nil
		}
		root, e := s.intrusionJournalRoot()
		if e != nil {
			return true, e
		}
		defer root.Close()
		pending, e := intrusionBackendReadGuard(root, intrusionPendingName)
		if e != nil || pending.existed || previous.GuardSHA256 != digest {
			return true, errors.New("后端恢复回执与请求不符或存在另一原事务；未重放")
		}
		add("原后端恢复已有不可变终态且guard已关闭；未执行系统变更，原迁移未知结果保留，当前健康须独立核对")
		return true, nil
	}
	g, guard, err := s.intrusionBackendGuardPending()
	if err != nil || g.ID != id || hardeningJournalDigest(guard) != digest {
		return true, errors.New("后端恢复请求未匹配原任务和完整guard摘要")
	}
	if readErr == nil {
		if !bytes.Equal(previous.Guard, guard) {
			return true, errors.New("原后端恢复终态与guard冲突；未覆盖")
		}
		if err = s.intrusionBackendCloseTerminal(ctx, lock, g, guard, previous); err != nil {
			return true, err
		}
		add("已核对原后端恢复终态及当前完整旧防护，只关闭原guard；未再次派发原生操作")
		return true, nil
	}
	var health intrusionStartupSteadyHealth
	archived, err := s.withIntrusionStartupReplacementArchive(ctx, lock, g, guard, func(archive intrusionStartupArchivedReplacement) error {
		var observeErr error
		health, observeErr = s.observeIntrusionStartupSteadyHealth(ctx, g, archive)
		return observeErr
	})
	if err != nil {
		return true, err
	}
	if archived != nil {
		if err = s.retireIntrusionStartupArchive(ctx, lock, g, guard, *archived); err != nil {
			return true, err
		}
		if err = s.closeIntrusionStartupRecovery(ctx, lock, g, guard, recovery, *archived, health); err != nil {
			return true, err
		}
		add(fmt.Sprintf("原启动归档与当前永久服务及防护已核对（进程 %s，内核代次 %d，活动封禁 %d）", health.Manager.PID, health.Generation, health.ActiveBans))
		return true, nil
	}
	if startupErr == nil {
		return true, errors.New("原启动终态存在，缺完整退役记录，守卫保留")
	}
	status, err := s.repairIntrusionLegacyRejoined(ctx, lock, g, guard, recovery)
	if err != nil {
		return true, err
	}
	if status.Checkpoint == nil || status.Dispatch == nil || status.Result == nil {
		return true, errors.New("原恢复控制未形成完整结果；只观察已有记录，须新明确恢复任务，未重放")
	}
	cpRaw, _ := intrusionBackendGuardEncode(status.Checkpoint)
	dRaw, _ := intrusionBackendGuardEncode(status.Dispatch)
	rRaw, _ := intrusionBackendGuardEncode(status.Result)
	cp, err := intrusionBackendRecoveryTriplet(g, guard, recovery, cpRaw, dRaw, rRaw)
	if err != nil {
		return true, err
	}
	fresh, controls, modules, generation, err := s.intrusionBackendTerminalSample(ctx, lock, g, guard, cp)
	if err != nil {
		return true, err
	}
	terminal := intrusionBackendTerminal{1, "previous_backend_recovered", id, g.Attempt, digest, guard, recovery, cpRaw, dRaw, rRaw, fresh.Current, fresh.Manager, fresh.Image, generation, fresh.Pins, controls, modules, core.Now()}
	err = s.intrusionBackendTerminalPublish(terminal)
	fresh.Close()
	if err != nil {
		return true, err
	}
	if err = s.intrusionBackendCloseTerminal(ctx, lock, g, guard, terminal); err != nil {
		return true, err
	}
	add("原后端恢复终态已持久化并重新核对当前唯一旧防护，已关闭原guard；原迁移结果仍按原未知记录保留")
	return true, nil
}
