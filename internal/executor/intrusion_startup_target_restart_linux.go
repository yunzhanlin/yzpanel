//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
)

type intrusionStartupTargetRestartBinding struct {
	Decision  intrusionStartupTargetDecision
	Pin       intrusionRejoinPin
	Directory intrusionRejoinPin
}

// This is a pre-dispatch observation, not a missing-result recovery or a
// second decision writer. Every stop/restart boundary must retain the same
// original decision inode, full target file and forward-factory custody.
func (s *Service) readIntrusionStartupTargetRestartBinding(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte) (out intrusionStartupTargetRestartBinding, err error) {
	if err = ctx.Err(); err != nil {
		return out, err
	}
	id, err := intrusionOriginalJob(ctx)
	if err != nil || id != g.ID {
		return out, errors.New("目标停止边界缺同一原任务")
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return out, err
	}
	root, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		return out, err
	}
	defer root.Close()
	if err = intrusionFileRootCurrent(root, root.Name()); err != nil {
		return out, err
	}
	info, err := root.Stat(".")
	if err != nil {
		return out, err
	}
	out.Directory, err = intrusionRejoinPinFor("target/", info, nil)
	if err != nil {
		return out, err
	}
	directoryFile, err := root.Open(".")
	if err != nil {
		return out, err
	}
	entries, err := directoryFile.ReadDir(2)
	directoryFile.Close()
	if err != nil || len(entries) != 1 || entries[0].Name() != intrusionStartupTargetDecisionLeaf {
		return out, errors.New("目标停止前已有消费、部分或未知记录，未再次派发")
	}
	raw, pin, err := readIntrusionStartupTargetRecord(root, intrusionStartupTargetDecisionLeaf, &out.Decision)
	if err != nil {
		return out, err
	}
	out.Pin = pin
	out.Decision, err = intrusionStartupTargetDecisionDecode(raw, g, guard)
	if err != nil {
		return out, err
	}
	file, err := s.readIntrusionStartupTargetFile(g)
	if err != nil || file != out.Decision.Factory {
		return out, errors.Join(errors.New("目标停止前实际规则文件改变"), err)
	}
	factory, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil || factory != out.Decision.FactoryRecordsSHA {
		return out, errors.Join(errors.New("目标停止前原配置发布回执改变"), err)
	}
	// Re-read physical custody after the complete graph observation. A file
	// replaced with identical bytes is still a different original decision.
	again, againPin, err := intrusionRejoinRead(root, intrusionStartupTargetDecisionLeaf, intrusionStartupTargetDecisionLeaf, intrusionBackendGuardBytes)
	if err != nil || !againPin.Exists || againPin != pin || hardeningJournalDigest(again) != hardeningJournalDigest(raw) {
		return out, errors.New("目标停止边界原决定物理身份改变")
	}
	info, err = root.Stat(".")
	if err != nil {
		return out, err
	}
	directory, err := intrusionRejoinPinFor("target/", info, nil)
	if err != nil || directory != out.Directory {
		return out, errors.New("目标停止边界原目录改变")
	}
	if err = intrusionFileRootCurrent(root, root.Name()); err != nil {
		return out, err
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return out, err
	}
	now, err := intrusionCurrentClock()
	if err != nil || now < out.Decision.CreatedBoottime || now >= out.Decision.Deadline {
		return out, errors.New("目标停止边界原窗口失效")
	}
	return out, ctx.Err()
}

func (s *Service) bindIntrusionStartupTargetRestart(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte) (func(context.Context) error, error) {
	original, err := s.readIntrusionStartupTargetRestartBinding(ctx, lock, g, guard)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		current, err := s.readIntrusionStartupTargetRestartBinding(ctx, lock, g, guard)
		if err != nil {
			return err
		}
		if current != original {
			return errors.New("目标停止/替换边界不再属于原决定；未重建或重发")
		}
		return nil
	}, nil
}
