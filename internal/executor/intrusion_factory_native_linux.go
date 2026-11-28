//go:build linux

package executor

import (
	"context"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"
)

// A capability for one already persisted forward intent's exact staged file.
// It is constructed from the original guard and live bounded file read; no
// RPC/config field can supply it or select a directory to exclude.
type intrusionFactoryStageBinding struct {
	leaf  string
	entry intrusionConfigurationEntry
}

func (s *Service) readIntrusionFactoryForwardStage(g intrusionBackendGuard, raw []byte, leaf string) (*intrusionFactoryStageBinding, error) {
	if leaf != ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp" {
		return nil, errors.New("目标配置暂存不属于原迁移固定位置")
	}
	plan, _, err := intrusionFactoryTransitionDerive(g, raw)
	if err != nil {
		return nil, err
	}
	status, err := s.inspectIntrusionFactoryTransition(g, raw)
	if err != nil || !status.ForwardIntent || status.ForwardObserved || status.RecoveryJobID != "" || status.State != "before" {
		return nil, errors.Join(errors.New("目标暂存缺原首次变更意图或原文件已变"), err)
	}
	parent := s.systemPath("/etc/fail2ban/jail.d")
	if err = s.wafOwnedDirectory(parent, false); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entry, data, err := intrusionConfigurationReadFileData(root, leaf)
	if err != nil {
		return nil, err
	}
	want := plan.Target
	if entry.Kind != "file" || entry.Mode != want.Mode || entry.UID != want.Owner.UID || entry.GID != want.Owner.GID || entry.Size != int64(len(want.Data)) || hardeningJournalDigest(data) != hardeningJournalDigest(want.Data) {
		return nil, errors.New("目标暂存不是原计划的完整目标文件")
	}
	if err = intrusionFileRootCurrent(root, parent); err != nil {
		return nil, err
	}
	return &intrusionFactoryStageBinding{leaf: leaf, entry: entry}, nil
}

func (b *intrusionFactoryStageBinding) project(tree intrusionConfigurationTree) (intrusionConfigurationTree, error) {
	name := "jail.d/" + b.leaf
	entry, ok := tree.Entries[name]
	if !ok || entry != b.entry || tree.Bytes < entry.Size {
		return tree, errors.New("完整配置观察中的原暂存字节、所有者或命名身份已变")
	}
	// Everything else, including unknown neighbours and the original factory,
	// remains in the COMPLETE tree and is checked by the unchanged phase test.
	tree.Entries = maps.Clone(tree.Entries)
	delete(tree.Entries, name)
	tree.Bytes -= entry.Size
	return tree, nil
}

// The actual file-persistence segment of a hot target transition. Every write
// boundary must observe the original process, exact action recipes/tickets,
// target coverage, retired old chains, unowned kernel and full disk stream.
// It does not switch actions, close a guard, or replace cold-handoff recovery.
// The normal producer may call it only after its target-action protocol exists.
func (s *Service) persistIntrusionTargetFactory(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var timing *intrusionLiveBanWire
	return s.transitionIntrusionFactory(ctx, lock, g, raw, "", func(ctx context.Context, state, stage string) error {
		phase := "retired"
		if state == "target" {
			if stage != "" {
				return errors.New("目标文件发布后不应再出现暂存排除")
			}
			phase = "persisted"
		} else if state != "before" {
			return errors.New("目标持久化边界不是完整原图像或目标图像")
		}
		observed, err := s.readIntrusionBackendPhaseWithFactoryStage(ctx, lock, g, raw, phase, stage)
		if err != nil {
			return err
		}
		if timing == nil {
			copy := observed.Live.Timing
			copy.Bans = slices.Clone(copy.Bans)
			timing = &copy
		} else if !reflect.DeepEqual(*timing, observed.Live.Timing) {
			return errors.New("目标配置三次写入边界之间的原票据或精确期限改变，保留原意图")
		}
		return nil
	})
}
