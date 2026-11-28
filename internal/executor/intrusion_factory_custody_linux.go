//go:build linux

package executor

import (
	"bytes"
	"errors"
	"os"
	"strings"

	"local/panel/internal/core"
)

// Saved after complete staged bytes/fsync, BEFORE any rename. It is durable
// inode custody, not a rename ACK. A missing later observation stays unknown.
type intrusionFactoryStageRecord struct {
	Format       int                `json:"format"`
	Direction    string             `json:"direction"`
	IntentSHA256 string             `json:"intent_sha256"`
	Pin          intrusionRejoinPin `json:"pin"`
	At           string             `json:"at"`
}

func intrusionFactoryRenamedStage(staged, published intrusionRejoinPin) bool {
	return staged.Exists && published.Exists && staged.Device == published.Device && staged.Inode == published.Inode &&
		staged.Mode == published.Mode && staged.UID == published.UID && staged.GID == published.GID && staged.Size == published.Size &&
		staged.SHA256 == published.SHA256 && staged.Modified == published.Modified && published.Changed >= staged.Changed
}

func (s *Service) readIntrusionFactoryStageRecord(root *os.Root, g intrusionBackendGuard, plan intrusionFactoryTransitionPlan, direction string, intent intrusionFactoryTransitionIntent, intentRaw []byte) (out intrusionFactoryStageRecord, present bool, err error) {
	if g.Startup == nil || g.Startup.Format != 4 {
		return out, false, nil
	}
	raw, err := intrusionFactoryRecord(root, direction+".stage.json", &out)
	if errors.Is(err, os.ErrNotExist) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	_ = raw
	wanted := plan.Target
	if direction == "restore" {
		wanted = plan.Before
	} else if direction != "forward" {
		return out, false, errors.New("工厂暂存方向未知")
	}
	p := out.Pin
	prepared, pe := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if pe != nil {
		return out, false, pe
	}
	entry, has := prepared.Observation.Configuration.Entries["jail.d/"+intrusionFactoryBaseName]
	if len(intentRaw) == 0 || out.Format != 1 || out.Direction != direction || out.IntentSHA256 != hardeningJournalDigest(intentRaw) ||
		!hardeningCanonicalTime(out.At) || !p.Exists || p.Label != intent.Stage || !has || p.Device != entry.Device || p.Device == 0 || p.Inode == 0 || p.UID != wanted.Owner.UID || p.GID != wanted.Owner.GID || p.Mode != wanted.Mode || p.Size != int64(len(wanted.Data)) || p.SHA256 != hardeningJournalDigest(wanted.Data) || p.Modified <= 0 || p.Changed <= 0 {
		return out, false, errors.New("工厂暂存归属不属于原完整意图和图像")
	}
	if out.At < intent.At {
		return out, false, intrusionFactoryTimeRefusal(direction+"-stage", "工厂暂存归属早于原完整意图", intent.At, out.At)
	}
	return out, true, nil
}

func (s *Service) readIntrusionFactoryStagePin(leaf string) (intrusionRejoinPin, error) {
	if strings.ContainsAny(leaf, "/\\\x00") || !strings.HasPrefix(leaf, ".panel-factory-") || !strings.HasSuffix(leaf, ".tmp") || len(leaf) > 128 {
		return intrusionRejoinPin{}, errors.New("工厂暂存不是固定叶位置")
	}
	dir := s.systemPath("/etc/fail2ban/jail.d")
	if err := s.wafOwnedDirectory(dir, false); err != nil {
		return intrusionRejoinPin{}, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	defer r.Close()
	entry, data, err := intrusionConfigurationReadFileData(r, leaf)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	info, err := r.Lstat(leaf)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	p, err := intrusionStartupPin(leaf, info, hardeningJournalDigest(data))
	if err != nil {
		return p, err
	}
	if p.Device != entry.Device || p.Inode != entry.Inode || p.Mode != entry.Mode || p.UID != entry.UID || p.GID != entry.GID || p.Size != entry.Size || p.Modified != entry.ModifiedNS || p.Changed != entry.ChangedNS || p.SHA256 != entry.SHA256 {
		return p, errors.New("工厂暂存读取期间原inode改变")
	}
	return p, intrusionFileRootCurrent(r, dir)
}

func (s *Service) storeIntrusionFactoryStage(g intrusionBackendGuard, guard []byte, leaf string, wanted hardeningJournalFile, info os.FileInfo) error {
	if _, err := s.inspectIntrusionFactoryTransition(g, guard); err != nil {
		return err
	}
	root, _, err := s.intrusionFactoryTransitionRoot(g, false)
	if err != nil {
		return err
	}
	defer root.Close()
	plan, _, err := intrusionFactoryTransitionDerive(g, guard)
	if err != nil {
		return err
	}
	for _, direction := range []string{"forward", "restore"} {
		var in intrusionFactoryTransitionIntent
		raw, e := intrusionFactoryRecord(root, direction+".intent.json", &in)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if in.Stage != leaf {
			continue
		}
		expected := plan.Target
		if direction == "restore" {
			expected = plan.Before
		}
		if !bytes.Equal(expected.Data, wanted.Data) || expected.Mode != wanted.Mode || *expected.Owner != *wanted.Owner {
			return errors.New("工厂暂存图像不是原派发方向")
		}
		before, e := intrusionStartupPin(leaf, info, hardeningJournalDigest(wanted.Data))
		if e != nil {
			return e
		}
		current, e := s.readIntrusionFactoryStagePin(leaf)
		if e != nil || current != before {
			return errors.New("工厂暂存保存归属前原inode改变")
		}
		at := core.Now()
		if e = intrusionFactoryWriteTimeAdmission(direction+"-stage-prewrite", in.At, at); e != nil {
			return e
		}
		body, e := intrusionBackendGuardEncode(intrusionFactoryStageRecord{1, direction, hardeningJournalDigest(raw), current, at})
		if e != nil {
			return e
		}
		return intrusionBackendExclusiveWrite(root, direction+".stage.json", body)
	}
	return errors.New("工厂暂存缺原派发意图")
}

// Only the exact unrenamed forward inode can be excluded while recovering a
// BEFORE image. It remains on disk as original evidence until global archive.
func (s *Service) readIntrusionColdUnpublishedStage(g intrusionBackendGuard, guard []byte) (string, error) {
	leaf := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
	dir := s.systemPath("/etc/fail2ban/jail.d")
	if err := s.wafOwnedDirectory(dir, false); err != nil {
		return "", err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer r.Close()
	if _, err = r.Lstat(leaf); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if _, err = s.readIntrusionFactoryRecoveredStage(g, guard, leaf); err != nil {
		return "", err
	}
	return leaf, nil
}

func (s *Service) readIntrusionFactoryRecoveredStage(g intrusionBackendGuard, guard []byte, leaf string) (*intrusionFactoryStageBinding, error) {
	if g.Startup == nil || g.Startup.Format != 4 || leaf != ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp" {
		return nil, errors.New("交接前恢复只投影原forward暂存")
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil || status.State != "before" || !status.ForwardIntent || status.ForwardObserved || status.RecoveryJobID != "" {
		return nil, errors.New("原未发布暂存不属于交接前恢复")
	}
	root, _, err := s.intrusionFactoryTransitionRoot(g, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var in intrusionFactoryTransitionIntent
	raw, err := intrusionFactoryRecord(root, "forward.intent.json", &in)
	if err != nil {
		return nil, err
	}
	plan, _, err := intrusionFactoryTransitionDerive(g, guard)
	if err != nil {
		return nil, err
	}
	receipt, exists, err := s.readIntrusionFactoryStageRecord(root, g, plan, "forward", in, raw)
	if err != nil || !exists {
		return nil, errors.New("原未发布暂存缺完整持久inode归属")
	}
	current, err := s.readIntrusionFactoryStagePin(leaf)
	if err != nil || current != receipt.Pin {
		return nil, errors.New("原未发布暂存inode或内容已变")
	}
	r, err := os.OpenRoot(s.systemPath("/etc/fail2ban/jail.d"))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	entry, _, err := intrusionConfigurationReadFileData(r, leaf)
	if err != nil {
		return nil, err
	}
	if entry.Device != current.Device || entry.Inode != current.Inode || entry.ModifiedNS != current.Modified || entry.ChangedNS != current.Changed || entry.SHA256 != current.SHA256 {
		return nil, errors.New("原暂存投影读取期间改变")
	}
	return &intrusionFactoryStageBinding{leaf: leaf, entry: entry}, nil
}
