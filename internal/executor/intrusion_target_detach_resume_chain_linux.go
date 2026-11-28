//go:build linux

package executor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const intrusionDetachResumeLimit = 16

func intrusionDetachResumeName(sequence int) (string, error) {
	if sequence < 1 || sequence > intrusionDetachResumeLimit {
		return "", errors.New("移除接续序号超过固定容量")
	}
	if sequence == 1 {
		return "target-detach.resume.json", nil
	}
	return fmt.Sprintf("target-detach.resume-%02d.json", sequence), nil
}

func intrusionDetachResumeInventory(root *os.Root) ([]string, error) {
	f, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	entries, e := f.ReadDir(65)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(entries) > 64 {
		return nil, errors.New("原动作目录超过固定完整库存容量")
	}
	allowed := map[string]bool{}
	for i := 1; i <= intrusionDetachResumeLimit; i++ {
		name, _ := intrusionDetachResumeName(i)
		allowed[name] = true
	}
	names := []string{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "target-detach.current") && entry.Name() != intrusionDetachCurrentName {
			return nil, errors.New("原当前确认含未知保留名称")
		}
		if strings.HasPrefix(entry.Name(), "target-detach.resume") {
			if !allowed[entry.Name()] {
				return nil, errors.New("原控制链含未知保留名称")
			}
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

type intrusionDetachResumeRecord struct {
	leaf   string
	backup fileBackup
	info   os.FileInfo
}
type intrusionDetachResumeChain struct {
	Nodes     []intrusionTargetDetachResumeEvidence
	records   []intrusionDetachResumeRecord
	inventory []string
}

func intrusionReadDetachResumeChain(root *os.Root, base string, d intrusionTargetDetachDecision, decisionSHA string) (out intrusionDetachResumeChain, err error) {
	out.inventory, err = intrusionDetachResumeInventory(root)
	if err != nil {
		return out, err
	}
	out.Nodes = []intrusionTargetDetachResumeEvidence{}
	seen := map[string]bool{}
	gap := false
	for i := 1; i <= intrusionDetachResumeLimit; i++ {
		leaf, _ := intrusionDetachResumeName(i)
		before, e := root.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		b, e := hardeningReadBackupLimit(root, leaf, filepath.Join(base, leaf), true, 8192)
		if e != nil {
			return out, e
		}
		after, e := root.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		if !intrusionCleanupRecordSame(before, after) {
			return out, errors.New("读原控制链期间记录身份改变")
		}
		out.records = append(out.records, intrusionDetachResumeRecord{leaf, b, after})
		if !b.existed {
			gap = true
			continue
		}
		if gap {
			return out, errors.New("原控制链有缺口，未猜测或跳过")
		}
		v, e := intrusionTargetDetachResumeDecode(b.data, d, decisionSHA)
		if e != nil {
			return out, e
		}
		if seen[v.ControlID] {
			return out, errors.New("原控制链重复控制身份")
		}
		seen[v.ControlID] = true
		if i == 1 {
			if v.Format != 1 {
				return out, errors.New("原控制链首件不是原格式")
			}
		} else {
			p := out.Nodes[i-2]
			if v.Format != 2 || v.Sequence != i || v.PreviousControlID != p.Intent.ControlID || v.PreviousSHA256 != p.SHA256 {
				return out, errors.New("原控制链序号或前件绑定冲突")
			}
			at, _ := time.Parse(time.RFC3339Nano, v.At)
			prior, _ := time.Parse(time.RFC3339Nano, p.Intent.At)
			if at.Before(prior) {
				return out, errors.New("原控制链时间倒退")
			}
		}
		out.Nodes = append(out.Nodes, intrusionTargetDetachResumeEvidence{v, hardeningJournalDigest(b.data)})
	}
	if len(out.Nodes) != len(out.inventory) {
		return out, errors.New("原控制链完整库存不一致")
	}
	again, e := intrusionDetachResumeInventory(root)
	if e != nil || !slices.Equal(again, out.inventory) {
		return out, errors.New("读原控制链期间命名库存改变")
	}
	return out, nil
}

func intrusionDetachResumeChainSame(a, b intrusionDetachResumeChain) bool {
	if !slices.Equal(a.Nodes, b.Nodes) || !slices.Equal(a.inventory, b.inventory) || len(a.records) != len(b.records) {
		return false
	}
	for i, x := range a.records {
		y := b.records[i]
		if x.leaf != y.leaf || !hardeningBackupSame(x.backup, y.backup) || !intrusionCleanupRecordSame(x.info, y.info) {
			return false
		}
	}
	return true
}
