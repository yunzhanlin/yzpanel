//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"time"
)

var intrusionStartupTargetFactoryOriginalNames = [4]string{"plan.json", "forward.intent.json", "forward.observed.json", "forward.stage.json"}

// The factory transaction is in StateDir, outside the three original startup
// archive trees in SecurityDir. Keep its complete original bytes and physical
// identities, not just the digest in the original target decision. This value
// alone is neither a complete startup archive nor permission to retire it.
type intrusionStartupTargetFactoryOriginals struct {
	Format    int                        `json:"format"`
	GuardSHA  string                     `json:"guard_sha256"`
	Directory intrusionRejoinPin         `json:"directory"`
	Raw       [4][]byte                  `json:"raw"`
	Pins      [4]intrusionRejoinPin      `json:"pins"`
	File      intrusionStartupTargetFile `json:"file"`
}

func intrusionStartupTargetFactoryCanonical(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > 48<<10 || decodeIntrusionV2JSON(raw, out) != nil {
		return false
	}
	canonical, err := intrusionBackendGuardEncode(out)
	return err == nil && bytes.Equal(raw, canonical)
}

func qualifyIntrusionStartupTargetFactoryOriginals(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger,
	records intrusionStartupTargetConsumptionRecords, v intrusionStartupTargetFactoryOriginals,
) error {
	loaded, err := qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, records)
	if err != nil {
		return err
	}
	d, err := intrusionStartupTargetDecisionDecode(records.Raw[0], g, guard)
	if err != nil {
		return err
	}
	dir := v.Directory
	if v.Format != 1 || v.GuardSHA != hardeningJournalDigest(guard) || v.File != loaded.Factory ||
		dir.Label != intrusionFactoryTransitionDirectory+"/"+intrusionBackendOperationName(g)+"/" ||
		!dir.Exists || dir.Mode != uint32(os.ModeDir|0700) || dir.Size != 0 || dir.Modified != 0 || dir.Changed != 0 || dir.SHA256 != "" || dir.UID != 0 || dir.GID != 0 || dir.Device == 0 || dir.Inode == 0 {
		return errors.New("目标归档配置原件缺同一决定、目录或已加载图像")
	}
	for i, raw := range v.Raw {
		pin := v.Pins[i]
		if !pin.Exists || pin.Label != intrusionStartupTargetFactoryOriginalNames[i] || pin.Mode != 0600 || pin.UID != 0 || pin.GID != 0 ||
			pin.Device == 0 || pin.Inode == 0 || pin.Modified <= 0 || pin.Changed <= 0 || len(raw) == 0 || len(raw) > 48<<10 ||
			pin.Size != int64(len(raw)) || pin.SHA256 != hardeningJournalDigest(raw) {
			return errors.New("目标归档配置原件字节或完整文件身份不符")
		}
		for _, previous := range v.Pins[:i] {
			if pin.Device == previous.Device && pin.Inode == previous.Inode {
				return errors.New("目标归档配置原件不是独立文件")
			}
		}
	}
	pinsRaw, err := json.Marshal(v.Pins)
	if err != nil || hardeningJournalDigest(pinsRaw) != d.FactoryRecordsSHA {
		return errors.New("目标归档配置原件与原决定的四记录摘要不同")
	}
	plan, planRaw, err := intrusionFactoryTransitionDerive(g, guard)
	if err != nil || !bytes.Equal(v.Raw[0], planRaw) {
		return errors.Join(errors.New("目标归档配置计划不属于原完整守卫"), err)
	}
	var intent intrusionFactoryTransitionIntent
	var observed intrusionFactoryTransitionObservation
	var staged intrusionFactoryStageRecord
	if !intrusionStartupTargetFactoryCanonical(v.Raw[1], &intent) || !intrusionStartupTargetFactoryCanonical(v.Raw[2], &observed) || !intrusionStartupTargetFactoryCanonical(v.Raw[3], &staged) ||
		intent.Format != 1 || intent.Direction != "forward" || intent.PlanSHA256 != v.Pins[0].SHA256 || intent.RecoveryJobID != "" || intent.ObserverArmSHA256 != "" ||
		intent.Stage != ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp" || !hardeningCanonicalTime(intent.At) || intent.At < g.StartedAt ||
		staged.Format != 1 || staged.Direction != "forward" || staged.IntentSHA256 != v.Pins[1].SHA256 || !hardeningCanonicalTime(staged.At) || staged.At < intent.At ||
		observed.Format != 3 || observed.IntentSHA256 != v.Pins[1].SHA256 || observed.State != "target" || observed.Basis != "rename-observed" ||
		!hardeningCanonicalTime(observed.At) || observed.At < staged.At || observed.File == nil || observed.File.Label != "cold-forward-factory" {
		return errors.New("目标归档配置意图、暂存归属和发布观察未完整绑定")
	}
	entry, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return err
	}
	initial, exists := entry.Observation.Configuration.Entries["jail.d/"+intrusionFactoryBaseName]
	p := staged.Pin
	if !exists || !p.Exists || p.Label != intent.Stage || p.Device != initial.Device || p.Device == 0 || p.Inode == 0 ||
		p.Mode != plan.Target.Mode || p.UID != plan.Target.Owner.UID || p.GID != plan.Target.Owner.GID || p.Size != int64(len(plan.Target.Data)) ||
		p.SHA256 != hardeningJournalDigest(plan.Target.Data) || p.Modified <= 0 || p.Changed <= 0 || !intrusionFactoryRenamedStage(p, *observed.File) {
		return errors.New("目标归档暂存与原发布inode或完整目标字节不符")
	}
	f := observed.File
	if v.File != (intrusionStartupTargetFile{f.Changed, f.Device, f.GID, f.Inode, f.Mode, f.Modified, f.SHA256, f.Size, f.UID}) {
		return errors.New("目标归档实际文件不是原发布观察的已加载inode")
	}
	return nil
}

// All paths come from the fixed original service configuration. No archive
// publication, service command, factory change, repair or replay is available.
func (s *Service) readIntrusionStartupTargetFactoryOriginals(ctx context.Context, g intrusionBackendGuard, guard []byte,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
) (out intrusionStartupTargetFactoryOriginals, err error) {
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if _, err = qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, records); err != nil {
		return out, err
	}
	before, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil {
		return out, err
	}
	root, err := s.intrusionTargetFactoryRoot(g)
	if err != nil {
		return out, err
	}
	defer root.Close()
	out.Format, out.GuardSHA = 1, hardeningJournalDigest(guard)
	label := intrusionFactoryTransitionDirectory + "/" + intrusionBackendOperationName(g) + "/"
	out.Directory, err = intrusionStartupSteadyDirectoryPin(root, label)
	if err != nil {
		return out, err
	}
	for i, name := range intrusionStartupTargetFactoryOriginalNames {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		out.Raw[i], out.Pins[i], err = intrusionRejoinRead(root, name, name, 48<<10)
		if err != nil {
			return out, err
		}
	}
	out.File, err = s.readIntrusionStartupTargetFile(g)
	if err != nil {
		return out, err
	}
	if err = qualifyIntrusionStartupTargetFactoryOriginals(g, guard, ledger, records, out); err != nil {
		return out, err
	}
	for i, name := range intrusionStartupTargetFactoryOriginalNames {
		raw, pin, e := intrusionRejoinRead(root, name, name, 48<<10)
		if e != nil || pin != out.Pins[i] || !bytes.Equal(raw, out.Raw[i]) {
			return out, errors.Join(errors.New("目标配置归档读取期间原文件身份或字节改变"), e)
		}
	}
	again, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil || again != before {
		return out, errors.Join(errors.New("目标配置归档期间原变更记录改变"), err)
	}
	fresh, err := s.intrusionTargetFactoryRoot(g)
	if err != nil {
		return out, err
	}
	defer fresh.Close()
	directory, err := intrusionStartupSteadyDirectoryPin(fresh, label)
	file, fe := s.readIntrusionStartupTargetFile(g)
	if err != nil || fe != nil || directory != out.Directory || file != out.File {
		return out, errors.Join(errors.New("目标配置归档期间原目录或已加载文件改变"), err, fe)
	}
	return out, ctx.Err()
}

// Join factory evidence to the SAME two current-health samples. An unknown
// result keeps every existing file and guard. No archive is published here.
func (s *Service) observeIntrusionStartupLoadedTargetHealthWithFactory(ctx context.Context, g intrusionBackendGuard, guard []byte,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
	read func(context.Context) (intrusionStartupLoadedTargetHealthSample, error),
) (out intrusionStartupLoadedTargetSteadyHealth, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	first, err := s.readIntrusionStartupTargetFactoryOriginals(ctx, g, guard, ledger, records)
	if err != nil {
		return out, err
	}
	out, err = observeIntrusionStartupLoadedTargetSteadyHealth(ctx, g, guard, ledger, records, read)
	if err != nil {
		return out, err
	}
	last, err := s.readIntrusionStartupTargetFactoryOriginals(ctx, g, guard, ledger, records)
	if err != nil || !reflect.DeepEqual(first, last) {
		return intrusionStartupLoadedTargetSteadyHealth{}, errors.Join(errors.New("目标当前健康与原配置归档字节不是同一次稳定读取"), err)
	}
	out.factory = last
	return out, ctx.Err()
}
