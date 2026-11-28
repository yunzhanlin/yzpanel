//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionFactoryTransitionDirectory = "intrusion-migration-factory"

type intrusionFactoryTransitionPlan struct {
	Format            int                  `json:"format"`
	JobID             string               `json:"job_id"`
	Attempt           string               `json:"attempt"`
	GuardSHA256       string               `json:"guard_sha256"`
	PreparationSHA256 string               `json:"preparation_sha256"`
	Before            hardeningJournalFile `json:"before"`
	Target            hardeningJournalFile `json:"target"`
}

type intrusionFactoryTransitionIntent struct {
	Format            int    `json:"format"`
	PlanSHA256        string `json:"plan_sha256"`
	Direction         string `json:"direction"`
	RecoveryJobID     string `json:"recovery_job_id,omitempty"`
	Stage             string `json:"stage"`
	At                string `json:"at"`
	ObserverArmSHA256 string `json:"observer_arm_sha256,omitempty"`
}

type intrusionFactoryTransitionObservation struct {
	Format       int                 `json:"format"`
	IntentSHA256 string              `json:"intent_sha256"`
	State        string              `json:"state"`
	Basis        string              `json:"basis"`
	At           string              `json:"at"`
	File         *intrusionRejoinPin `json:"file,omitempty"`
}

// Metadata for one fixed file, never a backend/runtime commit receipt.
type intrusionFactoryTransitionStatus struct {
	State             string
	ForwardIntent     bool
	ForwardObserved   bool
	RecoveryObserved  bool
	RecoveryJobID     string
	ObserverArmSHA256 string
	ForwardOwned      bool
	latestAt          string
}

// Active factory records cannot be ignored by an older recovery/upgrade path.
// Final archive/retirement belongs to the complete cold-migration protocol.
func (s *Service) intrusionFactoryTransitionPending() error {
	return s.intrusionFactoryTransitionPendingContext(context.Background())
}

func (s *Service) intrusionFactoryTransitionPendingContext(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	parent, err := s.intrusionFactoryStateParent()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	if _, err = parent.Lstat(intrusionFactoryTransitionDirectory); errors.Is(err, os.ErrNotExist) {
		return s.intrusionFactoryRetiredAdmissionContext(ctx)
	}
	return errors.New("原后端目标配置尚未由完整迁移协议闭合，请核对原任务")
}

func (s *Service) intrusionFactoryStateParent() (*os.Root, error) {
	p := s.Config.StateDir
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || len(p) > 4096 {
		return nil, errors.New("目标配置事务缺固定绝对状态目录")
	}
	return s.securityParent(p, false, 0700)
}

func intrusionFactoryTransitionDerive(g intrusionBackendGuard, raw []byte) (out intrusionFactoryTransitionPlan, encoded []byte, err error) {
	validated, err := intrusionBackendGuardDecode(raw)
	if err != nil {
		return out, nil, err
	}
	again, err := intrusionBackendGuardEncode(g)
	if err != nil || !bytes.Equal(raw, again) || validated.ID != g.ID || validated.Attempt != g.Attempt {
		return out, nil, errors.New("目标配置缺同一原完整守卫")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, nil, err
	}
	out = intrusionFactoryTransitionPlan{1, g.ID, g.Attempt, hardeningJournalDigest(raw), hardeningJournalDigest(g.Preparation), p.Observation.FactoryFile, p.TargetFactoryFile}
	encoded, err = intrusionBackendGuardEncode(out)
	return out, encoded, err
}

func (s *Service) intrusionFactoryTransitionRoot(g intrusionBackendGuard, create bool) (*os.Root, bool, error) {
	if !core.ValidID(g.ID) || !core.ValidID(g.Attempt) || g.ID == g.Attempt {
		return nil, false, errors.New("目标配置原尝试身份无效")
	}
	parent, err := s.intrusionFactoryStateParent()
	if err != nil {
		return nil, false, err
	}
	defer parent.Close()
	base, baseCreated, err := intrusionBackendOpenPrivate(parent, intrusionFactoryTransitionDirectory, create)
	if err != nil {
		return nil, false, err
	}
	defer base.Close()
	f, err := base.Open(".")
	if err != nil {
		return nil, false, err
	}
	names, err := f.Readdirnames(2)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 1 || create && !baseCreated && len(names) == 0 {
		return nil, false, errors.New("目标配置活动库存未知、部分或存在其他原尝试")
	}
	for _, name := range names {
		if name != g.ID+"-"+g.Attempt {
			return nil, false, errors.New("目标配置库存含其他原尝试")
		}
	}
	return intrusionBackendOpenPrivate(base, g.ID+"-"+g.Attempt, create)
}

func intrusionFactoryRecord(root *os.Root, name string, out any) ([]byte, error) {
	raw, pin, err := intrusionRejoinRead(root, name, name, 48<<10)
	if err != nil {
		return nil, err
	}
	if !pin.Exists {
		return nil, os.ErrNotExist
	}
	if pin.Mode != 0600 || decodeIntrusionV2JSON(raw, out) != nil {
		return nil, errors.New("目标配置原记录不完整")
	}
	canonical, err := intrusionBackendGuardEncode(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errors.New("目标配置原记录不是完整规范图像")
	}
	return raw, nil
}

func (s *Service) intrusionFactoryTransitionImage(plan intrusionFactoryTransitionPlan) (fileBackup, string, error) {
	absolute := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
	parent := filepath.Dir(absolute)
	if err := s.wafOwnedDirectory(parent, false); err != nil {
		return fileBackup{}, "", err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return fileBackup{}, "", err
	}
	defer root.Close()
	if err = intrusionFileRootCurrent(root, parent); err != nil {
		return fileBackup{}, "", err
	}
	file, err := hardeningReadBackupLimit(root, intrusionFactoryBaseName, absolute, false, 16<<10)
	if err != nil {
		return fileBackup{}, "", err
	}
	state := "foreign"
	if hardeningBackupSame(file, plan.Before.backup(absolute)) {
		state = "before"
	} else if hardeningBackupSame(file, plan.Target.backup(absolute)) {
		state = "target"
	}
	return file, state, nil
}

// Read-only, including when an intent exists without an observation after a
// lost response or death. Current bytes are not manufactured into a past ACK.
func (s *Service) inspectIntrusionFactoryTransition(g intrusionBackendGuard, raw []byte) (out intrusionFactoryTransitionStatus, err error) {
	plan, expected, err := intrusionFactoryTransitionDerive(g, raw)
	if err != nil {
		return out, err
	}
	root, _, err := s.intrusionFactoryTransitionRoot(g, false)
	if err != nil {
		return out, err
	}
	defer root.Close()
	var stored intrusionFactoryTransitionPlan
	got, err := intrusionFactoryRecord(root, "plan.json", &stored)
	if err != nil || !bytes.Equal(got, expected) {
		return out, errors.Join(errors.New("目标配置计划不属于原守卫"), err)
	}
	f, err := root.Open(".")
	if err != nil {
		return out, err
	}
	limit := 5
	if g.Startup != nil && g.Startup.Format == 4 {
		limit = 7
	}
	names, err := f.Readdirnames(limit + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > limit {
		return out, errors.New("目标配置原尝试库存未知或超限")
	}
	known := map[string]bool{"plan.json": true, "forward.intent.json": true, "forward.observed.json": true, "restore.intent.json": true, "restore.observed.json": true}
	if limit == 7 {
		known["forward.stage.json"], known["restore.stage.json"] = true, true
	}
	for _, name := range names {
		if !known[name] {
			return out, errors.New("目标配置原尝试含未知或部分记录")
		}
	}
	initialImage, initialState, err := s.intrusionFactoryTransitionImage(plan)
	out.State = initialState
	if err != nil {
		return out, err
	}
	var initialPin *intrusionRejoinPin
	if limit == 7 {
		pin, e := s.readIntrusionFactoryFilePin("factory-inspection")
		if e != nil {
			return out, e
		}
		initialPin = &pin
	}
	previous := g.StartedAt
	for _, direction := range []string{"forward", "restore"} {
		var intent intrusionFactoryTransitionIntent
		intentRaw, e := intrusionFactoryRecord(root, direction+".intent.json", &intent)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		if e == nil {
			stage := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
			if direction == "restore" {
				stage = ".panel-factory-" + intent.RecoveryJobID + ".tmp"
				if intent.Format == 2 {
					stage = intrusionColdFactoryRestoreStage(g)
				}
			}
			ownerValid := intent.Format == 1 && intent.ObserverArmSHA256 == "" && (direction == "forward" && intent.RecoveryJobID == "" || direction == "restore" && core.ValidID(intent.RecoveryJobID) && intent.RecoveryJobID != g.ID && intent.RecoveryJobID != g.Attempt)
			if intent.Format == 2 && direction == "restore" && intent.RecoveryJobID == "" && g.Startup != nil && g.Startup.Format == 4 {
				arm, ae := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
				armRaw, re := intrusionBackendArmEncode(arm)
				ownerValid = ae == nil && re == nil && arm.GuardSHA256 == hardeningJournalDigest(raw) && intent.ObserverArmSHA256 == hardeningJournalDigest(armRaw)
				if ownerValid {
					out.ObserverArmSHA256 = intent.ObserverArmSHA256
				}
			}
			if !ownerValid || intent.PlanSHA256 != hardeningJournalDigest(expected) || intent.Direction != direction || intent.Stage != stage || !hardeningCanonicalTime(intent.At) {
				return out, errors.New("目标配置原意图与任务或固定位置不符")
			}
			if intent.At < previous {
				return out, intrusionFactoryTimeRefusal(direction+"-intent", "目标配置原意图与任务或固定位置不符", previous, intent.At)
			}
			if direction == "restore" {
				out.RecoveryJobID = intent.RecoveryJobID
			}
			if direction == "forward" {
				out.ForwardIntent = true
			}
			previous = intent.At
		}
		var observed intrusionFactoryTransitionObservation
		stageReceipt, stagePresent, se := s.readIntrusionFactoryStageRecord(root, g, plan, direction, intent, intentRaw)
		if se != nil {
			return out, se
		}
		if direction == "forward" && stagePresent && out.State == "target" {
			current, e := s.readIntrusionFactoryFilePin("cold-forward-factory")
			if e != nil || !intrusionFactoryRenamedStage(stageReceipt.Pin, current) {
				return out, intrusionFactoryPinRefusal("forward-inspect", "目标配置不是原持久暂存inode，未接管同字节替换", stageReceipt.Pin, current, e)
			}
			out.ForwardOwned = true
		}
		if direction == "restore" && stagePresent && out.State == "before" {
			current, e := s.readIntrusionColdFactoryPin()
			if e != nil || !intrusionFactoryRenamedStage(stageReceipt.Pin, current) {
				return out, intrusionFactoryPinRefusal("restore-inspect", "原观察器恢复后的配置文件身份改变：不属于原持久暂存inode", stageReceipt.Pin, current, e)
			}
		}
		_, oe := intrusionFactoryRecord(root, direction+".observed.json", &observed)
		if oe != nil && !errors.Is(oe, os.ErrNotExist) {
			return out, oe
		}
		if oe == nil {
			if stagePresent && observed.At < stageReceipt.At {
				return out, intrusionFactoryTimeRefusal(direction+"-observe-stage", "工厂发布观察早于原暂存归属", stageReceipt.At, observed.At)
			}
			state := "target"
			if direction == "restore" {
				state = "before"
			}
			formatValid := intent.Format == 1 && observed.Format == 1 && observed.File == nil || intent.Format == 2 && observed.Format == 2 && observed.File != nil
			if direction == "forward" && limit == 7 && intent.Format == 1 && observed.Format == 3 && observed.File != nil && stagePresent {
				formatValid = observed.File.Label == "cold-forward-factory" && intrusionFactoryRenamedStage(stageReceipt.Pin, *observed.File)
				if out.State == "target" {
					current, e := s.readIntrusionFactoryFilePin("cold-forward-factory")
					formatValid = formatValid && e == nil && current == *observed.File
				}
			}
			if e != nil || !formatValid || observed.IntentSHA256 != hardeningJournalDigest(intentRaw) || observed.State != state || observed.Basis != "rename-observed" && !(direction == "restore" && observed.Basis == "already-before") || !hardeningCanonicalTime(observed.At) || observed.At < intent.At {
				return out, errors.New("目标配置观察未绑定原意图")
			}
			if direction == "forward" {
				out.ForwardObserved = true
			} else {
				out.RecoveryObserved = true
				if intent.Format == 2 && out.State == "before" {
					pin, pe := s.readIntrusionColdFactoryPin()
					if pe != nil || pin != *observed.File {
						return out, errors.New("原观察器恢复后的配置文件身份改变")
					}
				}
			}
			previous = observed.At
		}
	}
	finalImage, finalState, e := s.intrusionFactoryTransitionImage(plan)
	if e != nil || finalState != initialState || !hardeningBackupSame(initialImage, finalImage) {
		return out, errors.New("目标配置观察期间实际图像改变")
	}
	if initialPin != nil {
		pin, e := s.readIntrusionFactoryFilePin("factory-inspection")
		if e != nil || pin != *initialPin {
			return out, errors.New("目标配置观察期间实际inode改变")
		}
	}
	out.latestAt = previous
	return out, nil
}

// Package-only file component. The future cold coordinator must supply its
// live native/service boundary for every phase. No HTTP/CLI calls this yet.
// The original guard remains pending; a file observation cannot commit it.
func (s *Service) transitionIntrusionFactory(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, recovery string, boundary func(context.Context, string, string) error) error {
	return s.transitionIntrusionFactoryOwned(ctx, lock, g, raw, recovery, "", boundary)
}

func (s *Service) transitionIntrusionFactoryOwned(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, recovery, observerArmSHA string, boundary func(context.Context, string, string) error) error {
	if boundary == nil || ctx.Err() != nil {
		return errors.New("目标配置变更缺当前受控边界或期限")
	}
	if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
		return err
	}
	plan, encoded, err := intrusionFactoryTransitionDerive(g, raw)
	if err != nil {
		return err
	}
	job, err := intrusionOriginalJob(ctx)
	if err != nil {
		return err
	}
	direction, wanted := "forward", plan.Target
	if observerArmSHA != "" {
		if recovery != "" || job != g.ID || !intrusionBackendDigestValid(observerArmSHA) || g.Startup == nil || g.Startup.Format != 4 {
			return errors.New("目标配置原观察器恢复身份无效")
		}
		direction, wanted = "restore", plan.Before
	} else if recovery != "" {
		if !core.ValidID(recovery) || recovery != job || recovery == g.ID || recovery == g.Attempt {
			return errors.New("目标配置恢复缺独立原恢复任务")
		}
		direction, wanted = "restore", plan.Before
	} else if job != g.ID {
		return errors.New("目标配置未绑定原迁移任务")
	}
	_, state, err := s.intrusionFactoryTransitionImage(plan)
	if err != nil || state == "foreign" {
		return errors.Join(errors.New("目标配置为外部或未知图像，保留原文件"), err)
	}
	if direction == "forward" && state != "before" {
		return errors.New("新目标配置派发缺已核原始图像")
	}
	if err = boundary(ctx, state, ""); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	root, created, err := s.intrusionFactoryTransitionRoot(g, direction == "forward")
	if err != nil {
		return err
	}
	defer root.Close()
	previousAt := g.StartedAt
	if direction == "forward" {
		if !created {
			if err = intrusionColdFactoryReservation(root, g, raw); err != nil {
				return err
			}
		} else if err = intrusionBackendExclusiveWrite(root, "plan.json", encoded); err != nil {
			return errors.Join(errors.New("目标配置已有原计划，未重放"), err)
		}
	} else {
		status, e := s.inspectIntrusionFactoryTransition(g, raw)
		if e != nil {
			return e
		}
		if state == "target" && !status.ForwardIntent {
			return errors.New("目标图像缺原首次派发意图，未覆盖")
		}
		if status.RecoveryJobID != "" && status.RecoveryJobID != recovery || status.ObserverArmSHA256 != "" && status.ObserverArmSHA256 != observerArmSHA {
			return errors.New("目标配置已绑定其他恢复所有者，未覆盖原记录")
		}
		// A completed original restoration is read-only, even if the current
		// wall clock moved backwards. Do not create or refresh an intent.
		if state == "before" && status.RecoveryObserved {
			return nil
		}
		previousAt = status.latestAt
	}
	stage := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
	if recovery != "" {
		stage = ".panel-factory-" + recovery + ".tmp"
	}
	intent := intrusionFactoryTransitionIntent{Format: 1, PlanSHA256: hardeningJournalDigest(encoded), Direction: direction, RecoveryJobID: recovery, Stage: stage, At: core.Now()}
	if err = intrusionFactoryWriteTimeAdmission(direction+"-intent-prewrite", previousAt, intent.At); err != nil {
		return err
	}
	if observerArmSHA != "" {
		stage = intrusionColdFactoryRestoreStage(g)
		intent.Format, intent.Stage, intent.ObserverArmSHA256 = 2, stage, observerArmSHA
	}
	intentRaw, err := intrusionBackendGuardEncode(intent)
	if err != nil {
		return err
	}
	if err = intrusionBackendExclusiveWrite(root, direction+".intent.json", intentRaw); err != nil {
		// A repeated request may only observe its completed original restoration.
		if direction == "restore" {
			if status, e := s.inspectIntrusionFactoryTransition(g, raw); e == nil && status.RecoveryObserved && status.RecoveryJobID == recovery && status.ObserverArmSHA256 == observerArmSHA && status.State == "before" {
				return nil
			}
		}
		return errors.Join(errors.New("目标配置原意图已存在或部分写入，未重发"), err)
	}
	basis := "already-before"
	if !(direction == "restore" && state == "before") {
		if err = s.replaceIntrusionFactory(ctx, lock, g, raw, plan, wanted, stage, boundary); err != nil {
			return err
		}
		basis = "rename-observed"
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
		return err
	}
	_, final, err := s.intrusionFactoryTransitionImage(plan)
	if err != nil {
		return err
	}
	expected := "target"
	if direction == "restore" {
		expected = "before"
	}
	if final != expected {
		return errors.New("目标配置最终文件不能完整核对")
	}
	if err = boundary(ctx, final, ""); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	observation := intrusionFactoryTransitionObservation{Format: 1, IntentSHA256: hardeningJournalDigest(intentRaw), State: final, Basis: basis, At: core.Now()}
	observationMinimum := intent.At
	if direction == "forward" && g.Startup != nil && g.Startup.Format == 4 {
		pin, pe := s.readIntrusionFactoryFilePin("cold-forward-factory")
		if pe != nil {
			return pe
		}
		observation.Format, observation.File = 3, &pin
	}
	if observerArmSHA != "" {
		pin, pe := s.readIntrusionColdFactoryPin()
		if pe != nil {
			return pe
		}
		observation.Format, observation.File = 2, &pin
	}
	if g.Startup != nil && g.Startup.Format == 4 && basis == "rename-observed" {
		receipt, present, e := s.readIntrusionFactoryStageRecord(root, g, plan, direction, intent, intentRaw)
		if e != nil || !present {
			return errors.New("工厂发布确认缺原持久暂存归属")
		}
		current, e := s.readIntrusionFactoryFilePin("factory-publish-check")
		if e != nil || !intrusionFactoryRenamedStage(receipt.Pin, current) {
			return intrusionFactoryPinRefusal(direction+"-publish", "工厂发布确认前原inode身份未通过原暂存核对", receipt.Pin, current, e)
		}
		if observation.File != nil {
			current.Label = observation.File.Label
			if current != *observation.File {
				return errors.New("工厂发布确认捕获期间原inode改变")
			}
		}
		observationMinimum = receipt.At
	}
	if err = intrusionFactoryWriteTimeAdmission(direction+"-observation-prewrite", observationMinimum, observation.At); err != nil {
		return err
	}
	observed, err := intrusionBackendGuardEncode(observation)
	if err != nil {
		return err
	}
	return intrusionBackendExclusiveWrite(root, direction+".observed.json", observed)
}

func (s *Service) replaceIntrusionFactory(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, plan intrusionFactoryTransitionPlan, wanted hardeningJournalFile, stage string, boundary func(context.Context, string, string) error) error {
	current, state, err := s.intrusionFactoryTransitionImage(plan)
	if err != nil || state == "foreign" {
		return errors.New("目标配置派发前原文件改变")
	}
	absolute := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
	parent := filepath.Dir(absolute)
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	before, err := root.Lstat(intrusionFactoryBaseName)
	if err != nil {
		return err
	}
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if n, e := f.Write(wanted.Data); e != nil {
		return e
	} else if n != len(wanted.Data) {
		return io.ErrShortWrite
	}
	if err = f.Chown(int(wanted.Owner.UID), int(wanted.Owner.GID)); err != nil {
		return err
	}
	if err = f.Chmod(os.FileMode(wanted.Mode)); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	stageBefore, err := f.Stat()
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	staged, err := hardeningReadBackupLimit(root, stage, filepath.Join(parent, stage), false, 16<<10)
	stageNamed, stageErr := root.Lstat(stage)
	if err != nil || stageErr != nil || !intrusionUpgradeSame(stageBefore, stageNamed) || !hardeningBackupSame(staged, wanted.backup(filepath.Join(parent, stage))) {
		return errors.New("目标配置暂存图像未完整核对，保留原证据")
	}
	if g.Startup != nil && g.Startup.Format == 4 {
		if err = s.storeIntrusionFactoryStage(g, raw, stage, wanted, stageBefore); err != nil {
			return err
		}
	}
	if err = boundary(ctx, state, stage); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
		return err
	}
	if err = intrusionFileRootCurrent(root, parent); err != nil {
		return err
	}
	again, err := hardeningReadBackupLimit(root, intrusionFactoryBaseName, absolute, false, 16<<10)
	visible, ve := root.Lstat(intrusionFactoryBaseName)
	if err != nil || ve != nil || !intrusionUpgradeSame(before, visible) || !hardeningBackupSame(again, current) {
		return errors.New("目标配置在暂存期间出现外部变更，未覆盖")
	}
	// The native/service boundary above may perform a complete paired read.
	// It is not authority to rename a different inode or changed staged bytes.
	stageAgain, err := hardeningReadBackupLimit(root, stage, filepath.Join(parent, stage), false, 16<<10)
	stageVisible, se := root.Lstat(stage)
	if err != nil || se != nil || !intrusionUpgradeSame(stageBefore, stageVisible) || !hardeningBackupSame(stageAgain, wanted.backup(filepath.Join(parent, stage))) {
		return errors.New("目标配置暂存在完整保护读取期间改变，保留原文件及原意图")
	}
	if err = root.Rename(stage, intrusionFactoryBaseName); err != nil {
		return err
	}
	if err = hardeningJournalSync(root); err != nil {
		return err
	}
	if err = intrusionFileRootCurrent(root, parent); err != nil {
		return err
	}
	last, err := hardeningReadBackupLimit(root, intrusionFactoryBaseName, absolute, false, 16<<10)
	if err != nil || !hardeningBackupSame(last, wanted.backup(absolute)) {
		return errors.New("目标配置已尝试发布但最终图像未知，保留原意图")
	}
	return nil
}
