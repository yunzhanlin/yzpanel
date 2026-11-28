//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"

	"local/panel/internal/core"
)

// Historical protocol validation is distinct from structural publication and
// from CURRENT native/service qualification. Neither type closes a guard.
type intrusionStartupProtocolTargetArchive struct {
	image intrusionStartupTargetArchive
	pin   intrusionRejoinPin
}

func intrusionTargetArchiveInitialFilesProtocol(a intrusionStartupTargetArchive, g intrusionBackendGuard) error {
	base := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(g) + "/"
	files := map[string][]byte{}
	for _, name := range []string{"spec.json", "launcher.intent.json", "launcher.receipt.json", "service-dropin.intent.json", "service-dropin.receipt.json"} {
		body := a.Startup.Files[base+name]
		if len(body) == 0 {
			return errors.New("目标归档缺原完整启动发布记录")
		}
		files[name] = body
	}
	for _, name := range []string{"rollback.intent.json", "rollback.receipt.json"} {
		if len(a.Startup.Files[base+name]) != 0 {
			return errors.New("目标归档已经进入原启动撤回阶段")
		}
	}
	var spec intrusionStartupFileSpec
	if !intrusionStartupTargetFactoryCanonical(files["spec.json"], &spec) || spec.Format != 1 || spec.ID != g.ID || spec.Attempt != g.Attempt || spec.GuardSHA256 != hardeningJournalDigest(a.Guard) || len(spec.TrashPins) != 2 {
		return errors.New("目标归档启动spec未绑定同一原任务")
	}
	for i, name := range intrusionStartupSteadyNames {
		pin := spec.TrashPins[i]
		if pin.Label != name+"-trash/" || !pin.Exists || pin.Mode != uint32(os.ModeDir|0700) || pin.UID != 0 || pin.GID != 0 || pin.Device == 0 || pin.Inode == 0 || pin.Size != 0 || pin.Modified != 0 || pin.Changed != 0 || pin.SHA256 != "" {
			return errors.New("目标归档启动隔离目录身份不完整")
		}
		var intent intrusionStartupFileClaim
		var receipt intrusionStartupFileReceipt
		_, after, err := intrusionStartupFileTarget(g, name)
		if err != nil || !intrusionStartupTargetFactoryCanonical(files[name+".intent.json"], &intent) || !intrusionStartupTargetFactoryCanonical(files[name+".receipt.json"], &receipt) ||
			intent.Format != 1 || intent.Name != name || intent.SpecSHA256 != hardeningJournalDigest(files["spec.json"]) || !intrusionStartupOwnedPin(intent.Inode, after) ||
			receipt.Format != 1 || receipt.Name != name || receipt.ClaimSHA256 != hardeningJournalDigest(files[name+".intent.json"]) || !intrusionStartupOwnedPin(receipt.Inode, after) || !intrusionStartupSameOwned(intent.Inode, receipt.Inode) {
			return errors.Join(errors.New("目标归档原启动意图、固定源码或发布回执不同"), err)
		}
	}
	definition := base + intrusionStartupDefinitionDirectory + "/"
	var load intrusionStartupDefinitionIntent
	loadRaw := a.Startup.Files[definition+"load.intent.json"]
	if !intrusionStartupTargetFactoryCanonical(loadRaw, &load) || load.Format != 1 || load.Step != "load" || load.GuardSHA != hardeningJournalDigest(a.Guard) ||
		load.FilesSHA != intrusionStartupDefinitionFilesSHA(files, a.Ledger.CapsulePin.SHA256) || load.Owner != a.Ledger.Restart.ManagerOwner || load.PreviousSHA != "" || !hardeningCanonicalTime(load.At) {
		return errors.New("目标归档最初定义加载未绑定发布文件/原交接或管理器")
	}
	for _, state := range []string{"ack", "observed"} {
		var receipt intrusionStartupDefinitionReceipt
		if !intrusionStartupTargetFactoryCanonical(a.Startup.Files[definition+"load."+state+".json"], &receipt) || receipt.Format != 1 || receipt.State != state ||
			receipt.IntentSHA != hardeningJournalDigest(loadRaw) || !hardeningCanonicalTime(receipt.At) || receipt.At < load.At {
			return errors.New("目标归档最初加载缺原确认/观察")
		}
		if state == "ack" {
			if receipt.Properties != "" {
				return errors.New("目标归档最初加载ACK含观察字段")
			}
			continue
		}
		view, err := intrusionStartupDecodePlanDefinition(receipt.Properties, g.Startup)
		if err != nil || view.Kind != "owned" || view.Dirty {
			return errors.Join(errors.New("目标归档最初加载观察不属于原临时启动定义"), err)
		}
	}
	return nil
}

func intrusionTargetArchiveHandoffProtocol(a intrusionStartupTargetArchive, g intrusionBackendGuard) error {
	l := a.Ledger
	base := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(g) + "/" + intrusionStartupDefinitionDirectory + "/"
	handoff := base + intrusionStartupHandoffDirectory + "/"
	capsule := a.Startup.Files[handoff+"capsule.json"]
	decoded, err := intrusionStartupReadHandoffCapsule(capsule, g, a.Guard)
	if err != nil || !reflect.DeepEqual(decoded, l.Capsule) || decoded.Scope != l.Scope || hardeningJournalDigest(capsule) != l.CapsulePin.SHA256 {
		return errors.Join(errors.New("目标归档原交接内容与同一模型/来源或账簿不同"), err)
	}
	intent, err := intrusionStartupHandoffIntent(l.Scope, capsule)
	if err != nil || !bytes.Equal(intent, a.Startup.Files[handoff+"intent.json"]) {
		return errors.Join(errors.New("目标归档原交接意图未绑定确切capsule字节"), err)
	}
	for _, item := range []struct {
		name string
		v    any
	}{{base + intrusionStartupStopLeaf, l.Stop}, {handoff + intrusionStartupRestartLeaf, l.Restart}, {handoff + intrusionStartupClaimLeaf, l.Claim}} {
		raw, err := json.Marshal(item.v)
		if err != nil || !bytes.Equal(append(raw, '\n'), a.Startup.Files[item.name]) {
			return errors.Join(errors.New("目标归档原停止、启动或接收正文与账簿不同"), err)
		}
	}
	if l.Stop.Format != 1 || l.Restart.Format != 1 || l.Stop.CapsuleSHA != l.CapsulePin.SHA256 || l.Restart.CapsuleSHA != l.CapsulePin.SHA256 ||
		l.Stop.ManagerOwner != l.Restart.ManagerOwner || !intrusionStartupBusOwnerPattern.MatchString(l.Restart.ManagerOwner) ||
		l.Stop.ArmedBoottime < l.Scope.IssuedBoottime || l.Restart.ArmedBoottime < l.Stop.ArmedBoottime || l.Restart.ArmedBoottime >= l.Scope.Deadline ||
		l.Claim.Format != 1 || l.Claim.CapsuleSHA != l.CapsulePin.SHA256 || l.Claim.RestartSHA != l.RestartPin.SHA256 ||
		l.Claim.BootID != l.Scope.BootID || l.Claim.NetNS != l.Scope.NetNS || l.Claim.PID == 0 || l.Claim.PID > 1<<22 || l.Claim.PID == l.Scope.OldPID ||
		l.Claim.Start <= l.Scope.OldStart || !core.ValidID(l.Claim.InvocationID) || l.Claim.InvocationID == strings.Repeat("0", 32) || l.Claim.InvocationID == l.Scope.OldInvocation {
		return errors.New("目标归档原交接、时间、管理器或实际接收绑定无效")
	}
	ack := a.Startup.Files[base+intrusionStartupRestartAckLeaf]
	if len(ack) == 0 && l.Ack == (intrusionStartupRestartAck{}) {
		return nil
	}
	var observed intrusionStartupRestartAck
	if !intrusionStartupRestartCanonical(ack, &observed) || observed != l.Ack || observed.Format != 1 || observed.Job == 0 || observed.IntentSHA != l.RestartPin.SHA256 || observed.ManagerOwner != l.Restart.ManagerOwner {
		return errors.New("目标归档原启动ACK缺失或不属于原任务")
	}
	return nil
}

func intrusionTargetArchiveNativeProtocol(a intrusionStartupTargetArchive, g intrusionBackendGuard) error {
	base := intrusionStartupProtectionDirectory + "/" + intrusionBackendOperationName(g) + "/" + g.Protection.Control + "/"
	modelRaw := a.Startup.Files[base+"model.json"]
	var model intrusionStartupProtectionModel
	if len(modelRaw) == 0 || decodeIntrusionV2JSON(modelRaw, &model) != nil {
		return errors.New("目标归档缺原完整保护模型")
	}
	canonical, err := intrusionBackendGuardEncode(model)
	if err != nil || !bytes.Equal(canonical, modelRaw) || !bytes.Equal(model.Guard, a.Guard) || hardeningJournalDigest(modelRaw) != a.Ledger.Scope.ModelSHA {
		return errors.Join(errors.New("目标归档模型正文与原guard/交接范围不同"), err)
	}
	if err = validateIntrusionStartupProtectionModel(model); err != nil {
		return err
	}
	native := base + "native/"
	createRaw := a.Startup.Files[native+intrusionStartupProtectionIntentLeaf]
	create, err := intrusionStartupProtectionIntentDecode(model, createRaw)
	if err != nil || create.BeforeGeneration != g.Protection.BeforeGeneration {
		return errors.Join(errors.New("目标归档原创建意图与模型或原始代次不同"), err)
	}
	originRaw := a.Startup.Files[native+intrusionStartupProtectionOriginLeaf]
	var origin intrusionStartupProtectionOriginReceipt
	if !intrusionStartupTargetFactoryCanonical(originRaw, &origin) || hardeningJournalDigest(originRaw) != a.Ledger.Scope.OriginSHA ||
		origin.Format != 1 || origin.CreateIntentSHA256 != hardeningJournalDigest(createRaw) || origin.Generation != create.BeforeGeneration+1 ||
		origin.TableHandle == 0 || origin.TableHandle > 1<<53-1 || !intrusionBackendDigestValid(origin.TableRawSHA256) || !intrusionBackendDigestValid(origin.TargetShapeSHA256) ||
		!hardeningCanonicalTime(origin.At) || origin.At < create.At {
		return errors.New("目标归档原生来源确认未绑定确切创建和原交接")
	}
	cleanupRaw := a.Startup.Files[native+intrusionStartupProtectionCleanupIntentLeaf]
	var cleanup intrusionStartupTargetCleanupIntent
	if len(cleanupRaw) == 0 || decodeIntrusionV2JSON(cleanupRaw, &cleanup) != nil {
		return errors.New("目标归档缺完整目标删除意图")
	}
	canonical, err = intrusionBackendGuardEncode(cleanup)
	if err != nil || !bytes.Equal(canonical, cleanupRaw) {
		return errors.Join(errors.New("目标归档删除意图不是原规范正文"), err)
	}
	if err = validateIntrusionStartupTargetCleanupIntent(cleanup, create, createRaw, g, a.Guard, a.Ledger, a.Target); err != nil {
		return err
	}
	if cleanup.TableHandle != origin.TableHandle || cleanup.TableRawSHA256 != origin.TableRawSHA256 || cleanup.TargetShapeSHA256 != origin.TargetShapeSHA256 {
		return errors.New("目标归档删除意图没有绑定原创建句柄/原生图像")
	}
	_, err = decodeIntrusionStartupProtectionCleanupReceiptWindow(a.Startup.Files[native+intrusionStartupProtectionCleanupReceiptLeaf], cleanup.Coverage.Generation, cleanup.At, hardeningJournalDigest(cleanupRaw))
	return err
}

func intrusionTargetArchivePermanentProtocol(a intrusionStartupTargetArchive, g intrusionBackendGuard) error {
	base := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(g) + "/" + intrusionStartupDefinitionDirectory + "/"
	var steady intrusionStartupSteadyIntent
	format, fe := intrusionStartupTargetSteadyFormat(g.Startup)
	custody, err := intrusionBackendGuardEncode(a.Custody)
	if err != nil || fe != nil || !intrusionStartupRestartCanonical(a.Startup.Files[base+intrusionStartupSteadyLeaf], &steady) ||
		steady.Format != format || steady.GuardSHA256 != hardeningJournalDigest(a.Guard) || steady.ClaimSHA256 != a.Ledger.ClaimPin.SHA256 ||
		steady.CleanupSHA256 != a.Custody.Native[3].SHA256 || steady.TargetRecordsSHA256 != hardeningJournalDigest(custody) || !intrusionBackendDigestValid(steady.OriginalRecordsSHA256) {
		return errors.Join(errors.New("目标归档永久文件意图未绑定原guard、接收、删除ACK及原件"), err)
	}
	files := map[string][]byte{}
	for _, name := range []string{"spec.json", "launcher.intent.json", "launcher.receipt.json", "service-dropin.intent.json", "service-dropin.receipt.json"} {
		files[name] = a.Startup.Files[intrusionStartupFileDirectory+"/"+intrusionBackendOperationName(g)+"/"+name]
	}
	if steady.OriginalRecordsSHA256 != intrusionStartupOriginalRecords(files) {
		return errors.New("目标归档永久意图缺原完整发布库存")
	}
	images, err := intrusionStartupSteadyImagesForPlan(g.Startup)
	if err != nil {
		return err
	}
	for i, name := range intrusionStartupSteadyNames {
		var receipt intrusionStartupFileReceipt
		if decodeIntrusionV2JSON(files[name+".receipt.json"], &receipt) != nil || steady.Files[i].Original != receipt.Inode ||
			!intrusionStartupOwnedPin(steady.Files[i].Staged, images[i]) || steady.Files[i].Staged.Device != receipt.Inode.Device || steady.Files[i].Staged.Inode == receipt.Inode.Inode {
			return errors.New("目标归档永久替换未绑定原inode及固定永久图像")
		}
	}
	var intent intrusionStartupSteadyLoadIntent
	if !intrusionStartupRestartCanonical(a.Startup.Files[base+intrusionStartupSteadyLoadIntentLeaf], &intent) || intent.Format != 1 ||
		intent.ClaimSHA != a.Ledger.ClaimPin.SHA256 || intent.FilesSHA != a.Permanent[0].SHA256 || intent.ManagerOwner != a.Ledger.Restart.ManagerOwner || !hardeningCanonicalTime(intent.At) {
		return errors.New("目标归档永久加载意图未绑定原文件及管理器")
	}
	for i, name := range []string{intrusionStartupSteadyLoadAckLeaf, intrusionStartupSteadyLoadObservedLeaf} {
		if i == 0 && !a.Permanent[2].Exists {
			continue
		}
		var r intrusionStartupDefinitionReceipt
		if !intrusionStartupRestartCanonical(a.Startup.Files[base+name], &r) || r.Format != 1 || r.IntentSHA != a.Permanent[1].SHA256 || !hardeningCanonicalTime(r.At) || r.At < intent.At {
			return errors.New("目标归档永久加载回执与原意图不符")
		}
		if i == 0 {
			if r.State != "ack" || r.Properties != "" {
				return errors.New("目标归档永久加载ACK含未知字段或状态")
			}
			continue
		}
		view, err := decodeIntrusionStartupReplacementDefinition(r.Properties, g.Startup, a.Ledger.Claim, true)
		if r.State != "observed" || err != nil || view.Kind != "steady" || view.Dirty {
			return errors.Join(errors.New("目标归档永久加载观察不是原接收进程的原定义"), err)
		}
	}
	return nil
}

func decodeIntrusionStartupTargetArchiveProtocol(raw []byte) (out intrusionStartupTargetArchive, err error) {
	out, err = intrusionStartupTargetArchiveDecode(raw)
	if err != nil {
		return out, err
	}
	g, err := intrusionBackendGuardDecode(out.Guard)
	if err != nil {
		return out, err
	}
	for _, check := range []func(intrusionStartupTargetArchive, intrusionBackendGuard) error{intrusionTargetArchiveInitialFilesProtocol, intrusionTargetArchiveHandoffProtocol, intrusionTargetArchiveNativeProtocol, intrusionTargetArchivePermanentProtocol, intrusionTargetArchiveCaptureProtocol} {
		if err = check(out, g); err != nil {
			return out, err
		}
	}
	return out, nil
}

// A representative/opaque structural archive cannot enter this admission.
// The fixed current-health/source reader is still required on every call;
// historical semantic verification grants no service/native write authority.
func publishIntrusionStartupProtocolTargetArchive(ctx context.Context, root *os.Root, g intrusionBackendGuard,
	capture func(context.Context) ([]byte, error),
) (out intrusionStartupProtocolTargetArchive, err error) {
	if capture == nil {
		return out, errors.New("目标协议归档缺固定完整capture")
	}
	checked := func(ctx context.Context) ([]byte, error) {
		raw, err := capture(ctx)
		if err != nil {
			return nil, err
		}
		if _, err = decodeIntrusionStartupTargetArchiveProtocol(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}
	verified, err := publishIntrusionStartupTargetArchive(ctx, root, g, checked)
	if err != nil {
		return out, err
	}
	return intrusionStartupProtocolTargetArchive{verified.image, verified.pin}, nil
}
