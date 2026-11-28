//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
)

// Format 2 is an evidence envelope, never the format-1 previous-backend
// terminal. Current manager/bans/generation are intentionally NOT archived:
// they must be sampled again at every publication and future closure boundary.
type intrusionStartupTargetArchive struct {
	Format    int                                      `json:"format"`
	Guard     []byte                                   `json:"guard"`
	Startup   intrusionStartupArchive                  `json:"startup"`
	Factory   intrusionStartupTargetFactoryOriginals   `json:"factory"`
	Ledger    intrusionStartupRestartLedger            `json:"ledger"`
	Target    intrusionStartupTargetConsumptionRecords `json:"target"`
	Custody   intrusionStartupTargetSteadyCustody      `json:"custody"`
	Permanent [4]intrusionRejoinPin                    `json:"permanent"`
	Witnesses map[string][]byte                        `json:"witnesses"`
}

// A separate type prevents publication/readback evidence from entering the
// old retireIntrusionStartupArchive/closeIntrusionStartupRecovery APIs.
type intrusionStartupVerifiedTargetArchive struct {
	image intrusionStartupTargetArchive
	pin   intrusionRejoinPin
}

// Count before decoding typed slices/maps. The byte limit alone cannot stop
// millions of tiny JSON objects from allocating far beyond the raw file size.
func intrusionStartupTargetArchiveJSONShape(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	objects, tokens := 0, 0
	var value func(int) error
	value = func(depth int) error {
		if depth > 24 || tokens >= 65536 {
			return errors.New("目标归档JSON超过固定深度或token容量")
		}
		token, err := decoder.Token()
		tokens++
		if err != nil {
			return err
		}
		delim, container := token.(json.Delim)
		if !container {
			return nil
		}
		limit, closing := 512, json.Delim(']')
		if delim == '{' {
			objects++
			if objects > 4096 {
				return errors.New("目标归档JSON对象数量超限")
			}
			limit, closing = 1024, '}'
		} else if delim != '[' {
			return errors.New("目标归档JSON容器无效")
		}
		count := 0
		for decoder.More() {
			count++
			if count > limit {
				return errors.New("目标归档JSON成员数量超限")
			}
			if delim == '{' {
				key, err := decoder.Token()
				tokens++
				if _, ok := key.(string); err != nil || !ok {
					return errors.New("目标归档JSON字段不是完整字符串")
				}
			}
			if err = value(depth + 1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != closing {
			return errors.New("目标归档JSON容器未完整结束")
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("目标归档JSON有额外或不完整内容")
	}
	return nil
}

func intrusionStartupTargetArchiveIndex(a intrusionStartupArchive) (map[string]intrusionRejoinPin, error) {
	if len(a.Entries) == 0 || len(a.Entries) > 128 || len(a.Files) == 0 || len(a.Files) > len(a.Entries) {
		return nil, errors.New("目标归档启动树库存缺失或超过原固定容量")
	}
	index := map[string]intrusionRejoinPin{}
	identities := map[[2]uint64]bool{}
	var size int64
	for _, pin := range a.Entries {
		label := pin.Label
		parts := strings.Split(label, "/")
		if !pin.Exists || pin.Device == 0 || pin.Inode == 0 || pin.UID != 0 || pin.GID != 0 || pin.Modified <= 0 || pin.Changed <= 0 ||
			path.Clean(label) != label || strings.ContainsAny(label, "\\ \t\r\n\x00") || len(parts) > 5 || len(label) > 1024 ||
			!slices.Contains(intrusionStartupArchiveRoots[:], parts[0]) || index[label].Exists || identities[[2]uint64{pin.Device, pin.Inode}] ||
			len(parts) > 1 && parts[1] != a.ID+"-"+a.Attempt || len(parts) > 2 && parts[0] != intrusionStartupFileDirectory && parts[2] != a.Control {
			return nil, errors.New("目标归档启动树路径、尝试、控制或文件身份不完整")
		}
		identities[[2]uint64{pin.Device, pin.Inode}] = true
		raw, file := a.Files[label]
		if file {
			if pin.Mode != 0600 || len(raw) == 0 || pin.Size != int64(len(raw)) || pin.Size > intrusionBackendArmBytes || pin.SHA256 != hardeningJournalDigest(raw) {
				return nil, errors.New("目标归档启动原文件字节、类型或摘要不符")
			}
			size += pin.Size
		} else if pin.Mode != uint32(os.ModeDir|0700) || pin.SHA256 != "" {
			return nil, errors.New("目标归档缺原私有目录或原文件内容")
		}
		if len(parts) > 1 {
			parent := index[path.Dir(label)]
			if !parent.Exists || parent.Mode != uint32(os.ModeDir|0700) {
				return nil, errors.New("目标归档原祖先缺失、乱序或不是私有目录")
			}
		}
		index[label] = pin
	}
	for label := range a.Files {
		if !index[label].Exists || index[label].Mode != 0600 {
			return nil, errors.New("目标归档含未登记的原文件字节")
		}
	}
	for _, tree := range intrusionStartupArchiveRoots {
		if !index[tree].Exists || index[tree].Mode != uint32(os.ModeDir|0700) {
			return nil, errors.New("目标归档不是完整三个原启动树")
		}
	}
	if size > 8<<20 {
		return nil, errors.New("目标归档启动原件超过原8MiB容量")
	}
	return index, nil
}

func intrusionStartupTargetArchiveDecode(raw []byte) (out intrusionStartupTargetArchive, err error) {
	bad := errors.New("目标归档不是同一完整原任务的规范证据容器")
	if len(raw) == 0 || len(raw) >= intrusionStartupArchiveBytes || intrusionStartupTargetArchiveJSONShape(raw) != nil || !intrusionStartupRestartCanonical(raw, &out) || out.Format != 2 {
		return out, bad
	}
	g, err := intrusionBackendGuardDecode(out.Guard)
	if err != nil || g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return out, errors.Join(bad, err)
	}
	a := out.Startup
	if a.Format != 1 || a.ID != g.ID || a.Attempt != g.Attempt || a.Control != g.Protection.Control || a.GuardSHA256 != hardeningJournalDigest(out.Guard) || len(a.ObserverSHA256) != 3 || len(out.Witnesses) != 3 {
		return out, bad
	}
	arm, err := intrusionBackendArmDecode(out.Witnesses["arm.json"])
	if err != nil || arm.ID != g.ID || arm.Attempt != g.Attempt || arm.GuardSHA256 != a.GuardSHA256 {
		return out, errors.Join(bad, err)
	}
	for _, item := range []struct{ name, state string }{{"arm.json", ""}, {"fence.json", "fenced"}, {"observation.json", "needs_attention"}} {
		body := out.Witnesses[item.name]
		if len(body) == 0 || len(body) > intrusionBackendArmBytes || a.ObserverSHA256[item.name] != hardeningJournalDigest(body) {
			return out, bad
		}
		if item.state != "" {
			if _, err = intrusionBackendObserverRecordDecode(body, arm, item.state); err != nil {
				return out, err
			}
		}
	}
	if err = qualifyIntrusionStartupTargetFactoryOriginals(g, out.Guard, out.Ledger, out.Target, out.Factory); err != nil {
		return out, err
	}
	index, err := intrusionStartupTargetArchiveIndex(a)
	if err != nil {
		return out, err
	}
	match := func(prefix string, wanted intrusionRejoinPin, body []byte) bool {
		label := prefix + wanted.Label
		actual := index[label]
		actual.Label = wanted.Label
		return wanted.Exists && actual == wanted && (body == nil || bytes.Equal(a.Files[label], body))
	}
	op := intrusionBackendOperationName(g)
	definition := intrusionStartupFileDirectory + "/" + op + "/" + intrusionStartupDefinitionDirectory + "/"
	native := intrusionStartupProtectionDirectory + "/" + op + "/" + g.Protection.Control + "/native/"
	for i, pin := range out.Target.Pins {
		if out.Custody.Target[i] != pin || !match(definition+intrusionStartupTargetDirectory+"/", pin, out.Target.Raw[i]) {
			return out, errors.New("目标归档启动树与原决定、接收或加载文件不同")
		}
	}
	for i, pin := range out.Custody.Native {
		if pin.Label != [4]string{intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionOriginLeaf, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupProtectionCleanupReceiptLeaf}[i] || !match(native, pin, nil) {
			return out, errors.New("目标归档缺同一原创建、来源、清理意图或删除确认")
		}
	}
	for _, item := range []struct {
		label string
		pin   intrusionRejoinPin
	}{{strings.TrimSuffix(native, "/"), out.Custody.NativeDirectory}, {definition + intrusionStartupTargetDirectory, out.Custody.TargetDirectory}} {
		actual := index[item.label]
		actual.Label, actual.Size, actual.Modified, actual.Changed = item.pin.Label, 0, 0, 0
		if !item.pin.Exists || actual != item.pin || item.pin.Label != "native/" && item.pin.Label != "target/" {
			return out, errors.New("目标归档原目标或原生记录目录身份不同")
		}
	}
	for i, name := range [4]string{intrusionStartupSteadyLeaf, intrusionStartupSteadyLoadIntentLeaf, intrusionStartupSteadyLoadAckLeaf, intrusionStartupSteadyLoadObservedLeaf} {
		pin := out.Permanent[i]
		if i == 2 && !pin.Exists {
			if index[definition+name].Exists || pin != (intrusionRejoinPin{}) {
				return out, bad
			}
			continue
		}
		if pin.Label != name || !match(definition, pin, nil) {
			return out, errors.New("目标归档缺原永久文件及定义加载证据")
		}
	}
	for _, item := range []struct {
		prefix string
		wanted intrusionRejoinPin
	}{
		{definition + intrusionStartupHandoffDirectory + "/", out.Ledger.CapsulePin},
		{definition + intrusionStartupHandoffDirectory + "/", out.Ledger.IntentPin},
		{definition, out.Ledger.StopPin},
		{definition + intrusionStartupHandoffDirectory + "/", out.Ledger.RestartPin},
		{definition + intrusionStartupHandoffDirectory + "/", out.Ledger.ClaimPin},
	} {
		if !match(item.prefix, item.wanted, nil) {
			return out, errors.New("目标归档原交接账簿身份不完整")
		}
	}
	return out, nil
}

// Call only after fixed full current-health qualification. No process/native
// history is reconstructed or executed from these bytes, and no current-health
// authority is inferred by the readback decoder above.
func intrusionStartupTargetArchiveImage(ctx context.Context, root *os.Root, g intrusionBackendGuard, guard []byte,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords, health intrusionStartupLoadedTargetSteadyHealth,
	witnesses map[string][]byte,
) ([]byte, error) {
	if err := qualifyIntrusionStartupTargetFactoryOriginals(g, guard, ledger, records, health.factory); err != nil {
		return nil, err
	}
	sample := intrusionStartupLoadedTargetHealthSample{View: intrusionStartupLoadedTargetView{Files: health.files, Runtime: intrusionStartupDefinitionView{Kind: "steady"}}, Coverage: health.coverage}
	if err := qualifyIntrusionStartupLoadedTargetHealthSample(g, guard, ledger, records, sample); err != nil {
		return nil, err
	}
	return intrusionStartupTargetArchiveEvidenceImage(ctx, root, g, guard, ledger, records, health.factory, health.files, witnesses)
}

// Immutable evidence assembly only. This grants no current health or native
// authority and is deliberately distinct from the qualified image above.
func intrusionStartupTargetArchiveEvidenceImage(ctx context.Context, root *os.Root, g intrusionBackendGuard, guard []byte,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
	factory intrusionStartupTargetFactoryOriginals, files intrusionStartupLoadedTargetFileState, witnesses map[string][]byte,
) ([]byte, error) {
	startup, err := intrusionStartupArchiveImage(ctx, root, g, guard, witnesses)
	if err != nil {
		return nil, err
	}
	var a intrusionStartupArchive
	if !intrusionStartupRestartCanonical(startup, &a) {
		return nil, errors.New("目标归档无法绑定三个原启动树")
	}
	v := intrusionStartupTargetArchive{Format: 2, Guard: guard, Startup: a, Factory: factory, Ledger: ledger, Target: records,
		Custody: files.Custody, Permanent: [4]intrusionRejoinPin{files.Files, files.Load.pin, files.Load.ack, files.Load.observed}, Witnesses: witnesses}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	_, err = intrusionStartupTargetArchiveDecode(raw)
	return raw, err
}

// The fixed caller's capture rereads original current health AND original
// source trees. Partial/changed existing files stay unknown and untouched.
// Success returns a new evidence type, never permission for legacy closure.
func publishIntrusionStartupTargetArchive(ctx context.Context, root *os.Root, g intrusionBackendGuard,
	capture func(context.Context) ([]byte, error),
) (out intrusionStartupVerifiedTargetArchive, err error) {
	if capture == nil || ctx.Err() != nil {
		return out, errors.Join(errors.New("目标归档缺固定完整读取或已取消"), ctx.Err())
	}
	raw, err := capture(ctx)
	if err != nil {
		return out, err
	}
	out.image, err = intrusionStartupTargetArchiveDecode(raw)
	guard, guardErr := intrusionBackendGuardEncode(g)
	if err != nil || guardErr != nil || !bytes.Equal(out.image.Guard, guard) {
		return out, errors.Join(errors.New("目标归档不属于原任务"), err, guardErr)
	}
	check := func(ctx context.Context) error {
		again, err := capture(ctx)
		if err != nil || !bytes.Equal(raw, again) {
			return errors.Join(errors.New("发布边界当前健康或完整原件已变"), err)
		}
		return ctx.Err()
	}
	name := intrusionBackendOperationName(g) + ".json"
	if err = publishIntrusionStartupArchive(ctx, root, name, raw, check); err != nil {
		return out, err
	}
	saved, pin, err := intrusionRejoinRead(root, name, name, intrusionStartupArchiveBytes)
	if err != nil || !pin.Exists || !bytes.Equal(saved, raw) {
		return out, errors.Join(errors.New("目标归档发布后原件读回失败"), err)
	}
	decoded, err := intrusionStartupTargetArchiveDecode(saved)
	if err != nil || !reflect.DeepEqual(decoded, out.image) {
		return out, errors.Join(errors.New("目标归档读回不是同一完整容器"), err)
	}
	if err = check(ctx); err != nil {
		return out, err
	}
	last, lastPin, err := intrusionRejoinRead(root, name, name, intrusionStartupArchiveBytes)
	if err != nil || lastPin != pin || !bytes.Equal(last, saved) {
		return out, errors.Join(errors.New("目标归档确认期间已发布文件身份改变"), err)
	}
	out.pin = pin
	return out, nil
}
