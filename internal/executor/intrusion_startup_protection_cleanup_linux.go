//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupProtectionCleanupIntentLeaf = "startup-protection-cleanup.intent.json"
const intrusionStartupProtectionCleanupReceiptLeaf = "startup-protection-cleanup.receipt.json"

// The real upper original-job controller must provide its authenticated live
// or independently fenced/drained recovery boundary. Records never provide
// this authority. Only an explicitly declared format-2 startup observer can
// supply the native recovery boundary; old observers retain their profile.
type intrusionStartupProtectionCleanupBoundary interface{ Check(context.Context) error }

type intrusionStartupProtectionCleanupIntent struct {
	Format             int    `json:"format"`
	Operation          string `json:"operation"`
	ID                 string `json:"id"`
	Attempt            string `json:"attempt"`
	Control            string `json:"control"`
	CreateIntentSHA256 string `json:"create_intent_sha256"`
	ModelSHA256        string `json:"model_sha256"`
	Boot               string `json:"boot"`
	NetNS              uint64 `json:"netns"`
	Table              string `json:"table"`
	TableHandle        uint64 `json:"table_handle"`
	Generation         uint32 `json:"generation"`
	TargetShapeSHA256  string `json:"target_shape_sha256"`
	TableRawSHA256     string `json:"table_raw_sha256"`
	At                 string `json:"at"`
}
type intrusionStartupProtectionCleanupReceipt struct {
	Format              int    `json:"format"`
	CleanupIntentSHA256 string `json:"cleanup_intent_sha256"`
	State               string `json:"state"`
	Generation          uint32 `json:"generation"`
	AbsenceRawSHA256    string `json:"absence_raw_sha256"`
	At                  string `json:"at"`
}

func intrusionStartupProtectionCleanupInventory(root *os.Root) error {
	st, e := root.Stat(".")
	if e != nil || !hardeningJournalDirectoryInfo(st) {
		return errors.New("原保护清理目录不是私有可信目录")
	}
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	items, e := f.ReadDir(5)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(items) > 4 {
		return errors.New("原保护清理记录超过固定范围")
	}
	for _, item := range items {
		switch item.Name() {
		case intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionOriginLeaf, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupProtectionCleanupReceiptLeaf:
		default:
			return errors.New("原保护清理目录有未知记录，未忽略")
		}
	}
	return nil
}

func deriveIntrusionStartupProtectionCleanupIntent(p intrusionStartupProtectionModel, origin []byte, s intrusionStartupProtectionOriginSnapshot, at string) (out intrusionStartupProtectionCleanupIntent, err error) {
	i, e := intrusionStartupProtectionIntentDecode(p, origin)
	if e != nil {
		return out, e
	}
	if e = validateIntrusionStartupProtectionOriginSnapshot(p, origin, s); e != nil {
		return out, e
	}
	// This exact-generation branch accepts ONLY the original single-create
	// generation. Later legitimate/concurrent kernel changes require their own
	// complete native recovery admission; a JSON remainder hash is insufficient.
	if s.Table.Generation != i.BeforeGeneration+1 || s.Table.Generation >= ^uint32(0)-1 || !hardeningCanonicalTime(at) || at < i.At {
		return out, errors.New("原保护清理不是原单次创建窗口或时间未知")
	}
	return intrusionStartupProtectionCleanupIntent{1, "delete-original-startup-protection-by-handle", i.ID, i.Attempt, i.Control, core.Hash(string(origin)), i.ModelSHA256, i.Boot, i.NetNS, p.Table, s.Table.Handle, s.Table.Generation, s.Shape.Proof.TargetShapeSHA256, s.Table.RawSHA256, at}, nil
}

func decodeIntrusionStartupProtectionCleanupIntent(p intrusionStartupProtectionModel, origin, raw []byte) (out intrusionStartupProtectionCleanupIntent, err error) {
	i, e := intrusionStartupProtectionIntentDecode(p, origin)
	if e != nil {
		return out, e
	}
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &out) != nil || !intrusionReceiptExactKeys(raw, "format", "operation", "id", "attempt", "control", "create_intent_sha256", "model_sha256", "boot", "netns", "table", "table_handle", "generation", "target_shape_sha256", "table_raw_sha256", "at") {
		return out, errors.New("原保护清理意图缺失或字段未知")
	}
	canonical, e := intrusionBackendGuardEncode(out)
	if e != nil || !bytes.Equal(canonical, raw) || out.Format != 1 || out.Operation != "delete-original-startup-protection-by-handle" || out.ID != i.ID || out.Attempt != i.Attempt || out.Control != i.Control || out.CreateIntentSHA256 != core.Hash(string(origin)) || out.ModelSHA256 != i.ModelSHA256 || out.Boot != i.Boot || out.NetNS != i.NetNS || out.Table != p.Table || out.TableHandle == 0 || out.TableHandle > 1<<53-1 || out.Generation != i.BeforeGeneration+1 || out.Generation >= ^uint32(0)-1 || !intrusionBackendDigestValid(out.TargetShapeSHA256) || !intrusionBackendDigestValid(out.TableRawSHA256) || !hardeningCanonicalTime(out.At) || out.At < i.At {
		return out, errors.New("原保护清理意图身份/原始单次窗口或规范内容不同")
	}
	return out, nil
}

func readIntrusionStartupProtectionCleanupIntent(root *os.Root, p intrusionStartupProtectionModel) (out intrusionStartupProtectionCleanupIntent, raw, origin []byte, pin intrusionRejoinPin, err error) {
	if err = intrusionStartupProtectionCleanupInventory(root); err != nil {
		return
	}
	_, origin, err = readIntrusionStartupProtectionIntent(root, p)
	if err != nil {
		return
	}
	raw, pin, err = intrusionRejoinRead(root, intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupProtectionCleanupIntentLeaf, 8192)
	if err != nil || !pin.Exists {
		err = errors.New("缺原保护清理意图，未补造或按表名接管")
		return
	}
	out, err = decodeIntrusionStartupProtectionCleanupIntent(p, origin, raw)
	return
}

// Durable at-most-once boundary BEFORE the native request. Existing complete,
// empty, partial, dangling or damaged intent is UNKNOWN, never permission to
// send again. The returned intent has no authority outside this invocation.
func (c *intrusionNftCAS) beginStartupProtectionCleanup(ctx context.Context, root *os.Root, p intrusionStartupProtectionModel, b intrusionStartupProtectionCleanupBoundary) (out intrusionStartupProtectionCleanupIntent, raw []byte, pin intrusionRejoinPin, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	if b == nil {
		return out, nil, pin, errors.New("原保护清理缺独立的原任务边界")
	}
	if err = b.Check(ctx); err != nil {
		return
	}
	if err = intrusionStartupProtectionCleanupInventory(root); err != nil {
		return
	}
	for _, leaf := range []string{intrusionStartupProtectionCleanupIntentLeaf, intrusionStartupProtectionCleanupReceiptLeaf} {
		if _, e := root.Lstat(leaf); !errors.Is(e, os.ErrNotExist) {
			return out, nil, pin, errors.New("原保护清理已存在意图或结果，仅可观察未重发")
		}
	}
	i, origin, e := readIntrusionStartupProtectionIntent(root, p)
	if e != nil {
		return out, nil, pin, e
	}
	g, e := c.generation(ctx)
	if e != nil || g != i.BeforeGeneration+1 {
		return out, nil, pin, errors.New("保护清理前完整内核代次已离开原创建窗口")
	}
	s, e := c.observeStartupProtectionOrigin(ctx, root, p, g)
	if e != nil {
		return out, nil, pin, e
	}
	if _, e = verifyIntrusionStartupProtectionOriginReceipt(root, p, origin, s); e != nil {
		return out, nil, pin, e
	}
	out, e = deriveIntrusionStartupProtectionCleanupIntent(p, origin, s, core.Now())
	if e != nil {
		return out, nil, pin, e
	}
	if err = b.Check(ctx); err != nil {
		return
	}
	raw, e = intrusionBackendGuardEncode(out)
	if e != nil {
		return out, nil, pin, e
	}
	if err = intrusionBackendExclusiveWrite(root, intrusionStartupProtectionCleanupIntentLeaf, raw); err != nil {
		return
	}
	if err = b.Check(ctx); err != nil {
		return
	}
	again, actual, actualOrigin, got, e := readIntrusionStartupProtectionCleanupIntent(root, p)
	if e != nil || again != out || !bytes.Equal(actual, raw) || !bytes.Equal(actualOrigin, origin) {
		return out, raw, pin, errors.New("原保护清理意图发布后完整来源改变")
	}
	pin = got
	return
}

func (c *intrusionNftCAS) deleteStartupProtectionOriginal(ctx context.Context, root *os.Root, p intrusionStartupProtectionModel, b intrusionStartupProtectionCleanupBoundary) (out intrusionStartupProtectionCleanupReceipt, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	bounded, done := context.WithTimeout(ctx, 20*time.Second)
	defer done()
	i, raw, pin, e := c.beginStartupProtectionCleanup(bounded, root, p, b)
	if e != nil {
		return out, e
	}
	if e = b.Check(bounded); e != nil {
		return out, e
	}
	_, actual, _, again, e := readIntrusionStartupProtectionCleanupIntent(root, p)
	if e != nil || again != pin || !bytes.Equal(actual, raw) {
		return out, errors.New("派发前原清理意图身份改变，未发送")
	}
	g, e := c.delete(bounded, i.Generation, i.TableHandle)
	if e != nil {
		return out, e
	}
	_, _, origin, _, e := readIntrusionStartupProtectionCleanupIntent(root, p)
	if e != nil {
		return out, e
	}
	proof, _, e := c.readStartupProtectionTable(bounded, p, origin, g)
	if e != nil || proof.Present || !proof.AbsenceConfirmed || g != i.Generation+1 {
		return out, errors.New("原保护删除未获得同代次明确缺失，未记成功")
	}
	if e = b.Check(bounded); e != nil {
		return out, e
	}
	_, actual, _, again, e = readIntrusionStartupProtectionCleanupIntent(root, p)
	if e != nil || again != pin || !bytes.Equal(actual, raw) {
		return out, errors.New("原保护删除后原意图改变，未补写成功")
	}
	out = intrusionStartupProtectionCleanupReceipt{1, core.Hash(string(raw)), "delete_acknowledged_absent", g, proof.RawSHA256, core.Now()}
	receipt, e := intrusionBackendGuardEncode(out)
	if e != nil {
		return out, e
	}
	if _, e = decodeIntrusionStartupProtectionCleanupReceipt(receipt, i, core.Hash(string(raw))); e != nil {
		return out, errors.Join(errors.New("原保护删除已发生但新确认时间/内容无效，未写入回执"), e)
	}
	if e = intrusionBackendExclusiveWrite(root, intrusionStartupProtectionCleanupReceiptLeaf, receipt); e != nil {
		return out, e
	}
	return out, nil
}
