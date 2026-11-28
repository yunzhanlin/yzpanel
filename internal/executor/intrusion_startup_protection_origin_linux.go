//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionStartupProtectionIntentLeaf = "startup-protection-create.intent.json"
const intrusionStartupProtectionOriginLeaf = "startup-protection-origin.json"

// This immutable intent binds an object to an original operation. It is NOT
// a dispatch lease. A future upper controller must separately hold the live
// authenticated guard/EX/armed recovery and complete original kernel CAS.
type intrusionStartupProtectionCreateIntent struct {
	Format           int    `json:"format"`
	Operation        string `json:"operation"`
	ID               string `json:"id"`
	Attempt          string `json:"attempt"`
	Control          string `json:"control"`
	GuardSHA256      string `json:"guard_sha256"`
	ModuleSHA256     string `json:"module_sha256"`
	ModelSHA256      string `json:"model_sha256"`
	Boot             string `json:"boot"`
	NetNS            uint64 `json:"netns"`
	BeforeGeneration uint32 `json:"before_generation"`
	Nonce            string `json:"nonce"`
	At               string `json:"at"`
}

func intrusionStartupProtectionIntent(p intrusionStartupProtectionModel, generation uint32, nonce, at string) (intrusionStartupProtectionCreateIntent, error) {
	var out intrusionStartupProtectionCreateIntent
	if e := validateIntrusionStartupProtectionModel(p); e != nil {
		return out, e
	}
	g, e := intrusionBackendGuardDecode(p.Guard)
	if e != nil {
		return out, e
	}
	if generation == 0 || generation >= ^uint32(0)-1 || !core.ValidID(nonce) || !hardeningCanonicalTime(at) || at < g.StartedAt {
		return out, errors.New("临时保护原代次/随机来源/意图时间无效")
	}
	model, _ := json.Marshal(p)
	return intrusionStartupProtectionCreateIntent{1, "create-original-startup-protection", p.Spec.ID, p.Spec.Attempt, p.Spec.Control, p.Spec.GuardSHA256, p.ModuleSHA256, core.Hash(string(model)), p.Spec.Boot, p.Spec.NetNS, generation, nonce, at}, nil
}

func intrusionStartupProtectionIntentDecode(p intrusionStartupProtectionModel, raw []byte) (out intrusionStartupProtectionCreateIntent, err error) {
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &out) != nil || !intrusionReceiptExactKeys(raw, "format", "operation", "id", "attempt", "control", "guard_sha256", "module_sha256", "model_sha256", "boot", "netns", "before_generation", "nonce", "at") {
		return out, errors.New("临时保护原创建意图缺失或字段未知")
	}
	expected, e := intrusionStartupProtectionIntent(p, out.BeforeGeneration, out.Nonce, out.At)
	canonical, ce := intrusionBackendGuardEncode(out)
	if e != nil || ce != nil || out != expected || !bytes.Equal(canonical, raw) {
		return out, errors.New("临时保护原创建意图不是完整规范来源")
	}
	return out, nil
}

func intrusionStartupProtectionMarker(raw []byte) string {
	return "panel-startup-v1:" + core.Hash(string(raw))
}
func intrusionStartupProtectionUserdata(raw []byte) []byte {
	// libnftnl 1.2.4's packed type:u8/length:u8/NUL string comment TLV;
	// kernel 6.1 NFTA_TABLE_USERDATA is exactly this opaque byte sequence.
	value := intrusionStartupZ(intrusionStartupProtectionMarker(raw))
	return append([]byte{0, byte(len(value))}, value...)
}

func readIntrusionStartupProtectionIntent(root *os.Root, p intrusionStartupProtectionModel) (intrusionStartupProtectionCreateIntent, []byte, error) {
	var out intrusionStartupProtectionCreateIntent
	st, e := root.Stat(".")
	if e != nil || !hardeningJournalDirectoryInfo(st) {
		return out, nil, errors.New("原创建记录目录非可信私有目录")
	}
	raw, pin, e := intrusionRejoinRead(root, intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionIntentLeaf, 8192)
	if e != nil || !pin.Exists {
		return out, nil, errors.New("缺原创建意图，不按同名表接管")
	}
	out, e = intrusionStartupProtectionIntentDecode(p, raw)
	return out, raw, e
}

func prepareIntrusionStartupProtectionIntent(root *os.Root, p intrusionStartupProtectionModel, generation uint32) ([]byte, error) {
	st, e := root.Stat(".")
	if e != nil || !hardeningJournalDirectoryInfo(st) {
		return nil, errors.New("原创建意图目录非可信私有目录")
	}
	i, e := intrusionStartupProtectionIntent(p, generation, core.ID(), core.Now())
	if e != nil {
		return nil, e
	}
	raw, e := intrusionBackendGuardEncode(i)
	if e != nil {
		return nil, e
	}
	// Exclusive publication may leave a partial record after process death.
	// That existing record blocks a second prepare; it is never overwritten.
	if e = intrusionBackendExclusiveWrite(root, intrusionStartupProtectionIntentLeaf, raw); e != nil {
		return nil, e
	}
	_, actual, e := readIntrusionStartupProtectionIntent(root, p)
	if e != nil || !bytes.Equal(raw, actual) {
		return nil, errors.New("原创建意图保存后身份改变")
	}
	return raw, nil
}

func intrusionNftStartupProtectionOriginBatch(p intrusionStartupProtectionModel, raw []byte, generation, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	i, e := intrusionStartupProtectionIntentDecode(p, raw)
	if e != nil || i.BeforeGeneration != generation {
		return nil, nil, errors.New("来源事务与原意图代次不同")
	}
	_, requests, e := intrusionNftStartupProtectionBatch(p, generation, seq, port)
	if e != nil {
		return nil, nil, e
	}
	table := requests[seq+1]
	attrs := intrusionStartupAttrs(table[20:], intrusionNftAttr(6, intrusionStartupProtectionUserdata(raw)))
	requests[seq+1] = intrusionNftMessage(10<<8, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, seq+1, port, 1, 0, attrs)
	var batch []byte
	for n := seq; n <= seq+uint32(len(p.Rows))+5; n++ {
		batch = append(batch, requests[n]...)
	}
	if len(batch) > 1<<20 {
		return nil, nil, errors.New("来源保护事务超过原固定容量")
	}
	return batch, requests, nil
}

func (c *intrusionNftCAS) createStartupProtectionOrigin(ctx context.Context, p intrusionStartupProtectionModel, raw []byte) (uint32, error) {
	i, e := intrusionStartupProtectionIntentDecode(p, raw)
	if e != nil {
		return 0, e
	}
	return c.createStartupProtectionEncoded(ctx, p, i.BeforeGeneration, func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionNftStartupProtectionOriginBatch(p, raw, i.BeforeGeneration, seq, port)
	})
}

type intrusionStartupProtectionOriginReceipt struct {
	Format             int    `json:"format"`
	CreateIntentSHA256 string `json:"create_intent_sha256"`
	TableHandle        uint64 `json:"table_handle"`
	Generation         uint32 `json:"generation"`
	TableRawSHA256     string `json:"table_raw_sha256"`
	TargetShapeSHA256  string `json:"target_shape_sha256"`
	At                 string `json:"at"`
}

func validateIntrusionStartupProtectionOriginSnapshot(p intrusionStartupProtectionModel, raw []byte, s intrusionStartupProtectionOriginSnapshot) error {
	i, e := intrusionStartupProtectionIntentDecode(p, raw)
	if e != nil {
		return e
	}
	t := s.Table
	if t.Format != 1 || !t.Present || !t.MarkerMatched || t.AbsenceConfirmed || t.MutationAuthorized || t.Table != p.Table || t.NetNS != i.NetNS || t.Generation == 0 || t.Generation == ^uint32(0) || t.IntentSHA256 != core.Hash(string(raw)) || len(s.NativeTable) < 20 || t.RawSHA256 != core.Hash(string(s.NativeTable)) || s.Shape.Proof.Generation != t.Generation || s.Shape.Proof.NetNS != t.NetNS || s.Shape.Proof.ModelSHA256 != i.ModelSHA256 || s.Shape.Proof.TableHandle != t.Handle || s.Shape.Proof.Rules.RawSHA256 != core.Hash(string(s.Shape.NativeRules)) {
		return errors.New("来源图像原字节/作用域/代次绑定不完整")
	}
	h, e := intrusionStartupProtectionTableDecode(s.NativeTable, p, raw, t.Generation, binary.NativeEndian.Uint32(s.NativeTable[8:]), binary.NativeEndian.Uint32(s.NativeTable[12:]))
	if e != nil || h != t.Handle {
		return errors.New("来源图像缺完整原生表元数据")
	}
	proof, _, _, e := inspectIntrusionStartupProtectionShape(p, s.Shape.Full, s.Shape.Directory, s.Shape.Proof.Rules)
	if e != nil || !reflect.DeepEqual(proof, s.Shape.Proof) {
		return errors.New("来源图像缺同原完整可见目标和精确规则回执")
	}
	return nil
}

// Publish only after the caller has the complete original atomic-create ACK
// and its immediate readback. Unknown ACK does not manufacture this receipt.
func recordIntrusionStartupProtectionOrigin(root *os.Root, p intrusionStartupProtectionModel, raw []byte, ackGeneration uint32, s intrusionStartupProtectionOriginSnapshot) error {
	i, actual, e := readIntrusionStartupProtectionIntent(root, p)
	if e != nil || !bytes.Equal(actual, raw) || ackGeneration != i.BeforeGeneration+1 || !s.Table.Present || !s.Table.MarkerMatched || s.Table.Generation != ackGeneration || s.Table.IntentSHA256 != core.Hash(string(raw)) || s.Shape.Proof.TableHandle != s.Table.Handle || !s.Shape.Proof.CurrentShapeVerified {
		return errors.New("原创建完整确认或同代次来源图像缺失")
	}
	if e = validateIntrusionStartupProtectionOriginSnapshot(p, raw, s); e != nil {
		return e
	}
	r := intrusionStartupProtectionOriginReceipt{1, core.Hash(string(raw)), s.Table.Handle, ackGeneration, s.Table.RawSHA256, s.Shape.Proof.TargetShapeSHA256, core.Now()}
	b, e := intrusionBackendGuardEncode(r)
	if e != nil {
		return e
	}
	return intrusionBackendExclusiveWrite(root, intrusionStartupProtectionOriginLeaf, b)
}

func verifyIntrusionStartupProtectionOriginReceipt(root *os.Root, p intrusionStartupProtectionModel, raw []byte, s intrusionStartupProtectionOriginSnapshot) (bool, error) {
	i, actual, e := readIntrusionStartupProtectionIntent(root, p)
	if e != nil || !bytes.Equal(actual, raw) {
		return false, errors.New("原来源意图改变")
	}
	if e = validateIntrusionStartupProtectionOriginSnapshot(p, raw, s); e != nil {
		return false, e
	}
	f, e := hardeningReadBackupLimit(root, intrusionStartupProtectionOriginLeaf, filepath.Join(root.Name(), intrusionStartupProtectionOriginLeaf), true, 8192)
	if e != nil {
		return false, e
	}
	if !f.existed {
		return false, nil
	}
	var r intrusionStartupProtectionOriginReceipt
	canonical := []byte(nil)
	if decodeIntrusionV2JSON(f.data, &r) == nil {
		canonical, _ = intrusionBackendGuardEncode(r)
	}
	if f.mode != 0600 || !bytes.Equal(canonical, f.data) || !intrusionReceiptExactKeys(f.data, "format", "create_intent_sha256", "table_handle", "generation", "table_raw_sha256", "target_shape_sha256", "at") || r.Format != 1 || r.CreateIntentSHA256 != core.Hash(string(raw)) || r.TableHandle == 0 || r.TableHandle > 1<<53-1 || r.Generation != i.BeforeGeneration+1 || !intrusionBackendDigestValid(r.TableRawSHA256) || !intrusionBackendDigestValid(r.TargetShapeSHA256) || !hardeningCanonicalTime(r.At) || r.At < i.At {
		return false, errors.New("原来源确认回执无效，未覆盖或补造")
	}
	if !s.Table.Present || !s.Table.MarkerMatched || s.Table.Handle != r.TableHandle || s.Shape.Proof.TargetShapeSHA256 != r.TargetShapeSHA256 {
		return false, errors.New("当前同名对象与原确认来源不同")
	}
	return true, nil
}
