//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type intrusionStartupProtectionTableProof struct {
	Format             int    `json:"format"`
	IntentSHA256       string `json:"intent_sha256"`
	Table              string `json:"table"`
	NetNS              uint64 `json:"netns"`
	Generation         uint32 `json:"generation"`
	Handle             uint64 `json:"handle"`
	RawSHA256          string `json:"raw_sha256"`
	Present            bool   `json:"present"`
	MarkerMatched      bool   `json:"marker_matched"`
	AbsenceConfirmed   bool   `json:"absence_confirmed"`
	MutationAuthorized bool   `json:"mutation_authorized"`
}
type intrusionStartupProtectionOriginSnapshot struct {
	Table       intrusionStartupProtectionTableProof    `json:"table"`
	Shape       intrusionStartupProtectionShapeSnapshot `json:"shape"`
	NativeTable []byte                                  `json:"native_table"`
}

func intrusionStartupProtectionTableDecode(m []byte, p intrusionStartupProtectionModel, intent []byte, generation, seq, port uint32) (uint64, error) {
	if _, e := intrusionStartupProtectionIntentDecode(p, intent); e != nil {
		return 0, e
	}
	if generation == 0 || generation == ^uint32(0) || seq == 0 || port == 0 || len(m) < 20 || len(m) > 24<<10 || int(binary.NativeEndian.Uint32(m)) != len(m) || binary.NativeEndian.Uint16(m[4:]) != 10<<8 || binary.NativeEndian.Uint16(m[6:]) != 0 || binary.NativeEndian.Uint32(m[8:]) != seq || binary.NativeEndian.Uint32(m[12:]) != port || m[16] != 1 || m[17] != 0 || binary.BigEndian.Uint16(m[18:]) != uint16(generation) {
		return 0, errors.New("原创建表回执完整协议身份未知")
	}
	fields, e := intrusionStartupNLAMap(m[20:], 7)
	count := 5
	if pad, ok := fields[5]; ok {
		if pad.Nested || len(pad.Data) != 0 {
			return 0, errors.New("原创建表对齐字段未知")
		}
		count++
	}
	if e != nil || len(fields) != count || !intrusionStartupScalar(fields[1], intrusionStartupZ(p.Table)) || !intrusionStartupScalar(fields[2], intrusionStartupU32(0)) || !intrusionStartupScalar(fields[3], intrusionStartupU32(2)) || !intrusionStartupScalar(fields[6], intrusionStartupProtectionUserdata(intent)) || fields[4].Kind != 4 || fields[4].Nested || len(fields[4].Data) != 8 {
		return 0, errors.New("原创建表标记/标志/范围或字段与原意图不同")
	}
	handle := binary.BigEndian.Uint64(fields[4].Data)
	if handle == 0 || handle > 1<<53-1 {
		return 0, errors.New("原创建表句柄未知")
	}
	return handle, nil
}

// Fixed GETTABLE only; the kernel reply validates opaque userdata, including
// bytes which nft JSON does not display. An ENOENT is bound to THIS exact
// request and bracketed generation; it never means a healthy active guard.
func (c *intrusionNftCAS) readStartupProtectionTable(ctx context.Context, p intrusionStartupProtectionModel, intent []byte, generation uint32) (out intrusionStartupProtectionTableProof, raw []byte, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	if _, e := intrusionStartupProtectionIntentDecode(p, intent); e != nil {
		return out, raw, e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || string(boot) != p.Spec.Boot+"\n" {
		return out, raw, errors.New("原创建表观察跨启动身份")
	}
	if e = c.valid(ctx); e != nil || c.ns != p.Spec.NetNS {
		return out, raw, errors.New("原创建表观察socket范围不同")
	}
	bounded, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	before, e := c.generation(bounded)
	if e != nil || before != generation {
		return out, raw, errors.New("原创建表观察前代次不同")
	}
	c.seq++
	seq := c.seq
	request := intrusionNftMessage(10<<8|1, unix.NLM_F_REQUEST, seq, c.port, 1, 0, intrusionNftAttr(1, intrusionStartupZ(p.Table)))
	if e = c.send(bounded, request); e != nil {
		return out, raw, e
	}
	messages, e := c.receiveLimited(bounded, 2)
	if e != nil {
		return out, raw, e
	}
	for _, m := range messages {
		raw = append(raw, m...)
	}
	if len(messages) != 1 || len(raw) > 24<<10 {
		return out, raw, errors.New("原创建表回执数量或容量未知")
	}
	missing := false
	var handle uint64
	if binary.NativeEndian.Uint16(raw[4:]) == unix.NLMSG_ERROR {
		_, e = intrusionNftACK(raw, map[uint32][]byte{seq: request})
		if !errors.Is(e, unix.ENOENT) {
			return out, raw, errors.New("原创建表查询不是明确ENOENT或完整对象")
		}
		missing = true
	} else {
		handle, e = intrusionStartupProtectionTableDecode(raw, p, intent, generation, seq, c.port)
		if e != nil {
			return out, raw, e
		}
	}
	after, e := c.generation(bounded)
	if e != nil || after != generation {
		return out, raw, errors.New("原创建表观察后代次不同")
	}
	out = intrusionStartupProtectionTableProof{Format: 1, IntentSHA256: core.Hash(string(intent)), Table: p.Table, NetNS: c.ns, Generation: generation, Handle: handle, RawSHA256: core.Hash(string(raw)), Present: !missing, MarkerMatched: !missing, AbsenceConfirmed: missing}
	return out, raw, nil
}

// Reading an existing intent is observation only. No nonce, timestamp,
// commit receipt or mutation is created to turn an unknown result green.
func (c *intrusionNftCAS) observeStartupProtectionOrigin(ctx context.Context, record *os.Root, p intrusionStartupProtectionModel, generation uint32) (out intrusionStartupProtectionOriginSnapshot, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	_, raw, e := readIntrusionStartupProtectionIntent(record, p)
	if e != nil {
		return out, e
	}
	bounded, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	out.Table, out.NativeTable, err = c.readStartupProtectionTable(bounded, p, raw, generation)
	if err != nil {
		return out, err
	}
	if out.Table.Present {
		// nft 1.0.6 JSON omits table comments. The exact opaque marker was
		// independently checked above; never demand or infer it from JSON.
		out.Shape, err = c.readStartupProtectionShape(bounded, p, generation)
		if err != nil {
			return out, err
		}
		if out.Shape.Proof.TableHandle != out.Table.Handle {
			return out, errors.New("原创建表原生与完整可见图像句柄不同")
		}
	}
	_, again, e := readIntrusionStartupProtectionIntent(record, p)
	if e != nil || string(raw) != string(again) {
		return out, errors.New("来源观察期间原意图改变")
	}
	return out, nil
}
