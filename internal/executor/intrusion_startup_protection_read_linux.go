//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type intrusionStartupNLA struct {
	Kind   uint16
	Nested bool
	Data   []byte
}

// Only the known zero alignment attribute may repeat. Unknown flags, partial
// lengths/padding, aliases and duplicate semantic attributes never disappear.
func intrusionStartupNLAList(b []byte, pad uint16) ([]intrusionStartupNLA, error) {
	out := []intrusionStartupNLA{}
	padding := 0
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("原生属性头不完整")
		}
		n := int(binary.NativeEndian.Uint16(b))
		k := binary.NativeEndian.Uint16(b[2:])
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(b) || k&^(uint16(unix.NLA_F_NESTED)|0x3fff) != 0 {
			return nil, errors.New("原生属性长度或标志未知")
		}
		for _, x := range b[n:aligned] {
			if x != 0 {
				return nil, errors.New("原生属性填充非零")
			}
		}
		kind := k & 0x3fff
		data := bytes.Clone(b[4:n])
		nested := k&unix.NLA_F_NESTED != 0
		if kind == 0 {
			return nil, errors.New("原生属性零别名")
		}
		if pad != 0 && kind == pad {
			padding++
			if len(data) != 0 || nested || padding > 2 {
				return nil, errors.New("原生64位对齐未知")
			}
		} else {
			out = append(out, intrusionStartupNLA{kind, nested, data})
		}
		if len(out) > 32 {
			return nil, errors.New("原生属性超过闭合容量")
		}
		b = b[aligned:]
	}
	return out, nil
}
func intrusionStartupNLAMap(b []byte, pad uint16) (map[uint16]intrusionStartupNLA, error) {
	list, e := intrusionStartupNLAList(b, pad)
	if e != nil {
		return nil, e
	}
	out := map[uint16]intrusionStartupNLA{}
	for _, a := range list {
		if _, ok := out[a.Kind]; ok {
			return nil, errors.New("原生属性重复")
		}
		out[a.Kind] = a
	}
	return out, nil
}
func intrusionStartupScalar(a intrusionStartupNLA, want []byte) bool {
	return a.Kind != 0 && !a.Nested && bytes.Equal(a.Data, want)
}

func intrusionStartupCanonicalAttrs(actual, expected []byte) ([]byte, error) {
	a, e := intrusionStartupNLAMap(actual, 0)
	if e != nil {
		return nil, e
	}
	w, e := intrusionStartupNLAMap(expected, 0)
	if e != nil {
		return nil, e
	}
	if len(a) != len(w) {
		return nil, errors.New("原生表达式字段缺失或附加")
	}
	keys := make([]int, 0, len(w))
	for k := range w {
		keys = append(keys, int(k))
	}
	sort.Ints(keys)
	var out []byte
	for _, number := range keys {
		k := uint16(number)
		x, ok := a[k]
		y := w[k]
		if !ok {
			return nil, errors.New("原生表达式字段不是原键")
		}
		data := x.Data
		if y.Nested {
			data, e = intrusionStartupCanonicalAttrs(x.Data, y.Data)
			if e != nil {
				return nil, e
			}
		} else if x.Nested || !bytes.Equal(x.Data, y.Data) {
			return nil, errors.New("原生表达式实际值与完整原值不同")
		}
		out = append(out, intrusionNftAttr(k, data)...)
	}
	return out, nil
}

func intrusionStartupExactExpressions(actual []byte, row intrusionStartupProtectionRow) (uint64, uint64, error) {
	a, e := intrusionStartupNLAList(actual, 0)
	if e != nil {
		return 0, 0, e
	}
	w, e := intrusionStartupNLAList(intrusionStartupProtectionRule(row), 0)
	if e != nil || len(a) != len(w) {
		return 0, 0, errors.New("临时保护表达式数量不同")
	}
	var packets, octets uint64
	for i, x := range a {
		if x.Kind != 1 {
			return 0, 0, errors.New("原生表达式列表别名")
		}
		got, e := intrusionStartupNLAMap(x.Data, 0)
		if e != nil || len(got) != 2 {
			return 0, 0, errors.New("原生表达式不是完整name/data")
		}
		want, e := intrusionStartupNLAMap(w[i].Data, 0)
		if e != nil {
			return 0, 0, e
		}
		if !intrusionStartupScalar(got[1], want[1].Data) || got[2].Kind != 2 {
			return 0, 0, errors.New("原生表达式顺序或名称改变")
		}
		name := string(want[1].Data)
		switch name {
		case "counter\x00":
			fields, e := intrusionStartupNLAMap(got[2].Data, 3)
			if e != nil || len(fields) != 2 || fields[1].Nested || fields[2].Nested || len(fields[1].Data) != 8 || len(fields[2].Data) != 8 {
				return 0, 0, errors.New("原生计数器不是完整64位值")
			}
			octets = binary.BigEndian.Uint64(fields[1].Data)
			packets = binary.BigEndian.Uint64(fields[2].Data)
		case "lookup\x00":
			// Transaction SET_ID is not retained. Kernel 6.1 emits FLAGS=0 instead.
			expected := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ("ports")), intrusionNftAttr(2, intrusionStartupU32(1)), intrusionNftAttr(5, intrusionStartupU32(0)))
			if _, e = intrusionStartupCanonicalAttrs(got[2].Data, expected); e != nil {
				return 0, 0, e
			}
		default:
			if _, e = intrusionStartupCanonicalAttrs(got[2].Data, want[2].Data); e != nil {
				return 0, 0, e
			}
		}
	}
	return packets, octets, nil
}

type intrusionStartupNativeRule struct {
	IP        string `json:"ip"`
	Handle    uint64 `json:"handle"`
	Previous  uint64 `json:"previous"`
	EndNS     uint64 `json:"end_ns"`
	Permanent bool   `json:"permanent"`
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
}
type intrusionStartupNativeRulesProof struct {
	Format                  int                          `json:"format"`
	Scope                   string                       `json:"scope"`
	Table                   string                       `json:"table"`
	NetNS                   uint64                       `json:"netns"`
	Generation              uint32                       `json:"generation"`
	ModelSHA256             string                       `json:"model_sha256"`
	ShapeSHA256             string                       `json:"shape_sha256"`
	RawSHA256               string                       `json:"raw_sha256"`
	Rows                    []intrusionStartupNativeRule `json:"rows"`
	WholeProtectionVerified bool                         `json:"whole_protection_verified"`
	MutationAuthorized      bool                         `json:"mutation_authorized"`
}

func intrusionStartupNativeRuleDecode(m []byte, p intrusionStartupProtectionModel, index int, previous uint64, generation, seq, port uint32) (out intrusionStartupNativeRule, err error) {
	if generation == 0 || generation == ^uint32(0) || seq == 0 || port == 0 || index < 0 || index >= len(p.Rows) || len(m) < 20 || int(binary.NativeEndian.Uint32(m)) != len(m) || binary.NativeEndian.Uint16(m[4:]) != 10<<8|6 || binary.NativeEndian.Uint16(m[6:]) != unix.NLM_F_MULTI|unix.NLM_F_APPEND || binary.NativeEndian.Uint32(m[8:]) != seq || binary.NativeEndian.Uint32(m[12:]) != port || m[16] != 1 || m[17] != 0 || binary.BigEndian.Uint16(m[18:]) != uint16(generation) {
		return out, errors.New("原生临时规则完整头/顺序/代次未知")
	}
	fields, e := intrusionStartupNLAMap(m[20:], 8)
	wantCount := 4
	if previous > 0 {
		wantCount++
	}
	if e != nil || len(fields) != wantCount || !intrusionStartupScalar(fields[1], intrusionStartupZ(p.Table)) || !intrusionStartupScalar(fields[2], intrusionStartupZ("input")) || fields[3].Nested || len(fields[3].Data) != 8 || fields[4].Kind != 4 {
		return out, errors.New("原生临时规则身份/句柄/字段未知")
	}
	handle := binary.BigEndian.Uint64(fields[3].Data)
	if handle == 0 || handle > 1<<53-1 || handle == previous {
		return out, errors.New("原生临时规则句柄无效")
	}
	if previous > 0 {
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, previous)
		if !intrusionStartupScalar(fields[6], b) {
			return out, errors.New("原生临时规则前件位置不同")
		}
	}
	packets, octets, e := intrusionStartupExactExpressions(fields[4].Data, p.Rows[index])
	if e != nil {
		return out, e
	}
	row := p.Rows[index]
	return intrusionStartupNativeRule{row.IP, handle, previous, row.EndNS, row.Permanent, packets, octets}, nil
}

// Fixed GETRULE-only observation. Exact binary expressions retain sub-second
// deadlines lost by nft 1.0.6's date JSON formatter. All chains in this derived
// table are included: do not filter away an extra rule on another chain.
// This proves RULES ONLY, never table/chain/set ownership, health or permission
// to delete. A later combined guard must separately verify those and full CAS.
func (c *intrusionNftCAS) readStartupProtectionRules(ctx context.Context, p intrusionStartupProtectionModel, generation uint32) (proof intrusionStartupNativeRulesProof, raw []byte, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	if e := validateIntrusionStartupProtectionModel(p); e != nil {
		return proof, raw, e
	}
	if e := c.valid(ctx); e != nil || c.ns != p.Spec.NetNS {
		return proof, raw, errors.New("原生临时规则读取命名空间不同")
	}
	bounded, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	before, e := c.generation(bounded)
	if e != nil || before != generation {
		return proof, raw, errors.New("原生临时规则读取前代次不同")
	}
	c.seq++
	seq := c.seq
	request := intrusionNftMessage(10<<8|7, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, seq, c.port, 1, 0, intrusionNftAttr(1, intrusionStartupZ(p.Table)))
	if e = c.send(bounded, request); e != nil {
		return proof, raw, e
	}
	rows := make([]intrusionStartupNativeRule, 0, len(p.Rows))
	handles := map[uint64]bool{}
	var previous uint64
	finished := false
	for !finished {
		messages, e := c.receiveLimited(bounded, len(p.Rows)+2)
		if e != nil {
			return proof, raw, e
		}
		for i, m := range messages {
			if len(raw)+len(m) > 2<<20 {
				return proof, raw, errors.New("原生临时规则完整读取超限")
			}
			raw = append(raw, m...)
			if binary.NativeEndian.Uint32(m[8:]) != seq {
				return proof, raw, errors.New("原生临时规则读取序号不同")
			}
			kind := binary.NativeEndian.Uint16(m[4:])
			if kind == unix.NLMSG_DONE {
				if e = intrusionStartupRuleDumpDone(m, seq, c.port, len(p.Rows), len(rows), i == len(messages)-1); e != nil {
					return proof, raw, e
				}
				finished = true
				break
			}
			if kind == unix.NLMSG_ERROR {
				_, e = intrusionNftACK(m, map[uint32][]byte{seq: request})
				if e == nil {
					e = errors.New("原生规则查询只有裸ACK")
				}
				return proof, raw, e
			}
			row, e := intrusionStartupNativeRuleDecode(m, p, len(rows), previous, generation, seq, c.port)
			if e != nil {
				return proof, raw, e
			}
			if handles[row.Handle] {
				return proof, raw, errors.New("原生临时规则句柄重复")
			}
			handles[row.Handle] = true
			previous = row.Handle
			rows = append(rows, row)
		}
	}
	after, e := c.generation(bounded)
	if e != nil || after != generation {
		return proof, raw, errors.New("原生临时规则完整读取后代次不同")
	}
	model, _ := json.Marshal(p)
	shapeRows := append([]intrusionStartupNativeRule{}, rows...)
	for i := range shapeRows {
		shapeRows[i].Packets = 0
		shapeRows[i].Bytes = 0
	}
	shape, _ := json.Marshal(shapeRows)
	return intrusionStartupNativeRulesProof{Format: 1, Scope: "exact-rule-expressions-only", Table: p.Table, NetNS: c.ns, Generation: generation, ModelSHA256: core.Hash(string(model)), ShapeSHA256: core.Hash(string(shape)), RawSHA256: core.Hash(string(raw)), Rows: rows}, raw, nil
}

func intrusionStartupRuleDumpDone(m []byte, seq, port uint32, want, got int, last bool) error {
	if seq == 0 || port == 0 || want < 0 || want > 512 || got != want || !last || len(m) != 20 || binary.NativeEndian.Uint32(m) != 20 || binary.NativeEndian.Uint16(m[4:]) != unix.NLMSG_DONE || binary.NativeEndian.Uint16(m[6:]) != unix.NLM_F_MULTI || binary.NativeEndian.Uint32(m[8:]) != seq || binary.NativeEndian.Uint32(m[12:]) != port || binary.NativeEndian.Uint32(m[16:]) != 0 {
		return errors.New("原生临时规则dump未完整正常结束")
	}
	return nil
}
