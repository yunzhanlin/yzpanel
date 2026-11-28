//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

func intrusionLegacyRemovalSetValid(removals []intrusionLegacyRuleRemoval) bool {
	if len(removals) == 0 || len(removals) > intrusionLegacyDuplicateLimit {
		return false
	}
	dropped, keepers, groups := map[string]bool{}, map[string]string{}, map[string]uint64{}
	for _, r := range removals {
		ip, e := netip.ParseAddr(r.Address)
		if e != nil || ip.String() != r.Address || ip.Is4In6() || ip.Zone() != "" || r.Family != "ip" && r.Family != "ip6" || ip.Is4() != (r.Family == "ip") || r.Handle == 0 || r.Retain == 0 || r.Handle == r.Retain || r.Handle > 1<<53-1 || r.Retain > 1<<53-1 {
			return false
		}
		drop := r.Family + ":" + strconv.FormatUint(r.Handle, 10)
		keep := r.Family + ":" + strconv.FormatUint(r.Retain, 10)
		group := r.Family + ":" + r.Address
		if dropped[drop] || keepers[keep] != "" && keepers[keep] != group || groups[group] != 0 && groups[group] != r.Retain {
			return false
		}
		dropped[drop], keepers[keep], groups[group] = true, group, r.Retain
	}
	for key := range keepers {
		if dropped[key] {
			return false
		}
	}
	return true
}

// Closed Linux 6.1 UAPI: one GENID-bound transaction of DELRULE by handle,
// ONLY filter/f2b-sshd in IPv4/IPv6. No table/chain deletion, flush, shell or
// address replay. This encoder is not a recovery controller or an API.
func intrusionNftLegacyRuleDeleteBatch(generation uint32, removals []intrusionLegacyRuleRemoval, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	if generation == 0 || generation == ^uint32(0) || seq == 0 || seq > ^uint32(0)-uint32(len(removals))-2 || port == 0 || !intrusionLegacyRemovalSetValid(removals) {
		return nil, nil, errors.New("原重复规则代次/保留句柄/单次协议身份不完整")
	}
	refs := make([]intrusionLegacyHandleRef, len(removals))
	for i, r := range removals {
		refs[i] = intrusionLegacyHandleRef{r.Family, r.Handle}
	}
	return intrusionNftLegacyHandleBatch(generation, refs, seq, port)
}

type intrusionLegacyHandleRef struct {
	Family string
	Handle uint64
}

// Shared fixed-chain wire encoder. Both public-to-package typed model
// encoders validate their separate authority before reaching this helper.
func intrusionNftLegacyHandleBatch(generation uint32, refs []intrusionLegacyHandleRef, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	if generation == 0 || generation == ^uint32(0) || seq == 0 || len(refs) == 0 || len(refs) > intrusionLegacyDuplicateLimit || seq > ^uint32(0)-uint32(len(refs))-2 || port == 0 {
		return nil, nil, errors.New("旧规则事务身份或容量不完整")
	}
	seen := map[intrusionLegacyHandleRef]bool{}
	for _, r := range refs {
		if r.Family != "ip" && r.Family != "ip6" || r.Handle == 0 || r.Handle > 1<<53-1 || seen[r] {
			return nil, nil, errors.New("旧规则事务句柄未知或重复")
		}
		seen[r] = true
	}
	gen := make([]byte, 4)
	binary.BigEndian.PutUint32(gen, generation)
	begin := intrusionNftMessage(0x10, unix.NLM_F_REQUEST, seq, port, 0, 10, intrusionNftAttr(1, gen))
	requests := map[uint32][]byte{seq: begin}
	batch := append([]byte{}, begin...)
	for i, r := range refs {
		family := byte(unix.AF_INET)
		if r.Family == "ip6" {
			family = unix.AF_INET6
		}
		handle := make([]byte, 8)
		binary.BigEndian.PutUint64(handle, r.Handle)
		attrs := append(intrusionNftAttr(1, []byte("filter\x00")), intrusionNftAttr(2, []byte("f2b-sshd\x00"))...)
		attrs = append(attrs, intrusionNftAttr(3, handle)...)
		index := seq + uint32(i) + 1
		message := intrusionNftMessage(10<<8|8, unix.NLM_F_REQUEST|unix.NLM_F_ACK, index, port, family, 0, attrs)
		requests[index] = message
		batch = append(batch, message...)
	}
	last := seq + uint32(len(refs)) + 1
	end := intrusionNftMessage(0x11, unix.NLM_F_REQUEST, last, port, 0, 10, nil)
	requests[last] = end
	batch = append(batch, end...)
	if len(batch) > 64<<10 {
		return nil, nil, errors.New("原重复规则单一事务超过固定容量")
	}
	return batch, requests, nil
}

// Lower single-dispatch primitive. A caller must bind an explicit durable
// original-job checkpoint before calling it. Failure retires this socket;
// neither ambiguous ACK nor timeout permits another mutation on the channel.
func (c *intrusionNftCAS) deleteLegacyRules(ctx context.Context, generation uint32, removals []intrusionLegacyRuleRemoval) (uint32, error) {
	return c.deleteLegacyBatch(ctx, generation, len(removals), func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionNftLegacyRuleDeleteBatch(generation, removals, seq, port)
	})
}
func (c *intrusionNftCAS) deleteLegacyBatch(ctx context.Context, generation uint32, count int, encode func(uint32, uint32) ([]byte, map[uint32][]byte, error)) (out uint32, err error) {
	return c.mutateBatch(ctx, generation, count, encode)
}

// Single atomic mutation plus read barrier; original deletion callers retain
// the same ACK, deadline, retirement and no-retry semantics. No encoder is public.
func (c *intrusionNftCAS) mutateBatch(ctx context.Context, generation uint32, count int, encode func(uint32, uint32) ([]byte, map[uint32][]byte, error)) (out uint32, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	bounded, done := context.WithTimeout(ctx, 4*time.Second)
	defer done()
	seq := c.seq + 1
	batch, requests, e := encode(seq, c.port)
	if e != nil {
		return 0, e
	}
	c.seq = seq + uint32(count) + 1
	if e = c.send(bounded, batch); e != nil {
		return 0, e
	}
	// READ barrier only, never a second DELRULE. All original mutation ACKs
	// must be bound and consumed before accepting the committed generation.
	c.seq++
	barrier := c.seq
	query := intrusionNftMessage(10<<8|16, unix.NLM_F_REQUEST, barrier, c.port, 0, 0, nil)
	requests[barrier] = query
	if e = c.send(bounded, query); e != nil {
		return 0, e
	}
	acked := map[uint32]bool{}
	for {
		messages, e := c.receiveLimited(bounded, count+2)
		if e != nil {
			return 0, e
		}
		for j, message := range messages {
			if binary.NativeEndian.Uint16(message[4:]) == unix.NLMSG_ERROR {
				ack, e := intrusionNftACK(message, requests)
				if e != nil {
					return 0, e
				}
				if ack <= seq || ack > seq+uint32(count) || acked[ack] {
					return 0, errors.New("重复规则事务确认重复或不属于原删除项")
				}
				acked[ack] = true
				continue
			}
			gen, e := intrusionNftGeneration(message, barrier)
			if e != nil {
				return 0, e
			}
			if len(acked) != count || j != len(messages)-1 || gen != generation+1 {
				return 0, errors.New("原重复规则提交未完整确认或代次改变")
			}
			return gen, nil
		}
	}
}
