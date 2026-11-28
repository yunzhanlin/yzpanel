//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Closed Linux 6.1 nf_tables UAPI. This encoder only creates its derived inet
// table, one input/-1/accept chain, one immutable original-port set and one
// source/deadline rule per original ticket. It never flushes or replaces any
// table, imports JSON/text, or selects caller-provided native commands.
// Packet timestamps: NFT_META_TIME_NS is host-endian real ns; HTON(size=8)
// MUST precede unsigned memcmp against the exact big-endian original end.
func intrusionStartupU32(n uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, n)
	return b
}
func intrusionStartupZ(s string) []byte { return append([]byte(s), 0) }
func intrusionStartupAttrs(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}
func intrusionStartupExpr(name string, data []byte) []byte {
	return intrusionNftAttr(1|unix.NLA_F_NESTED, intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(name)), intrusionNftAttr(2|unix.NLA_F_NESTED, data)))
}
func intrusionStartupMeta(key uint32) []byte {
	return intrusionStartupExpr("meta", intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupU32(1)), intrusionNftAttr(2, intrusionStartupU32(key))))
}
func intrusionStartupCmp(op uint32, data []byte) []byte {
	return intrusionStartupExpr("cmp", intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupU32(1)), intrusionNftAttr(2, intrusionStartupU32(op)), intrusionNftAttr(3|unix.NLA_F_NESTED, intrusionNftAttr(1, data))))
}
func intrusionStartupPayload(base, offset, length uint32) []byte {
	return intrusionStartupExpr("payload", intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupU32(1)), intrusionNftAttr(2, intrusionStartupU32(base)), intrusionNftAttr(3, intrusionStartupU32(offset)), intrusionNftAttr(4, intrusionStartupU32(length))))
}

func intrusionStartupProtectionRule(row intrusionStartupProtectionRow) []byte {
	ip := netip.MustParseAddr(row.IP)
	family, offset := byte(unix.AF_INET), uint32(12)
	if ip.Is6() {
		family, offset = unix.AF_INET6, 8
	}
	exprs := intrusionStartupAttrs(intrusionStartupMeta(15), intrusionStartupCmp(0, []byte{family}), intrusionStartupMeta(16), intrusionStartupCmp(0, []byte{6}), intrusionStartupPayload(1, offset, uint32(len(ip.AsSlice()))), intrusionStartupCmp(0, ip.AsSlice()), intrusionStartupPayload(2, 2, 2))
	// NFTA_LOOKUP_{SET=1,SREG=2,SET_ID=4}; named and transaction id agree.
	exprs = append(exprs, intrusionStartupExpr("lookup", intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ("ports")), intrusionNftAttr(2, intrusionStartupU32(1)), intrusionNftAttr(4, intrusionStartupU32(1))))...)
	if !row.Permanent {
		end := make([]byte, 8)
		binary.BigEndian.PutUint64(end, row.EndNS)
		exprs = append(exprs, intrusionStartupMeta(30)...)
		exprs = append(exprs, intrusionStartupExpr("byteorder", intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupU32(1)), intrusionNftAttr(2, intrusionStartupU32(1)), intrusionNftAttr(3, intrusionStartupU32(1)), intrusionNftAttr(4, intrusionStartupU32(8)), intrusionNftAttr(5, intrusionStartupU32(8))))...)
		exprs = append(exprs, intrusionStartupCmp(2, end)...)
	}
	exprs = append(exprs, intrusionStartupExpr("counter", nil)...)
	exprs = append(exprs, intrusionStartupExpr("reject", intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupU32(2)), intrusionNftAttr(2, []byte{1})))...)
	return exprs
}

func intrusionNftStartupProtectionBatch(p intrusionStartupProtectionModel, generation, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	if err := validateIntrusionStartupProtectionModel(p); err != nil {
		return nil, nil, err
	}
	count := len(p.Rows) + 4
	if generation == 0 || generation == ^uint32(0) || seq == 0 || seq > ^uint32(0)-uint32(count)-2 || port == 0 {
		return nil, nil, errors.New("临时保护原代次/协议身份无效")
	}
	requests := map[uint32][]byte{}
	batch := []byte{}
	add := func(kind, flags uint16, index uint32, family byte, resource uint16, attrs []byte) {
		m := intrusionNftMessage(kind, flags, index, port, family, resource, attrs)
		requests[index] = m
		batch = append(batch, m...)
	}
	add(0x10, unix.NLM_F_REQUEST, seq, 0, 10, intrusionNftAttr(1, intrusionStartupU32(generation)))
	create := uint16(unix.NLM_F_REQUEST | unix.NLM_F_ACK | unix.NLM_F_CREATE | unix.NLM_F_EXCL)
	table := intrusionNftAttr(1, intrusionStartupZ(p.Table))
	add(10<<8, create, seq+1, 1, 0, table)
	hook := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupU32(1)), intrusionNftAttr(2, intrusionStartupU32(^uint32(0))))
	chain := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(3, intrusionStartupZ("input")), intrusionNftAttr(4|unix.NLA_F_NESTED, hook), intrusionNftAttr(5, intrusionStartupU32(1)), intrusionNftAttr(7, intrusionStartupZ("filter")))
	add(10<<8|3, create, seq+2, 1, 0, chain)
	set := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(2, intrusionStartupZ("ports")), intrusionNftAttr(3, intrusionStartupU32(2)), intrusionNftAttr(4, intrusionStartupU32(13)), intrusionNftAttr(5, intrusionStartupU32(2)), intrusionNftAttr(10, intrusionStartupU32(1)))
	add(10<<8|9, create, seq+3, 1, 0, set)
	elems := []byte{}
	for _, n := range p.Ports {
		data := []byte{byte(n >> 8), byte(n)}
		elems = append(elems, intrusionNftAttr(1|unix.NLA_F_NESTED, intrusionNftAttr(1|unix.NLA_F_NESTED, intrusionNftAttr(1, data)))...)
	}
	elements := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(2, intrusionStartupZ("ports")), intrusionNftAttr(3|unix.NLA_F_NESTED, elems), intrusionNftAttr(4, intrusionStartupU32(1)))
	add(10<<8|12, create, seq+4, 1, 0, elements)
	for i, row := range p.Rows {
		rule := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(2, intrusionStartupZ("input")), intrusionNftAttr(4|unix.NLA_F_NESTED, intrusionStartupProtectionRule(row)))
		add(10<<8|6, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_APPEND, seq+5+uint32(i), 1, 0, rule)
	}
	add(0x11, unix.NLM_F_REQUEST, seq+uint32(count)+1, 0, 10, nil)
	if len(batch) > 1<<20 {
		return nil, nil, errors.New("临时保护单一事务超过固定容量")
	}
	return batch, requests, nil
}

// Lower one-shot protocol only; the upper original-job controller is still
// required before production use. Socket-local buffering covers the EXISTING
// 512-ticket bound without splitting an atomic transaction or changing sysctls.
func (c *intrusionNftCAS) createStartupProtection(ctx context.Context, p intrusionStartupProtectionModel, generation uint32) (uint32, error) {
	return c.createStartupProtectionEncoded(ctx, p, generation, func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionNftStartupProtectionBatch(p, generation, seq, port)
	})
}

func (c *intrusionNftCAS) createStartupProtectionEncoded(ctx context.Context, p intrusionStartupProtectionModel, generation uint32, encode func(uint32, uint32) ([]byte, map[uint32][]byte, error)) (uint32, error) {
	if e := c.valid(ctx); e != nil {
		return 0, e
	}
	if c.ns != p.Spec.NetNS {
		return 0, errors.New("临时保护socket并非原完整范围")
	}
	batch, _, e := encode(1, c.port)
	if e != nil {
		return 0, e
	}
	if len(batch) > 1<<20 {
		return 0, errors.New("临时保护超过原固定容量")
	}
	if e = unix.SetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_SNDBUF, len(batch)+4096); e != nil {
		return 0, e
	}
	size, e := unix.GetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
	if e != nil || size < len(batch)+32 {
		return 0, errors.New("内核socket不足以发送一个完整原子保护事务")
	}
	// Reserve this channel's bounded ACK queue BEFORE sending. Hundreds of
	// individually acknowledged commands are generated before Sendto returns;
	// their skb accounting exceeds only their 36-byte userspace ACK lengths.
	// Force is socket-local, uses the already required CAP_NET_ADMIN, and never
	// modifies net.core rmem_max or any host/sysctl/runtime memory budget.
	minimumACK := (len(p.Rows) + 6) * 4096
	rcv, e := unix.GetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if e != nil {
		return 0, e
	}
	if rcv < minimumACK {
		if e = unix.SetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUF, minimumACK); e != nil {
			return 0, e
		}
		rcv, e = unix.GetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
		if e != nil {
			return 0, e
		}
		if rcv < minimumACK {
			if e = unix.SetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, minimumACK); e != nil {
				return 0, e
			}
			rcv, e = unix.GetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
			if e != nil {
				return 0, e
			}
		}
	}
	if rcv < minimumACK {
		return 0, errors.New("临时保护完整ACK队列空间不足，未发送")
	}
	return c.mutateBatch(ctx, generation, len(p.Rows)+4, encode)
}
