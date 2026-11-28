//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"testing"
)

func TestIntrusionTargetCASClosedWire(t *testing.T) {
	b, req, e := intrusionNftDeleteBatch(0x12345678, 0x112233, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	msgs, e := intrusionNftSplit(b, 200)
	if e != nil || len(msgs) != 3 {
		t.Fatal(e)
	}
	if !bytes.Equal(msgs[0][20:], intrusionNftAttr(1, []byte{0x12, 0x34, 0x56, 0x78})) || !bytes.Equal(msgs[1][20:], intrusionNftAttr(4, []byte{0, 0, 0, 0, 0, 0x11, 0x22, 0x33})) || msgs[1][16] != 1 || binary.BigEndian.Uint16(msgs[0][18:]) != 10 || len(req) != 3 {
		t.Fatal("not exact generation + original handle")
	}
	for _, bad := range []struct {
		gen       uint32
		handle    uint64
		seq, port uint32
	}{{0, 1, 1, 1}, {^uint32(0), 1, 1, 1}, {1, 0, 1, 1}, {1, 1 << 53, 1, 1}, {1, 1, 0, 1}, {1, 1, ^uint32(0), 1}, {1, 1, 1, 0}} {
		if _, _, e := intrusionNftDeleteBatch(bad.gen, bad.handle, bad.seq, bad.port); e == nil {
			t.Fatal("unsafe batch")
		}
	}
}
func TestIntrusionTargetCASStrictGeneration(t *testing.T) {
	gen := []byte{0, 0, 0, 7}
	attrs := append(intrusionNftAttr(1, gen), intrusionNftAttr(2, gen)...)
	attrs = append(attrs, intrusionNftAttr(3, []byte("executor.test\x00"))...)
	raw := intrusionNftMessage(10<<8|15, 0, 10, 20, 0, 7, attrs)
	if v, e := intrusionNftGeneration(raw, 10); e != nil || v != 7 {
		t.Fatal(v, e)
	}
	for _, kind := range []string{"short", "sequence", "type", "flags", "family", "version", "resource", "zero", "unknown", "duplicate", "name", "length"} {
		t.Run(kind, func(t *testing.T) {
			b := bytes.Clone(raw)
			switch kind {
			case "short":
				b = b[:19]
			case "sequence":
				b[8]++
			case "type":
				b[4]++
			case "flags":
				b[6] = 1
			case "family":
				b[16] = 1
			case "version":
				b[17] = 1
			case "resource":
				b[19]++
			case "zero":
				b[27] = 0
			case "unknown":
				b[22] = 4
			case "duplicate":
				b = append(b, intrusionNftAttr(1, gen)...)
			case "name":
				b[len(b)-4] = 0
			case "length":
				b[20] = 3
			}
			if _, e := intrusionNftGeneration(b, 10); e == nil {
				t.Fatal("unknown generation accepted")
			}
		})
	}
}
func intrusionCASACKFixture(seq, port uint32, request []byte, code int32) []byte {
	n := 36
	if code != 0 {
		n += len(request) - 16
	}
	b := make([]byte, n)
	binary.NativeEndian.PutUint32(b, uint32(n))
	binary.NativeEndian.PutUint16(b[4:], unix.NLMSG_ERROR)
	if code == 0 {
		binary.NativeEndian.PutUint16(b[6:], 0x100)
	}
	binary.NativeEndian.PutUint32(b[8:], seq)
	binary.NativeEndian.PutUint32(b[12:], port)
	binary.NativeEndian.PutUint32(b[16:], uint32(code))
	copy(b[20:], request[:16])
	if code != 0 {
		copy(b[36:], request[16:])
	}
	return b
}
func TestIntrusionTargetCASStrictKernelACK(t *testing.T) {
	_, req, e := intrusionNftDeleteBatch(7, 3, 10, 20)
	if e != nil {
		t.Fatal(e)
	}
	r := req[11]
	if seq, e := intrusionNftACK(intrusionCASACKFixture(11, 20, r, 0), req); seq != 11 || e != nil {
		t.Fatal(seq, e)
	}
	for _, code := range []unix.Errno{unix.ERESTART, unix.ENOENT, unix.EPERM, unix.ENOMEM} {
		if _, e := intrusionNftACK(intrusionCASACKFixture(11, 20, r, -int32(code)), req); !errors.Is(e, code) {
			t.Fatal("original errno lost", code, e)
		}
	}
	for _, kind := range []string{"short", "unknown-sequence", "echo", "errno", "flags", "extra"} {
		t.Run(kind, func(t *testing.T) {
			b := intrusionCASACKFixture(11, 20, r, 0)
			switch kind {
			case "short":
				b = b[:35]
			case "unknown-sequence":
				b[8]++
			case "echo":
				b[24]++
			case "errno":
				b[16] = 1
			case "flags":
				b[6] = 2
			case "extra":
				b = append(b, 1)
			}
			if _, e := intrusionNftACK(b, req); e == nil {
				t.Fatal("unknown ACK accepted")
			}
		})
	}
}
func TestIntrusionTargetCASStrictDatagrams(t *testing.T) {
	b := intrusionNftMessage(1, 0, 2, 3, 0, 0, nil)
	if _, e := intrusionNftSplit(b, 3); e != nil {
		t.Fatal(e)
	}
	for _, v := range [][]byte{nil, b[:15], append(bytes.Clone(b), 1), append(bytes.Clone(b), make([]byte, 16)...), bytes.Repeat(b, 33)} {
		if _, e := intrusionNftSplit(v, 3); e == nil {
			t.Fatal("unknown datagram")
		}
	}
	if _, e := intrusionNftSplit(b, 4); e == nil {
		t.Fatal("foreign port")
	}
}

func TestIntrusionTargetCASRetiredChannelRejectsBeforeNative(t *testing.T) {
	c := &intrusionNftCAS{fd: 1, retired: true}
	if err := c.valid(context.Background()); err == nil {
		t.Fatal("retired original socket accepted")
	}
}
