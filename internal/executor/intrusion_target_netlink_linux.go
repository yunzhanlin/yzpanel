//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Closed Linux nf_tables protocol: GETGEN, then exactly one generation-bound
// DELTABLE by the original handle. No name, script, caller payload or retry.
// UAPI: linux/netfilter/{nfnetlink,nf_tables}.h (Linux 6.1).
type intrusionNftCAS struct {
	fd        int
	port, seq uint32
	ns        uint64
	tid       int
	retired   bool
}

func intrusionNftMessage(kind, flags uint16, seq, port uint32, family byte, resource uint16, attributes []byte) []byte {
	b := make([]byte, 20+len(attributes))
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	binary.NativeEndian.PutUint32(b[12:], port)
	b[16] = family
	binary.BigEndian.PutUint16(b[18:], resource)
	copy(b[20:], attributes)
	return b
}
func intrusionNftAttr(kind uint16, value []byte) []byte {
	size := 4 + len(value)
	b := make([]byte, (size+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(size))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], value)
	return b
}
func intrusionNftDeleteBatch(generation uint32, handle uint64, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	if generation == 0 || generation == ^uint32(0) || handle == 0 || handle > 1<<53-1 || seq == 0 || seq > ^uint32(0)-2 || port == 0 {
		return nil, nil, errors.New("无效的原代次/表句柄/单次协议身份")
	}
	gen := make([]byte, 4)
	binary.BigEndian.PutUint32(gen, generation)
	h := make([]byte, 8)
	binary.BigEndian.PutUint64(h, handle)
	// NFNL_BATCH_GENID=1, NFTA_TABLE_HANDLE=4; no TABLE_NAME or AF_UNSPEC
	// deletion is ever emitted. Inet family=1, nftables subsystem=10.
	begin := intrusionNftMessage(0x10, unix.NLM_F_REQUEST, seq, port, 0, 10, intrusionNftAttr(1, gen))
	del := intrusionNftMessage(10<<8|2, unix.NLM_F_REQUEST|unix.NLM_F_ACK, seq+1, port, 1, 0, intrusionNftAttr(4, h))
	end := intrusionNftMessage(0x11, unix.NLM_F_REQUEST, seq+2, port, 0, 10, nil)
	b := append(append(append([]byte{}, begin...), del...), end...)
	return b, map[uint32][]byte{seq: begin, seq + 1: del, seq + 2: end}, nil
}
func openIntrusionNftCAS() (*intrusionNftCAS, error) {
	runtime.LockOSThread()
	ok := false
	defer func() {
		if !ok {
			runtime.UnlockOSThread()
		}
	}()
	ns := intrusionTargetNetNS()
	if ns == 0 {
		return nil, errors.New("原生清理命名空间未知")
	}
	fd, e := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if e != nil {
		return nil, e
	}
	closeBad := func(e error) (*intrusionNftCAS, error) { unix.Close(fd); return nil, e }
	if e = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); e != nil {
		return closeBad(e)
	}
	a, e := unix.Getsockname(fd)
	if e != nil {
		return closeBad(e)
	}
	nl, yes := a.(*unix.SockaddrNetlink)
	if !yes || nl.Pid == 0 || nl.Groups != 0 {
		return closeBad(errors.New("未知原生socket身份"))
	}
	var entropy [4]byte
	if _, e = rand.Read(entropy[:]); e != nil {
		return closeBad(e)
	}
	ch := &intrusionNftCAS{fd, nl.Pid, binary.NativeEndian.Uint32(entropy[:])&0x7fffff00 + 1, ns, unix.Gettid(), false}
	ok = true
	return ch, nil
}
func (c *intrusionNftCAS) Close() {
	if c.fd >= 0 {
		unix.Close(c.fd)
		c.fd = -1
		runtime.UnlockOSThread()
	}
}
func (c *intrusionNftCAS) valid(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	var actual unix.Stat_t
	if c.retired || c.fd < 0 || unix.Gettid() != c.tid || intrusionTargetNetNS() != c.ns || unix.Stat("/proc/thread-self/ns/net", &actual) != nil || actual.Ino != c.ns {
		return errors.New("原生socket线程或命名空间改变")
	}
	return nil
}
func (c *intrusionNftCAS) send(ctx context.Context, b []byte) error {
	if e := c.valid(ctx); e != nil {
		return e
	}
	return unix.Sendto(c.fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
func (c *intrusionNftCAS) receive(ctx context.Context) ([][]byte, error) {
	return c.receiveLimited(ctx, 32)
}
func (c *intrusionNftCAS) receiveLimited(ctx context.Context, limit int) ([][]byte, error) {
	for {
		if e := c.valid(ctx); e != nil {
			return nil, e
		}
		p := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
		_, e := unix.Poll(p, 50)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return nil, e
		}
		if p[0].Revents == 0 {
			continue
		}
		if p[0].Revents != unix.POLLIN {
			return nil, fmt.Errorf("原生socket poll异常(flags=%#x)", p[0].Revents)
		}
		b := make([]byte, 64<<10)
		n, _, flags, peer, e := unix.Recvmsg(c.fd, b, nil, unix.MSG_DONTWAIT)
		if e != nil {
			return nil, e
		}
		a, ok := peer.(*unix.SockaddrNetlink)
		if !ok || a.Pid != 0 || a.Groups != 0 || flags != 0 {
			return nil, errors.New("非完整内核单播回执")
		}
		return intrusionNftSplitLimited(b[:n], c.port, limit)
	}
}
func intrusionNftSplit(b []byte, port uint32) ([][]byte, error) {
	return intrusionNftSplitLimited(b, port, 32)
}
func intrusionNftSplitLimited(b []byte, port uint32, limit int) ([][]byte, error) {
	if len(b) == 0 || len(b) > 64<<10 || limit < 1 || limit > intrusionLegacyDuplicateLimit+2 {
		return nil, errors.New("内核回执容量未知")
	}
	out := [][]byte{}
	for len(b) > 0 {
		if len(b) < 16 {
			return nil, errors.New("内核头不完整")
		}
		n := int(binary.NativeEndian.Uint32(b))
		aligned := (n + 3) &^ 3
		if n < 16 || aligned > len(b) || binary.NativeEndian.Uint32(b[12:]) != port || len(out) >= limit {
			return nil, errors.New("内核回执长度、端口或数量未知")
		}
		for _, v := range b[n:aligned] {
			if v != 0 {
				return nil, errors.New("内核回执填充未知")
			}
		}
		out = append(out, bytes.Clone(b[:n]))
		b = b[aligned:]
	}
	return out, nil
}
func intrusionNftGeneration(m []byte, seq uint32) (uint32, error) {
	if len(m) < 20 || binary.NativeEndian.Uint16(m[4:]) != 10<<8|15 || binary.NativeEndian.Uint16(m[6:]) != 0 || binary.NativeEndian.Uint32(m[8:]) != seq || m[16] != 0 || m[17] != 0 {
		return 0, errors.New("内核代次头未知")
	}
	a := m[20:]
	seen := map[uint16]bool{}
	var gen uint32
	for len(a) > 0 {
		if len(a) < 4 {
			return 0, errors.New("内核代次属性不完整")
		}
		n := int(binary.NativeEndian.Uint16(a))
		k := binary.NativeEndian.Uint16(a[2:])
		key := k & 0x3fff
		size := (n + 3) &^ 3
		if n < 4 || size > len(a) || k&0x8000 != 0 || seen[key] {
			return 0, errors.New("内核代次属性重复/未知")
		}
		seen[key] = true
		value := a[4:n]
		switch key {
		case 1:
			if len(value) != 4 {
				return 0, errors.New("代次长度未知")
			}
			gen = binary.BigEndian.Uint32(value)
		case 2:
			if len(value) != 4 {
				return 0, errors.New("代次进程长度未知")
			}
		case 3:
			if len(value) < 1 || len(value) > 16 || value[len(value)-1] != 0 || bytes.Contains(value[:len(value)-1], []byte{0}) {
				return 0, errors.New("代次进程名未知")
			}
		default:
			return 0, errors.New("未知代次属性")
		}
		a = a[size:]
	}
	if len(seen) != 3 || gen == 0 || gen == ^uint32(0) || binary.BigEndian.Uint16(m[18:]) != uint16(gen) {
		return 0, errors.New("代次缺失或边界未知")
	}
	return gen, nil
}
func intrusionNftACK(m []byte, requests map[uint32][]byte) (uint32, error) {
	if len(m) < 36 || binary.NativeEndian.Uint16(m[4:]) != unix.NLMSG_ERROR || binary.NativeEndian.Uint16(m[6:]) & ^uint16(0x100) != 0 {
		return 0, errors.New("未知内核确认格式")
	}
	seq := binary.NativeEndian.Uint32(m[8:])
	request, ok := requests[seq]
	if !ok || !bytes.Equal(m[20:36], request[:16]) {
		return 0, errors.New("内核确认未绑定原请求")
	}
	code := int32(binary.NativeEndian.Uint32(m[16:]))
	if code > 0 || code < -4095 {
		return 0, errors.New("未知内核errno")
	}
	if len(m) > 36 && !bytes.Equal(m[36:], request[16:]) {
		return 0, errors.New("内核错误回显不等于原请求")
	}
	if code != 0 {
		return seq, unix.Errno(-code)
	}
	return seq, nil
}
func (c *intrusionNftCAS) generation(ctx context.Context) (uint32, error) {
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c.seq++
	seq := c.seq
	request := intrusionNftMessage(10<<8|16, unix.NLM_F_REQUEST, seq, c.port, 0, 0, nil)
	if e := c.send(bounded, request); e != nil {
		return 0, e
	}
	messages, e := c.receive(bounded)
	if e != nil {
		return 0, e
	}
	if len(messages) != 1 {
		return 0, errors.New("代次回执数量未知")
	}
	if binary.NativeEndian.Uint16(messages[0][4:]) == unix.NLMSG_ERROR {
		_, e = intrusionNftACK(messages[0], map[uint32][]byte{seq: request})
		if e == nil {
			e = errors.New("代次仅有空ACK")
		}
		return 0, e
	}
	return intrusionNftGeneration(messages[0], seq)
}
func (c *intrusionNftCAS) delete(ctx context.Context, generation uint32, handle uint64) (out uint32, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c.seq++
	seq := c.seq
	c.seq += 2
	b, requests, e := intrusionNftDeleteBatch(generation, handle, seq, c.port)
	if e != nil {
		return 0, e
	}
	if e = c.send(bounded, b); e != nil {
		return 0, e
	}
	// This is a READ barrier, never another DELTABLE. Kernel batch ACKs are
	// delivered after commit/abort. Drain all original ACK/error before NEWGEN.
	c.seq++
	barrier := c.seq
	query := intrusionNftMessage(10<<8|16, unix.NLM_F_REQUEST, barrier, c.port, 0, 0, nil)
	requests[barrier] = query
	if e = c.send(bounded, query); e != nil {
		return 0, e
	}
	acked := false
	for {
		messages, e := c.receive(bounded)
		if e != nil {
			return 0, e
		}
		for j, m := range messages {
			if binary.NativeEndian.Uint16(m[4:]) == unix.NLMSG_ERROR {
				ack, e := intrusionNftACK(m, requests)
				if e != nil {
					return 0, e
				}
				if ack != seq+1 || acked {
					return 0, errors.New("原删除确认重复或未知")
				}
				acked = true
				continue
			}
			gen, e := intrusionNftGeneration(m, barrier)
			if e != nil {
				return 0, e
			}
			if !acked || j != len(messages)-1 || gen != generation+1 {
				return 0, errors.New("原删除提交后完整代次改变或ACK缺失")
			}
			return gen, nil
		}
	}
}
func intrusionNftCASFailure(e error) error {
	return fmt.Errorf("原生清理结果未完整确认；保留原意图且禁止自动重发: %w", e)
}
