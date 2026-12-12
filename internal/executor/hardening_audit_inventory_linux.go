//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"errors"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// AUDIT_GET is the read-only Linux audit status request. This socket never
// subscribes to events, registers a daemon or sends a rule or control payload.
const hardeningAuditGet = 1000

type hardeningAuditStatus struct {
	enabled, pid, rateLimit, backlogLimit, lost, backlog uint32
}

func readHardeningAuditStatus(ctx context.Context) (hardeningAuditStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_AUDIT)
	if err != nil {
		return hardeningAuditStatus{}, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return hardeningAuditStatus{}, err
	}
	local, err := unix.Getsockname(fd)
	addr, bound := local.(*unix.SockaddrNetlink)
	if err != nil || !bound || addr.Pid == 0 || addr.Groups != 0 {
		return hardeningAuditStatus{}, errors.New("无法核对本机审计套接字")
	}
	const sequence = 1
	var query [unix.NLMSG_HDRLEN]byte
	binary.NativeEndian.PutUint32(query[:], uint32(len(query)))
	binary.NativeEndian.PutUint16(query[4:], hardeningAuditGet)
	binary.NativeEndian.PutUint16(query[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(query[8:], sequence)
	binary.NativeEndian.PutUint32(query[12:], addr.Pid)
	if err := unix.Sendto(fd, query[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return hardeningAuditStatus{}, err
	}
	var buffer [512]byte
	for ctx.Err() == nil {
		n, _, flags, peer, err := unix.Recvmsg(fd, buffer[:], nil, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			_, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 25)
			if err != nil && !errors.Is(err, unix.EINTR) {
				return hardeningAuditStatus{}, err
			}
			continue
		}
		if err != nil {
			return hardeningAuditStatus{}, err
		}
		sender, ok := peer.(*unix.SockaddrNetlink)
		if !ok || sender.Pid != 0 || sender.Groups != 0 || flags&unix.MSG_TRUNC != 0 {
			return hardeningAuditStatus{}, errors.New("内核审计回执来历或长度无法核对")
		}
		return parseHardeningAuditStatus(buffer[:n], sequence, addr.Pid)
	}
	return hardeningAuditStatus{}, ctx.Err()
}

func parseHardeningAuditStatus(raw []byte, sequence, port uint32) (hardeningAuditStatus, error) {
	var status hardeningAuditStatus
	get := binary.NativeEndian
	if len(raw) < unix.NLMSG_HDRLEN || int(get.Uint32(raw)) != len(raw) ||
		get.Uint32(raw[8:]) != sequence {
		return status, errors.New("内核审计回执身份无效")
	}
	payload := raw[unix.NLMSG_HDRLEN:]
	sender := get.Uint32(raw[12:])
	if get.Uint16(raw[4:]) == unix.NLMSG_ERROR && len(payload) >= 4 && (sender == 0 || sender == port) {
		code := int32(get.Uint32(payload))
		if code < 0 {
			return status, unix.Errno(-int64(code))
		}
	}
	if sender != 0 || get.Uint16(raw[4:]) != hardeningAuditGet || len(payload) < 32 || len(payload)%4 != 0 || get.Uint32(payload[4:]) > 2 {
		return status, errors.New("内核审计状态结构无效")
	}
	return hardeningAuditStatus{
		enabled: get.Uint32(payload[4:]), pid: get.Uint32(payload[12:]), rateLimit: get.Uint32(payload[16:]),
		backlogLimit: get.Uint32(payload[20:]), lost: get.Uint32(payload[24:]), backlog: get.Uint32(payload[28:]),
	}, nil
}

func hardeningAuditInventory(ctx context.Context, inventory *taskInventory) error {
	status, err := readHardeningAuditStatus(ctx)
	if err != nil {
		return errors.New("当前执行器无法核对 Linux 内核审计状态")
	}
	mode := []string{"已停用", "已启用", "已启用并锁定"}[status.enabled]
	inventory.add(map[string]string{"metric": "内核审计", "value": mode})
	pid := "未注册"
	if status.pid != 0 {
		pid = strconv.FormatUint(uint64(status.pid), 10)
	}
	inventory.add(map[string]string{"metric": "审计接收进程 PID", "value": pid})
	rate := "不限制"
	if status.rateLimit != 0 {
		rate = strconv.FormatUint(uint64(status.rateLimit), 10) + " 条/秒"
	}
	inventory.add(map[string]string{"metric": "审计速率上限", "value": rate})
	for _, metric := range []struct {
		name  string
		count uint32
	}{
		{"当前队列积压", status.backlog},
		{"队列容量", status.backlogLimit},
		{"内核报告丢失", status.lost},
	} {
		inventory.add(map[string]string{"metric": metric.name, "value": strconv.FormatUint(uint64(metric.count), 10)})
	}
	return nil
}
