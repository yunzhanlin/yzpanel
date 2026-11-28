//go:build linux

package executor

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Server-local display labels are opaque observations. They are not UTC or
// timestamps from which a migration may create, extend or restore a ticket.
// In particular DST can make a displayed end precede a displayed start.
type intrusionLiveBan struct {
	Address    netip.Addr
	StartLabel string
	Duration   int64
	EndLabel   string
}

type intrusionLiveBanWire struct {
	Format       int      `json:"format"`
	PID          string   `json:"pid"`
	ProcessStart string   `json:"process_start"`
	Version      string   `json:"version"`
	Bans         []string `json:"bans"`
}

func intrusionLiveBansDecode(raw []byte, pid, start string) ([]intrusionLiveBan, error) {
	var frame intrusionLiveBanWire
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) {
		return nil, errors.New("原封禁观察的进程身份无效")
	}
	if len(raw) == 0 || len(raw) > 96<<10 || decodeIntrusionV2JSON(raw, &frame) != nil || frame.Format != 1 || frame.PID != pid || frame.ProcessStart != start || frame.Version != "1.0.2" && frame.Version != "1.1.0" || frame.Bans == nil || len(frame.Bans) > 512 {
		return nil, errors.New("当前封禁计时不是原进程的完整有界观察")
	}
	seen := map[netip.Addr]bool{}
	out := make([]intrusionLiveBan, 0, len(frame.Bans))
	for _, line := range frame.Bans {
		if len(line) > 300 || strings.ContainsAny(line, "\r\n\x00") {
			return nil, errors.New("当前封禁计时行不完整或超限")
		}
		address, label, ok := strings.Cut(line, " \t")
		ip, err := netip.ParseAddr(address)
		if !ok || err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != address || seen[ip] {
			return nil, errors.New("当前封禁计时地址未知、重复或不规范")
		}
		startLabel, rest, ok := strings.Cut(label, " + ")
		durationLabel, endLabel, endOK := strings.Cut(rest, " = ")
		duration, err := strconv.ParseInt(durationLabel, 10, 54)
		if !ok || !endOK || err != nil || strconv.FormatInt(duration, 10) != durationLabel || duration == 0 || duration < -1 || duration > 1<<53-1 {
			return nil, errors.New("当前封禁时长不是明确的原始整数观察")
		}
		for _, label := range []string{startLabel, endLabel} {
			value, err := time.Parse("2006-01-02 15:04:05", label)
			if err != nil || value.Year() < 1 || value.Format("2006-01-02 15:04:05") != label {
				return nil, errors.New("当前封禁的服务端时间标签无法完整核对")
			}
		}
		if duration == -1 && endLabel != "9999-12-31 23:59:59" {
			return nil, errors.New("永久封禁缺少原服务端的明确结束标签")
		}
		seen[ip] = true
		out = append(out, intrusionLiveBan{Address: ip, StartLabel: startLabel, Duration: duration, EndLabel: endLabel})
	}
	slices.SortFunc(out, func(a, b intrusionLiveBan) int { return a.Address.Compare(b.Address) })
	return out, nil
}

// Separate finite read capacity for live labels. The ordinary 32KiB batch and
// its command whitelist do not grow. There is no fallback, SET, banip or retry.
func (s *Service) readIntrusionLiveBans(ctx context.Context, pid, start string) ([]intrusionLiveBan, error) {
	if ctx.Err() != nil {
		return nil, errors.New("当前封禁计时读取已取消；未执行探测")
	}
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) || s.Config.Inspect == nil {
		return nil, errors.New("当前封禁观察缺少完整原进程身份或只读执行器")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := s.Config.Inspect(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, pid, "ban-timing")
	if err != nil || ctx.Err() != nil {
		return nil, errors.New("当前封禁计时读取未完成；未重试、重建或延长封禁")
	}
	return intrusionLiveBansDecode([]byte(raw), pid, start)
}
