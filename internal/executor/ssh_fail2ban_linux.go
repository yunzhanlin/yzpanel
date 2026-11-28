//go:build linux

package executor

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type sshBanWitness struct {
	IP        string `json:"ip"`
	ExpiresAt int64  `json:"expires_at"` // zero is a permanent ban
}

func parseSingleSSHBanWitness(v sshBanWitness) (netip.Addr, error) {
	ip, err := netip.ParseAddr(v.IP)
	if err != nil || ip.Unmap().String() != v.IP || v.ExpiresAt < 0 {
		return netip.Addr{}, errors.New("封禁见证无效")
	}
	return ip, nil
}

var sshBanTimeLine = regexp.MustCompile(`^(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \+ (-?\d+) = (.+)$`)

func parseSSHBans(raw string, location *time.Location) ([]sshBanWitness, error) {
	if len(raw) > 128*1024 {
		return nil, errors.New("Fail2ban 封禁列表超过完整核对范围")
	}
	out := []sshBanWitness{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := sshBanTimeLine.FindStringSubmatch(line)
		if len(fields) != 5 {
			return nil, errors.New("Fail2ban 封禁时间格式无法完整核对")
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil {
			return nil, errors.New("Fail2ban 封禁IP无效")
		}
		name := ip.Unmap().String()
		if seen[name] || len(out) >= 500 {
			return nil, errors.New("Fail2ban 封禁列表重复或超过数量限制")
		}
		seen[name] = true
		start, err := time.ParseInLocation("2006-01-02 15:04:05", fields[2], location)
		if err != nil {
			return nil, errors.New("Fail2ban 封禁起始时间无效")
		}
		duration, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil {
			return nil, errors.New("Fail2ban 封禁时长无效")
		}
		expires := int64(0)
		if duration >= 0 {
			end, err := time.ParseInLocation("2006-01-02 15:04:05", fields[4], location)
			if err != nil || end.Unix()-start.Unix() != duration {
				return nil, errors.New("Fail2ban 封禁到期时间不一致")
			}
			expires = end.Unix()
		}
		out = append(out, sshBanWitness{IP: name, ExpiresAt: expires})
	}
	slices.SortFunc(out, func(a, b sshBanWitness) int { return strings.Compare(a.IP, b.IP) })
	return out, nil
}

func (s *Service) sshBanWitnesses(ctx context.Context) ([]sshBanWitness, error) {
	raw, err := s.Config.Inspect(ctx, "/usr/bin/fail2ban-client", "get", "sshd", "banip", "--with-time")
	if err != nil {
		return nil, errors.New("Fail2ban 现有封禁不可完整读取")
	}
	return parseSSHBans(raw, time.Local)
}

func sshBansPreserved(before, after []sshBanWitness, now int64) bool {
	current := map[string]sshBanWitness{}
	for _, item := range after {
		current[item.IP] = item
	}
	for _, old := range before {
		if old.ExpiresAt > 0 && now > old.ExpiresAt {
			continue
		}
		actual, ok := current[old.IP]
		if !ok {
			return false
		}
		if old.ExpiresAt == 0 && actual.ExpiresAt != 0 || old.ExpiresAt > 0 && actual.ExpiresAt > 0 && actual.ExpiresAt < old.ExpiresAt {
			return false
		}
	}
	return true
}

func (s *Service) verifySSHBans(ctx context.Context, before []sshBanWitness) error {
	for attempt := 0; attempt < 6; attempt++ {
		after, err := s.sshBanWitnesses(ctx)
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		if sshBansPreserved(before, after, now) {
			return nil
		}
		// The CLI reports seconds, not fractional expiry. Let an entry in its
		// final second expire naturally; never re-ban it and extend its lifetime.
		near := false
		for _, item := range before {
			near = near || item.ExpiresAt > 0 && item.ExpiresAt >= now && item.ExpiresAt <= now+1
		}
		if !near {
			return errors.New("Fail2ban 重载后丢失或缩短了尚未到期的封禁")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return errors.New("Fail2ban 现有封禁未通过重载核对")
}

func (s *Service) verifySSHJailPorts(ctx context.Context, ports []int) error {
	out, err := s.Config.Inspect(ctx, "/usr/bin/fail2ban-client", "get", "sshd", "actions")
	if err != nil {
		return errors.New("Fail2ban SSHD 动作不可读取")
	}
	_, names, ok := strings.Cut(out, "following actions:\n")
	actions := strings.Fields(names)
	if !ok || len(actions) < 1 || len(actions) > 20 {
		return errors.New("Fail2ban SSHD 动作不完整")
	}
	for _, action := range actions {
		if !validFail2banJail.MatchString(action) {
			return errors.New("Fail2ban 动作标识无效")
		}
		value, err := s.Config.Inspect(ctx, "/usr/bin/fail2ban-client", "get", "sshd", "action", action, "port")
		if err == nil && intrusionActionCoversPorts(value, ports) {
			return nil
		}
	}
	return errors.New("Fail2ban 运行封禁动作没有覆盖全部 SSH 端口")
}

func rewriteSSHJailPort(raw []byte, old, desired []int) ([]byte, error) {
	if len(raw) > 64*1024 {
		return nil, errors.New("Fail2ban 受管配置过大")
	}
	lines := strings.SplitAfter(string(raw), "\n")
	count := 0
	for i, line := range lines {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(key) != "port" {
			continue
		}
		if strings.TrimSpace(value) != intrusionPortList(old) {
			return nil, errors.New("Fail2ban 受管端口已偏离 SSH 实际端口")
		}
		count++
		lines[i] = "port = " + intrusionPortList(desired) + "\n"
	}
	if count != 1 {
		return nil, errors.New("Fail2ban 受管配置没有唯一端口行")
	}
	return []byte(strings.Join(lines, "")), nil
}
