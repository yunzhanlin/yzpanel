//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var validFail2banJail = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func parseFail2banJails(output string) []string {
	for _, line := range strings.Split(output, "\n") {
		if _, value, ok := strings.Cut(line, "Jail list:"); ok {
			out := []string{}
			for _, name := range strings.Split(value, ",") {
				name = strings.TrimSpace(name)
				if validFail2banJail.MatchString(name) && len(out) < 20 {
					out = append(out, name)
				}
			}
			return out
		}
	}
	return []string{}
}
func parseFail2banJail(name, output string) core.Fail2banJail {
	out := core.Fail2banJail{Name: name, BannedIPs: []string{}}
	for _, line := range strings.Split(output, "\n") {
		if _, value, ok := strings.Cut(line, "Currently banned:"); ok {
			out.CurrentlyBanned, _ = strconv.Atoi(strings.TrimSpace(value))
		}
		if _, value, ok := strings.Cut(line, "Total banned:"); ok {
			out.TotalBanned, _ = strconv.Atoi(strings.TrimSpace(value))
		}
		if _, value, ok := strings.Cut(line, "Banned IP list:"); ok {
			for _, text := range strings.Fields(value) {
				if ip, e := netip.ParseAddr(text); e == nil && len(out.BannedIPs) < 500 {
					out.BannedIPs = append(out.BannedIPs, ip.Unmap().String())
				}
			}
		}
	}
	return out
}

func checkedFail2banJails(output string) ([]string, error) {
	count, foundCount, foundList, rawList := -1, false, false, ""
	for _, line := range strings.Split(output, "\n") {
		if _, value, ok := strings.Cut(line, "Number of jail:"); ok {
			if foundCount {
				return nil, errors.New("Fail2ban Jail 数量无法核验")
			}
			foundCount = true
			var err error
			count, err = strconv.Atoi(strings.TrimSpace(value))
			if err != nil || count < 0 || count > 20 {
				return nil, errors.New("Fail2ban Jail 数量无效或超过读取上限")
			}
		}
		if _, value, ok := strings.Cut(line, "Jail list:"); ok {
			if foundList {
				return nil, errors.New("Fail2ban Jail 列表重复")
			}
			foundList = true
			rawList = strings.TrimSpace(value)
		}
	}
	if rawList != "" {
		for _, name := range strings.Split(rawList, ",") {
			if !validFail2banJail.MatchString(strings.TrimSpace(name)) {
				return nil, errors.New("Fail2ban Jail 列表包含无法核验的名称")
			}
		}
	}
	names := parseFail2banJails(output)
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			return nil, errors.New("Fail2ban Jail 列表重复")
		}
		seen[name] = true
	}
	if !foundCount || !foundList || count != len(names) {
		return nil, errors.New("Fail2ban Jail 列表不完整")
	}
	return names, nil
}

func checkedFail2banJail(name, output string) (core.Fail2banJail, error) {
	out := parseFail2banJail(name, output)
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		for _, field := range []string{"Currently banned:", "Total banned:", "Banned IP list:"} {
			_, value, ok := strings.Cut(line, field)
			if !ok {
				continue
			}
			if seen[field] {
				return out, errors.New("Fail2ban Jail 状态字段重复")
			}
			seen[field] = true
			if field != "Banned IP list:" {
				count, err := strconv.Atoi(strings.TrimSpace(value))
				if err != nil || count < 0 {
					return out, errors.New("Fail2ban Jail 状态计数无效")
				}
			} else {
				ips := strings.Fields(value)
				if len(ips) != len(out.BannedIPs) {
					return out, errors.New("Fail2ban 封禁 IP 列表无效或超过读取上限")
				}
				unique := map[string]bool{}
				for _, ip := range out.BannedIPs {
					if unique[ip] {
						return out, errors.New("Fail2ban 封禁 IP 列表重复")
					}
					unique[ip] = true
				}
			}
		}
	}
	if len(seen) != 3 || out.CurrentlyBanned != len(out.BannedIPs) {
		return out, errors.New("Fail2ban Jail 状态不完整")
	}
	return out, nil
}

func checkedFail2banPolicyNumber(output string, minimum int64) (*int64, error) {
	value, err := strconv.ParseInt(strings.TrimSpace(output), 10, 64)
	// The JSON consumer must be able to represent the value exactly. -1 is
	// Fail2ban's permanent ban, and zero is a real (zero-duration) policy.
	if err != nil || value < minimum || value > 1<<53-1 {
		return nil, errors.New("Fail2ban 策略读数无效")
	}
	return &value, nil
}

func (s *Service) readSSHJailPolicy(ctx context.Context, jail *core.Fail2banJail) {
	// The summary describes sshd, never an unrelated Jail or the editor's
	// unsaved defaults. Failure here does not discard verified ban counts.
	for _, field := range []struct {
		name    string
		minimum int64
		target  **int64
	}{{"maxretry", 1, &jail.MaxRetry}, {"findtime", 1, &jail.FindTimeSeconds}, {"bantime", -1, &jail.BanTimeSeconds}} {
		if ctx.Err() != nil {
			jail.PolicyDetail = "SSH Jail 策略读取不完整，请重试核对"
			return
		}
		// Each Python client startup has its own bounded read budget. Keep
		// the caller's earlier deadline/cancellation, and release each timer
		// before starting the next command.
		command, cancel := context.WithTimeout(ctx, 5*time.Second)
		output, err := s.Config.Run(command, "fail2ban-client", "get", "sshd", field.name)
		cancel()
		if err == nil {
			*field.target, err = checkedFail2banPolicyNumber(output, field.minimum)
		}
		if err != nil {
			jail.PolicyDetail = "SSH Jail 策略读取不完整，请重试核对"
		}
	}
}

func (s *Service) fail2banStatus(r *http.Request) core.Fail2banStatus {
	out := core.Fail2banStatus{Jails: []core.Fail2banJail{}}
	if _, e := exec.LookPath("fail2ban-client"); e != nil {
		out.Detail = "Fail2ban 未安装"
		return out
	}
	out.Installed = true
	status, e := s.Config.Run(r.Context(), "systemctl", "is-active", "fail2ban")
	if e != nil || strings.TrimSpace(status) != "active" {
		out.Detail = "Fail2ban 服务未运行"
		return out
	}
	out.Active = true
	output, e := s.Config.Run(r.Context(), "fail2ban-client", "status")
	if e != nil {
		out.Detail = "Fail2ban 状态不可读取"
		return out
	}
	names, err := checkedFail2banJails(output)
	if err != nil {
		out.Detail = err.Error()
		return out
	}
	for _, name := range names {
		status, err := s.Config.Run(r.Context(), "fail2ban-client", "status", name)
		if err == nil {
			var jail core.Fail2banJail
			jail, err = checkedFail2banJail(name, status)
			if err == nil {
				if name == "sshd" {
					s.readSSHJailPolicy(r.Context(), &jail)
				}
				out.Jails = append(out.Jails, jail)
			}
		}
		if err != nil {
			// A running daemon does not prove every Jail could be read. Never
			// turn an observation timeout into a healthy empty inventory.
			out.Detail = "Fail2ban Jail 状态读取不完整，请重试核对"
		}
	}
	return out
}
func (s *Service) fail2banRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/security/fail2ban", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, s.fail2banStatus(r)) })
	m.HandleFunc("POST /v1/security/fail2ban/unban", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Jail string `json:"jail"`
			IP   string `json:"ip"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || !validFail2banJail.MatchString(input.Jail) {
			respond(w, 400, map[string]string{"error": "无效解封请求"})
			return
		}
		ip, e := netip.ParseAddr(input.IP)
		if e != nil {
			respond(w, 400, map[string]string{"error": "无效 IP 地址"})
			return
		}
		input.IP = ip.Unmap().String()
		// Every jail can share the native policy; preserve the original
		// intrusion transaction before any status probe or manual unban.
		intrusionLock, lockErr := s.intrusionMutationLockContext(r.Context())
		if lockErr != nil {
			respond(w, 409, map[string]string{"error": "防入侵原事务正在处理，未解封"})
			return
		}
		defer intrusionLock.Close()
		if err := s.intrusionJournalRequireClosed(); err != nil {
			respond(w, 409, map[string]string{"error": "防入侵原事务尚未闭合，未解封"})
			return
		}
		status := s.fail2banStatus(r)
		if !status.Active {
			respond(w, 409, map[string]string{"error": "Fail2ban 未运行"})
			return
		}
		found := false
		for _, jail := range status.Jails {
			if jail.Name != input.Jail {
				continue
			}
			for _, banned := range jail.BannedIPs {
				if banned == input.IP {
					found = true
					break
				}
			}
		}
		if !found {
			respond(w, 404, map[string]string{"error": "该 IP 不在当前封禁列表中"})
			return
		}
		tx, e := s.lockSecurityRecovery(true)
		if e != nil {
			respond(w, 409, map[string]string{"error": "安全配置正在处理，暂不能解封"})
			return
		}
		defer tx.close()
		if e = tx.admission(); e != nil {
			respond(w, 409, map[string]string{"error": "安全配置或SSH变更等待确认，暂不能解封"})
			return
		}
		if err := s.intrusionJournalRequireLock(intrusionLock); err != nil {
			respond(w, 409, map[string]string{"error": "防入侵命名锁改变，未解封"})
			return
		}
		if err := s.intrusionJournalRequireClosed(); err != nil {
			respond(w, 409, map[string]string{"error": "防入侵原事务状态改变，未解封"})
			return
		}
		if _, e = s.Config.Run(r.Context(), "fail2ban-client", "set", input.Jail, "unbanip", input.IP); e != nil {
			respond(w, 409, map[string]string{"error": "Fail2ban 解封失败"})
			return
		}
		respond(w, 200, map[string]any{"jail": input.Jail, "ip": input.IP, "unbanned": true})
	})
}
