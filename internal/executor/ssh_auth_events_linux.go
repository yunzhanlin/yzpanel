//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

var sshAuthJournalLine = regexp.MustCompile(`^(Accepted|Failed) (publickey|password|keyboard-interactive(?:/pam)?|hostbased|gssapi-with-mic) for (?:invalid user )?[^\s]+ from ([0-9A-Fa-f:.]+) port ([0-9]{1,5}) ssh2(?::| |$)`)

func sshAuthJournalExecutable(path string) bool {
	switch path {
	case "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth":
		return true
	}
	return false
}

func parseSSHAuthEvents(raw []byte, from, to time.Time) (core.SSHAuthEvents, error) {
	report := core.SSHAuthEvents{From: from, To: to, Events: []core.SSHAuthEvent{}}
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(make([]byte, 4096), 64<<10)
	scanned := 0
	for lines.Scan() {
		scanned++
		if scanned > core.SSHAuthJournalLimit {
			report.Truncated = true
			break
		}
		var line struct {
			Unit       string `json:"_SYSTEMD_UNIT"`
			Executable string `json:"_EXE"`
			Message    string `json:"MESSAGE"`
			Realtime   string `json:"__REALTIME_TIMESTAMP"`
		}
		if err := json.Unmarshal(lines.Bytes(), &line); err != nil {
			return core.SSHAuthEvents{}, err
		}
		if (line.Unit != "ssh.service" && line.Unit != "sshd.service") || !sshAuthJournalExecutable(line.Executable) {
			continue
		}
		match := sshAuthJournalLine.FindStringSubmatch(line.Message)
		if match == nil {
			continue
		}
		ip, addressErr := netip.ParseAddr(match[3])
		port, portErr := strconv.ParseUint(match[4], 10, 16)
		micros, timeErr := strconv.ParseInt(line.Realtime, 10, 64)
		at := time.UnixMicro(micros).UTC()
		if addressErr != nil || portErr != nil || port == 0 || timeErr != nil || at.Before(from) || at.After(to) {
			continue
		}
		result := "failed"
		if match[1] == "Accepted" {
			result = "success"
		}
		report.Events = append(report.Events, core.SSHAuthEvent{Time: at, IP: ip.Unmap().String(), Method: match[2], Result: result})
	}
	if err := lines.Err(); err != nil {
		return core.SSHAuthEvents{}, err
	}
	return report, nil
}

func readSSHAuthEvents(ctx context.Context) (core.SSHAuthEvents, error) {
	to := time.Now().UTC().Truncate(time.Microsecond)
	from := to.Add(-24 * time.Hour)
	journalTime := func(t time.Time) string {
		return fmt.Sprintf("@%d.%06d", t.Unix(), t.Nanosecond()/1000)
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/journalctl", "--no-pager", "--quiet", "--reverse",
		"--output=json", "--output-fields=__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,_EXE,MESSAGE",
		"--lines="+strconv.Itoa(core.SSHAuthJournalLimit+1), "--since="+journalTime(from), "--until="+journalTime(to),
		"_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service",
		"_EXE=/usr/sbin/sshd", "_EXE=/usr/lib/openssh/sshd-session", "_EXE=/usr/lib/openssh/sshd-auth")
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	out, stderr := &boundedBuffer{max: 512 << 10}, &boundedBuffer{max: 4096}
	command.Stdout, command.Stderr = out, stderr
	if err := command.Run(); err != nil || out.truncated {
		return core.SSHAuthEvents{}, errors.New("无法完整读取 SSH 认证日志")
	}
	return parseSSHAuthEvents(out.Bytes(), from, to)
}

func sshAuthEventsRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawQuery != "" {
		respond(w, http.StatusBadRequest, map[string]string{"error": "SSH 登录日志查询参数无效"})
		return
	}
	report, err := readSSHAuthEvents(r.Context())
	if err != nil {
		respond(w, http.StatusServiceUnavailable, map[string]string{"error": "无法读取 SSH 登录日志"})
		return
	}
	respond(w, http.StatusOK, report)
}
