package core

import (
	"encoding/base64"
	"net/http"
	"os"
	"strings"
	"time"
)

const terminalHostRebootPurpose = "host-reboot"
const terminalHostRebootCommand = "exec /usr/bin/systemctl reboot\r"

var terminalHostRebootEncoded = base64.StdEncoding.EncodeToString([]byte(terminalHostRebootCommand))

type terminalGateError struct {
	status  int
	message string
}

func terminalGrantPurpose(purpose string) (string, string, *terminalGateError) {
	if purpose == "" {
		return "", "", nil
	}
	if purpose != terminalHostRebootPurpose {
		return "", "", &terminalGateError{http.StatusBadRequest, "不支持的终端授权用途"}
	}
	host, err := os.Hostname()
	if err != nil || host == "" || len(host) > 255 || strings.ContainsAny(host, "\r\n\x00") {
		return "", "", &terminalGateError{http.StatusServiceUnavailable, "无法核对当前服务器标识"}
	}
	return purpose, host, nil
}

// A purpose-bound token cannot adopt an older general Root session, and a
// general token cannot adopt the one-shot channel. Expired owned tokens may
// still read output or close their channel, but cannot send its command.
func (a *Server) terminalPurposeSessionAllowed(r *http.Request, u identity, elevated bool) bool {
	hash := Hash(strings.TrimSpace(r.Header.Get("X-Terminal-Token")))
	a.terminalMu.Lock()
	defer a.terminalMu.Unlock()
	grant := a.terminalGrants[hash]
	owner, ok := a.terminalSessions[r.PathValue("id")]
	if grant.Purpose == "" && owner.Purpose == "" {
		return true
	}
	return ok && owner.UserID == u.ID && owner.Elevated == elevated &&
		owner.Purpose == terminalHostRebootPurpose && owner.TokenHash == hash
}

func (a *Server) reserveTerminalPurposeSession(r *http.Request, u identity, elevated bool) (terminalGrant, *terminalGateError) {
	hash := Hash(strings.TrimSpace(r.Header.Get("X-Terminal-Token")))
	a.terminalMu.Lock()
	defer a.terminalMu.Unlock()
	grant, ok := a.terminalGrants[hash]
	if !ok || grant.UserID != u.ID || grant.Elevated != elevated || !grant.Expires.After(time.Now()) {
		return terminalGrant{}, &terminalGateError{http.StatusForbidden, "终端独立授权已失效"}
	}
	if grant.Purpose == "" {
		return grant, nil
	}
	if !elevated || grant.Purpose != terminalHostRebootPurpose {
		return terminalGrant{}, &terminalGateError{http.StatusForbidden, "终端授权用途不匹配"}
	}
	if grant.SessionUsed {
		return terminalGrant{}, &terminalGateError{http.StatusConflict, "该重启授权已经尝试创建会话，请重新验证，不得重放"}
	}
	// Reserve before calling the executor: a lost create response must not
	// allocate another Root shell with the same capability.
	grant.SessionUsed = true
	a.terminalGrants[hash] = grant
	return grant, nil
}

// Hold the state lock only through validation, the durable audit, and the
// one-shot reservation. Never hold it over the executor/shutdown RPC.
func (a *Server) reserveHostRebootInput(r *http.Request, u identity, id string, in map[string]any) (string, *terminalGateError) {
	hash := Hash(strings.TrimSpace(r.Header.Get("X-Terminal-Token")))
	a.terminalMu.Lock()
	defer a.terminalMu.Unlock()
	owner, ok := a.terminalSessions[id]
	if !ok || owner.UserID != u.ID {
		return "", &terminalGateError{http.StatusNotFound, "终端会话不存在"}
	}
	if owner.Purpose == "" {
		return "", nil
	}
	if owner.Purpose != terminalHostRebootPurpose || !owner.Elevated || owner.TokenHash != hash {
		return "", &terminalGateError{http.StatusForbidden, "专用重启会话权限不匹配"}
	}
	grant, valid := a.terminalGrants[hash]
	if !valid || grant.UserID != u.ID || grant.Purpose != terminalHostRebootPurpose ||
		!grant.Elevated || !grant.SessionUsed || !grant.Expires.After(time.Now()) || !owner.Expires.After(time.Now()) {
		return "", &terminalGateError{http.StatusForbidden, "专用重启授权已失效，请重新验证"}
	}
	if owner.Closing || owner.CommandAttempted {
		return "", &terminalGateError{http.StatusConflict, "该重启操作已取消或已尝试发送，不得重放"}
	}
	data, isString := in["data"].(string)
	if len(in) != 1 || !isString || data != terminalHostRebootEncoded {
		return "", &terminalGateError{http.StatusForbidden, "专用重启授权不允许其他命令或附加参数"}
	}
	host, err := os.Hostname()
	if err != nil || host != owner.Hostname || host != grant.Hostname {
		return "", &terminalGateError{http.StatusConflict, "服务器标识已变化，未发送重启命令"}
	}
	target := host + ":" + id
	if err := a.Store.Audit(u.Username, "host.reboot.request", target, "requested"); err != nil {
		return "", &terminalGateError{http.StatusServiceUnavailable, "保存重启请求审计失败，未发送命令"}
	}
	owner.CommandAttempted = true
	a.terminalSessions[id] = owner
	return target, nil
}
