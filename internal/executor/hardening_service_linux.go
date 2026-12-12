//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"local/panel/internal/core"
)

func parseHardeningServiceStatus(raw, unit string) (core.HardeningServiceStatus, error) {
	var out core.HardeningServiceStatus
	options := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, duplicate := options[key]; !ok || duplicate || len(value) > 4096 || !utf8.ValidString(value) {
			return out, errors.New("无法解析 systemd 服务状态")
		}
		options[key] = value
	}
	out = core.HardeningServiceStatus{
		Name: options["Id"], Description: options["Description"], LoadState: options["LoadState"],
		ActiveState: options["ActiveState"], SubState: options["SubState"], Startup: options["UnitFileState"],
		Invocation: options["InvocationID"], Fragment: options["FragmentPath"], DropInPaths: options["DropInPaths"],
		ServiceUser: options["User"], Result: options["Result"],
	}
	pid, err := strconv.Atoi(options["MainPID"])
	out.MainPID = pid
	if err != nil || out.Name != unit || out.LoadState == "not-found" || out.LoadState == "" || out.ActiveState == "" || pid < 0 {
		return out, errors.New("无法核对所选 systemd 服务")
	}
	return out, nil
}

func (s *Service) readHardeningServiceDetail(ctx context.Context, unit string) (core.HardeningServiceDetail, error) {
	var out core.HardeningServiceDetail
	if !core.ValidHardeningServiceName(unit) {
		return out, errors.New("systemd 服务名称无效")
	}
	read := func() (core.HardeningServiceStatus, error) {
		raw, err := s.Config.RunWait(ctx, 6*time.Second, "/usr/bin/systemctl", "show", "--no-pager", "--all",
			"--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,InvocationID,FragmentPath,DropInPaths,User,Result", "--", unit)
		if err != nil || len(raw) >= 32<<10 {
			return core.HardeningServiceStatus{}, errors.New("无法读取所选 systemd 服务")
		}
		return parseHardeningServiceStatus(raw, unit)
	}
	before, err := read()
	if err != nil {
		return out, err
	}
	out.HardeningServiceStatus = before
	out.JournalState = "unavailable"
	raw, err := s.Config.RunWait(ctx, 7*time.Second, "/usr/bin/journalctl", "--unit="+unit, "--lines=80", "--reverse",
		"--no-pager", "--quiet", "--output=short-iso")
	if err == nil {
		out.JournalState = "ready"
		if len(raw) >= core.HardeningServiceJournalLimit {
			raw = raw[:core.HardeningServiceJournalLimit]
			if last := strings.LastIndexByte(raw, '\n'); last >= 0 {
				raw = raw[:last+1]
			}
			out.JournalTruncated = true
		}
		out.Journal = strings.ToValidUTF8(raw, "?")
	}
	after, err := read()
	if err != nil || before != after {
		return out, errors.New("读取期间服务状态变化，请重新检查")
	}
	out.CheckedAt = time.Now().UTC()
	if !out.ValidFor(unit) {
		return out, errors.New("系统服务详情不完整")
	}
	return out, nil
}

func (s *Service) serveHardeningServiceDetail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	unit := r.PathValue("unit")
	if !core.ValidHardeningServiceName(unit) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "系统服务名称或请求参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 21*time.Second)
	defer cancel()
	result, err := s.readHardeningServiceDetail(ctx, unit)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, result)
}
