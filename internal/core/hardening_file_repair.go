package core

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

type HardeningFileRule struct {
	Name string
	Max  uint16
}

func HardeningFileRules() []HardeningFileRule {
	return []HardeningFileRule{
		{Name: "passwd", Max: 0644}, {Name: "group", Max: 0644},
		{Name: "shadow", Max: 0640}, {Name: "gshadow", Max: 0640},
		{Name: "sudoers", Max: 0440}, {Name: "crontab", Max: 0644},
		{Name: "sysctl.conf", Max: 0644},
	}
}

func HardeningFileModeLimit(name string) (uint16, bool) {
	for _, item := range HardeningFileRules() {
		if item.Name == name {
			return item.Max, true
		}
	}
	return 0, false
}

type HardeningFileRepairRequest struct {
	Expected string `json:"expected"`
}

func (req HardeningFileRepairRequest) Valid() bool {
	return lowerHex(req.Expected, 64)
}

type HardeningFileRepairReceipt struct {
	File   string `json:"file"`
	Before uint16 `json:"before"`
	After  uint16 `json:"after"`
}

func (out HardeningFileRepairReceipt) ValidFor(file string) bool {
	limit, exists := HardeningFileModeLimit(file)
	return exists && out.File == file && out.Before <= 07777 && out.Before&0400 != 0 &&
		out.After == out.Before&limit && out.After != out.Before
}

func (a *Server) repairHardeningFile(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "修复系统文件权限仅限完整主机管理员")
		return
	}
	file := r.PathValue("file")
	if _, ok := HardeningFileModeLimit(file); !ok || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "未知的受管系统文件")
		return
	}
	var in HardeningFileRepairRequest
	if !decode(w, r, &in) {
		return
	}
	if !in.Valid() {
		fail(w, http.StatusBadRequest, "请先重新核对文件权限")
		return
	}
	const audit = "system-hardening.file-mode"
	if err := a.Store.Audit(u.Username, audit+".requested", "/etc/"+file, in.Expected); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法写入文件权限操作记录")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 14*time.Second)
	defer cancel()
	var out HardeningFileRepairReceipt
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodPost, "/v1/software/system-hardening/critical-files/"+file+"/repair", in, &out) != nil ||
		!out.ValidFor(file) {
		fail(w, http.StatusConflict, "未确认文件权限修复，请重新核对当前权限")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "文件权限操作身份已变化")
		return
	}
	if err := a.Store.Audit(u.Username, audit+".repaired", "/etc/"+file, fmt.Sprintf("%04o → %04o", out.Before, out.After)); err != nil {
		fail(w, http.StatusServiceUnavailable, "已核对修复结果，审计记录写入失败")
		return
	}
	send(w, http.StatusOK, out)
}
