package core

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type HardeningFileProtectionRequest struct {
	Expected string `json:"expected"`
}

type HardeningFileProtectionReceipt struct {
	File      string `json:"file"`
	Protected bool   `json:"protected"`
}

type HardeningProtectionTarget struct {
	ID, Relative string
	Max          uint16
	Directory    bool
}

const HardeningCronDirectory = "cron.d"
const HardeningCronIDPrefix = "cron.d-"
const HardeningUserCronDirectory = "user-cron-directory"
const HardeningUserCronParent = "/var/spool/cron"
const HardeningLocalServiceDirectory = "systemd/system"
const HardeningLocalServiceIDPrefix = "local-unit-"
const HardeningLocalDropinDirectoryPrefix = "local-dropin-directory-"
const HardeningLocalDropinFilePrefix = "local-dropin-file-"

func (target HardeningProtectionTarget) BaseDirectory() string {
	if target.ID == HardeningUserCronDirectory {
		return HardeningUserCronParent
	}
	return "/etc"
}

func (target HardeningProtectionTarget) Path() string {
	return target.BaseDirectory() + "/" + target.Relative
}

var hardeningCronFileName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
var hardeningLocalDropinName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}[.]conf$`)

var hardeningLocalServiceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,98}[.]service$`)

func HardeningFixedProtectionTargets() []HardeningProtectionTarget {
	return []HardeningProtectionTarget{
		{ID: "environment", Relative: "environment", Max: 0644},
		{ID: "profile", Relative: "profile", Max: 0644},
		{ID: "rc.local", Relative: "rc.local", Max: 0755},
		{ID: "ssh-config", Relative: "ssh/sshd_config", Max: 0644},
		{ID: HardeningCronDirectory, Relative: HardeningCronDirectory, Max: 0755, Directory: true},
		{ID: HardeningUserCronDirectory, Relative: "crontabs", Max: 01730, Directory: true},
	}
}

func FindHardeningProtectionTarget(id string) (HardeningProtectionTarget, bool) {
	if max, ok := HardeningFileModeLimit(id); ok {
		return HardeningProtectionTarget{ID: id, Relative: id, Max: max}, true
	}
	for _, target := range HardeningFixedProtectionTargets() {
		if target.ID == id {
			return target, true
		}
	}
	if leaf, ok := strings.CutPrefix(id, HardeningCronIDPrefix); ok && hardeningCronFileName.MatchString(leaf) {
		return HardeningProtectionTarget{ID: id, Relative: HardeningCronDirectory + "/" + leaf, Max: 0644}, true
	}
	if unit, ok := strings.CutPrefix(id, HardeningLocalServiceIDPrefix); ok && validLocalProtectionUnit(unit) {
		return HardeningProtectionTarget{ID: id, Relative: HardeningLocalServiceDirectory + "/" + unit, Max: 0644}, true
	}
	if unit, ok := strings.CutPrefix(id, HardeningLocalDropinDirectoryPrefix); ok && validLocalProtectionUnit(unit) {
		return HardeningProtectionTarget{ID: id, Relative: HardeningLocalServiceDirectory + "/" + unit + ".d", Max: 0755, Directory: true}, true
	}
	if key, ok := strings.CutPrefix(id, HardeningLocalDropinFilePrefix); ok {
		unit, leaf, ok := strings.Cut(key, "~")
		if ok && validLocalProtectionUnit(unit) && hardeningLocalDropinName.MatchString(leaf) {
			return HardeningProtectionTarget{ID: id, Relative: HardeningLocalServiceDirectory + "/" + unit + ".d/" + leaf, Max: 0644}, true
		}
	}
	return HardeningProtectionTarget{}, false
}

func validLocalProtectionUnit(unit string) bool {
	return hardeningLocalServiceName.MatchString(unit) && unit != "panel.service" &&
		!strings.HasPrefix(unit, "panel-") && !strings.HasPrefix(unit, "panel.") && !strings.HasPrefix(unit, "panel@")
}

func validHardeningFileProtectionAction(file, action string) bool {
	_, allowed := FindHardeningProtectionTarget(file)
	return allowed && (action == "protect" || action == "release")
}

func ValidHardeningFileProtection(file, action, expected string) bool {
	return validHardeningFileProtectionAction(file, action) && lowerHex(expected, 64)
}

func (a *Server) setHardeningFileProtection(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "关键文件写保护仅限完整主机管理员")
		return
	}
	file, action := r.PathValue("file"), r.PathValue("action")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !validHardeningFileProtectionAction(file, action) {
		fail(w, http.StatusNotFound, "未知的关键文件操作")
		return
	}
	var in HardeningFileProtectionRequest
	if !decode(w, r, &in) {
		return
	}
	if !ValidHardeningFileProtection(file, action, in.Expected) {
		fail(w, http.StatusBadRequest, "请先重新核对当前文件")
		return
	}
	protected, _ := FindHardeningProtectionTarget(file)
	event, target := "system-hardening.file-"+action, protected.Path()
	if err := a.Store.Audit(u.Username, event+".requested", target, in.Expected); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法记录关键文件操作")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 14*time.Second)
	defer cancel()
	var out HardeningFileProtectionReceipt
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodPost, "/v1/software/system-hardening/critical-files/"+file+"/"+action, in, &out) != nil ||
		out.File != file || out.Protected != (action == "protect") {
		fail(w, http.StatusConflict, "未确认写保护操作，请刷新关键文件清单")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "关键文件操作身份已变化")
		return
	}
	if err := a.Store.Audit(u.Username, event+".verified", target, "kernel"); err != nil {
		fail(w, http.StatusServiceUnavailable, "已核对内核状态，操作记录写入失败")
		return
	}
	send(w, http.StatusOK, out)
}
