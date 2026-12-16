package core

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type LegacyFPMStatus struct {
	PeakActive         *int64 `json:"max-active-processes,omitempty"`
	MaxChildrenReached *int64 `json:"max-children-reached,omitempty"`
	PeakQueue          *int64 `json:"max-listen-queue,omitempty"`
	QueueCapacity      *int64 `json:"listen-queue-len,omitempty"`
	StartedAt          *int64 `json:"start-time,omitempty"`
	Idle               int    `json:"idle-processes"`
	Active             int    `json:"active-processes"`
	Total              int    `json:"total-processes"`
	Accepted           int64  `json:"accepted-conn"`
	Slow               int64  `json:"slow-requests"`
	Queue              int64  `json:"listen-queue"`
}
type LegacyPHP8Pool struct {
	Status  *LegacyFPMStatus `json:"status,omitempty"`
	Workers int              `json:"workers"`
	RSSKiB  int64            `json:"rss_kib"`
	Queue   *int64           `json:"queue"`
}

func (p LegacyPHP8Pool) Valid() bool {
	if v := p.Status; v != nil && (v.Total != p.Workers || v.Active < 1 || v.Active > 512 || v.Idle < 0 || v.Idle > 512 || v.Active+v.Idle != v.Total || v.Accepted < 1 || v.Accepted >= 1<<53 || v.Slow < 0 || v.Slow > v.Accepted || v.Queue < 0 || v.Queue > 1<<32-1) {
		return false
	}
	if v := p.Status; v != nil {
		for _, counter := range []*int64{v.PeakActive, v.MaxChildrenReached, v.PeakQueue, v.QueueCapacity, v.StartedAt} {
			if counter != nil && (*counter < 0 || *counter >= 1<<53) {
				return false
			}
		}
		if v.StartedAt != nil && (*v.StartedAt == 0 || *v.StartedAt > 253402300799) {
			return false
		}
	}
	return p.Workers >= 0 && p.Workers <= 512 && p.RSSKiB >= 0 && p.RSSKiB <= 1<<40 && (p.Workers != 0 || p.RSSKiB == 0) && (p.Queue == nil || *p.Queue >= 0 && *p.Queue <= 1<<32-1)
}

type LegacyPHP8RuntimeReport struct {
	ConfigurationSHA string             `json:"configuration_sha256,omitempty"`
	ManagedModules   []string           `json:"managed_modules"`
	ModuleOptions    []string           `json:"module_options"`
	Pool             *LegacyPHP8Pool    `json:"pool,omitempty"`
	ProjectID        string             `json:"project_id"`
	TemplateID       string             `json:"template_id"`
	Image            string             `json:"image"`
	ObservedAt       string             `json:"observed_at"`
	Runtime          PhpMyAdminRuntime  `json:"runtime"`
	Limits           LegacyPHPIniLimits `json:"limits"`
}

type LegacyPHPIniLimits struct {
	MemoryLimit      string `json:"memory_limit"`
	UploadMax        string `json:"upload_max_filesize"`
	PostMax          string `json:"post_max_size"`
	MaxExecutionTime string `json:"max_execution_time"`
	MaxInputVars     string `json:"max_input_vars"`
}

var legacyPHPIniQuantity = regexp.MustCompile(`^-1$|^[0-9]{1,12}[KMGkmg]?$`)
var legacyPHPIniInteger = regexp.MustCompile(`^-1$|^[0-9]{1,12}$`)

func IsLegacyPHP8Template(id string) bool {
	if id == "php-legacy-80" || id == "php-legacy-81" {
		return true
	}
	release, found := findFinalLegacyPHPRelease(id)
	return found && (release.appID == "php-80" || release.appID == "php-81")
}

func (out LegacyPHP8RuntimeReport) ValidFor(project string) bool {
	image, found := LegacyPHPImage(out.TemplateID)
	_, timeErr := time.Parse(time.RFC3339Nano, out.ObservedAt)
	if out.Pool != nil && !out.Pool.Valid() {
		return false
	}
	if !ValidID(project) || out.ProjectID != project || !found || !IsLegacyPHP8Template(out.TemplateID) ||
		out.Image != image || timeErr != nil || !ValidPhpMyAdminRuntime(out.Runtime) {
		return false
	}
	if release, exact := findFinalLegacyPHPRelease(out.TemplateID); exact {
		if out.Runtime.Version != release.version {
			return false
		}
	} else {
		prefix := "8.0."
		if out.TemplateID == "php-legacy-81" {
			prefix = "8.1."
		}
		if !strings.HasPrefix(out.Runtime.Version, prefix) {
			return false
		}
	}
	limits := out.Limits
	return legacyPHPIniQuantity.MatchString(limits.MemoryLimit) && legacyPHPIniQuantity.MatchString(limits.UploadMax) &&
		legacyPHPIniQuantity.MatchString(limits.PostMax) && legacyPHPIniInteger.MatchString(limits.MaxExecutionTime) &&
		legacyPHPIniInteger.MatchString(limits.MaxInputVars)
}

func (a *Server) legacyPHP8Runtime(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !ValidID(id) || (r.URL.RawQuery != "" && r.URL.RawQuery != "pool=1") || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "PHP 项目标识或查询参数无效")
		return
	}
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "隔离 PHP 运行详情仅完整主机管理员可查看")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	var out LegacyPHP8RuntimeReport
	suffix := ""
	if r.URL.RawQuery == "pool=1" {
		suffix = "?pool=1"
	}
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects/"+id+"/legacy-php-runtime"+suffix, nil, &out) != nil || !out.ValidFor(id) {
		fail(w, http.StatusConflict, "无法核对当前隔离 PHP 版本、扩展和参数")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "PHP 运行详情查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
