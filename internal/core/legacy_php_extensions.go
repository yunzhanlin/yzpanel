package core

import (
	"net/http"
	"slices"
	"strings"
)

type LegacyExtensionChange struct {
	Name     string   `json:"name"`
	Expected string   `json:"expected_sha256"`
	Modules  []string `json:"modules"`
}

func LegacyExtensionOptions(template string) []string {
	if !IsLegacyPHP8Template(template) {
		return nil
	}
	if strings.HasSuffix(template, "-compat2") {
		return []string{"calendar", "gettext", "shmop", "sysvsem"}
	}
	if strings.HasSuffix(template, "-compat3") {
		return []string{"shmop", "sysvsem"}
	}
	return nil
}
func (v LegacyExtensionChange) Valid() bool {
	if v.Name == "" || len(v.Name) > 40 || !validDockerResourceName(v.Name) || !legacyDigest(v.Expected) || v.Modules == nil || len(v.Modules) > 4 {
		return false
	}
	for i, m := range v.Modules {
		if !slices.Contains([]string{"calendar", "gettext", "shmop", "sysvsem"}, m) || i > 0 && m <= v.Modules[i-1] {
			return false
		}
	}
	return true
}
func legacyDigest(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}
func (a *Server) legacyExtensions(w http.ResponseWriter, r *http.Request, u identity) {
	access, e := a.Store.UserAccess(u.ID)
	if e != nil || !fullAdministrator(access) || len(access.SiteIDs) > 0 {
		fail(w, 403, "需要完整主机管理员权限")
		return
	}
	id := r.PathValue("id")
	var in LegacyExtensionChange
	if !decode(w, r, &in) {
		return
	}
	if !ValidID(id) || !in.Valid() || r.URL.RawQuery != "" {
		fail(w, 400, "项目或扩展选择无效")
		return
	}
	job := ID()
	if a.Store.Audit(u.Username, "docker.php.extensions", id, job+" "+strings.Join(in.Modules, ",")) != nil {
		fail(w, 503, "无法记录扩展变更")
		return
	}
	var reply DockerJobResult
	if err := a.Executor.Call(r.Context(), "POST", "/v1/docker/projects/jobs", map[string]any{"job_id": job, "project_id": id, "action": "php-extensions", "extensions": in}, &reply); err != nil || reply.JobID != job || reply.ProjectID != id {
		fail(w, 409, "扩展任务未确认，请核对 Docker 任务 "+job)
		return
	}
	send(w, 202, reply)
}
