package core

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// Docker-generated anonymous volume names are 64 characters. The creation and
// deletion routes retain their stricter policy for panel-managed names.
var dockerVolumeReferenceName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")

func ValidDockerVolumeReferenceName(name string) bool {
	return dockerVolumeReferenceName.MatchString(name)
}

type DockerVolumeMountReference struct {
	Path     string `json:"path"`
	ReadOnly bool   `json:"read_only"`
}

type DockerVolumeContainerReference struct {
	ID      string                       `json:"id"`
	Name    string                       `json:"name"`
	Project string                       `json:"project,omitempty"`
	State   string                       `json:"state"`
	Mounts  []DockerVolumeMountReference `json:"mounts"`
}

type DockerVolumeReferenceReport struct {
	Volume     string                           `json:"volume"`
	Containers []DockerVolumeContainerReference `json:"containers"`
}

func (a *Server) dockerVolumeReferenceRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/docker/volumes/{name}/references", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		w.Header().Set("Cache-Control", "no-store")
		name := r.PathValue("name")
		if !ValidDockerVolumeReferenceName(name) {
			fail(w, http.StatusBadRequest, "Docker 卷名称无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		var report DockerVolumeReferenceReport
		err := a.Executor.Call(ctx, http.MethodGet, "/v1/docker/volumes/"+url.PathEscape(name)+"/references", nil, &report)
		if err != nil || report.Volume != name || report.Containers == nil {
			fail(w, http.StatusServiceUnavailable, "无法核对该卷的当前引用，请刷新后重试")
			return
		}
		send(w, http.StatusOK, report)
	}))
}
