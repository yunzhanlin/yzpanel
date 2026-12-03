//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"local/panel/internal/core"
)

type dockerVolumeReferenceQuery func(context.Context, string, string, any, any, int64) ([]byte, error)

type dockerVolumeQueryRow struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Destination string `json:"Destination"`
		RW          *bool  `json:"RW"`
	} `json:"Mounts"`
}

func readDockerVolumeReferences(ctx context.Context, name string, read dockerVolumeReferenceQuery) (core.DockerVolumeReferenceReport, error) {
	report := core.DockerVolumeReferenceReport{Volume: name, Containers: []core.DockerVolumeContainerReference{}}
	if !core.ValidDockerVolumeReferenceName(name) {
		return report, errors.New("Docker 卷名称无效")
	}
	volumePath := "/volumes/" + url.PathEscape(name)
	type volumeIdentity struct {
		Name       string
		Driver     string
		Scope      string
		CreatedAt  string
		Mountpoint string
	}
	readVolume := func() (volumeIdentity, error) {
		var identity volumeIdentity
		if _, err := read(ctx, http.MethodGet, volumePath, nil, &identity, 1<<20); err != nil || identity.Name != name {
			return identity, errors.New("Docker 卷已不可核对")
		}
		return identity, nil
	}
	before, err := readVolume()
	if err != nil {
		return report, err
	}
	// The Engine's filter can match either a volume name or a mount destination.
	// Verify Mounts in the actual response, including containers that are stopped.
	filter, _ := json.Marshal(map[string][]string{"volume": {name}})
	query := url.Values{"all": {"1"}, "filters": {string(filter)}}
	var rows []dockerVolumeQueryRow
	if _, err := read(ctx, http.MethodGet, "/containers/json?"+query.Encode(), nil, &rows, 8<<20); err != nil || rows == nil {
		return report, errors.New("Docker 容器挂载清单无法读取")
	}
	after, err := readVolume()
	if err != nil || after != before {
		return report, errors.New("Docker 卷读取期间发生变化，请重新核对")
	}
	seen := make(map[string]bool)
	for _, row := range rows {
		if row.Mounts == nil {
			return report, errors.New("Docker 容器挂载清单不完整")
		}
		var mounts []core.DockerVolumeMountReference
		for _, mount := range row.Mounts {
			if mount.Type != "volume" || mount.Name != name {
				continue
			}
			if !path.IsAbs(mount.Destination) || len(mount.Destination) > 4096 || strings.ContainsRune(mount.Destination, 0) || mount.RW == nil {
				return report, errors.New("Docker 卷挂载信息无法核对")
			}
			mounts = append(mounts, core.DockerVolumeMountReference{Path: mount.Destination, ReadOnly: !*mount.RW})
		}
		if len(mounts) == 0 {
			continue
		}
		if !core.ValidDockerContainerID(row.ID) || seen[row.ID] {
			return report, errors.New("Docker 容器身份无法核对")
		}
		seen[row.ID] = true
		container := core.DockerVolumeContainerReference{ID: row.ID, Name: row.ID[:12], State: row.State, Mounts: mounts}
		for _, name := range row.Names {
			if name = strings.TrimPrefix(name, "/"); core.ValidDockerVolumeReferenceName(name) {
				container.Name = name
				break
			}
		}
		if project := row.Labels["com.docker.compose.project"]; core.ValidDockerVolumeReferenceName(project) {
			container.Project = project
		}
		sort.Slice(mounts, func(i, j int) bool { return mounts[i].Path < mounts[j].Path })
		report.Containers = append(report.Containers, container)
	}
	sort.Slice(report.Containers, func(i, j int) bool {
		left, right := report.Containers[i], report.Containers[j]
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		return left.ID < right.ID
	})
	return report, nil
}

func (s *Service) dockerVolumeReferenceRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/docker/volumes/{name}/references", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !core.ValidDockerVolumeReferenceName(name) {
			respond(w, http.StatusBadRequest, map[string]string{"error": "Docker 卷名称无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 7*time.Second)
		defer cancel()
		report, err := readDockerVolumeReferences(ctx, name, dockerRequest)
		if err != nil {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})
}
