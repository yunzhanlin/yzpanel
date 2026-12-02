package core

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const ElasticsearchIndexLimit = 1000

type ElasticsearchIndexRequest struct {
	Password string `json:"password"`
	Prefix   string `json:"prefix,omitempty"`
}

func (in ElasticsearchIndexRequest) Validate() error {
	if !elasticsearchPasswordValid(in.Password) {
		return errors.New("请输入当前 Elasticsearch 管理员密码")
	}
	if in.Prefix != "" && !elasticsearchSnapshotName.MatchString(in.Prefix) {
		return errors.New("索引前缀只能包含小写字母、数字、连字符和下划线，且须以字母或数字开头")
	}
	return nil
}

type ElasticsearchIndexRow struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

type ElasticsearchIndexOverview struct {
	ProjectID string                  `json:"project_id"`
	Indices   []ElasticsearchIndexRow `json:"indices"`
	Truncated bool                    `json:"truncated"`
}

func (out ElasticsearchIndexOverview) ValidForProject(id, prefix string) bool {
	if out.ProjectID != id || out.Indices == nil || len(out.Indices) > ElasticsearchIndexLimit ||
		out.Truncated && len(out.Indices) != ElasticsearchIndexLimit {
		return false
	}
	var previous string
	for _, index := range out.Indices {
		if index.Name <= previous || len(index.Name) > 255 || !utf8.ValidString(index.Name) ||
			strings.HasPrefix(index.Name, ".") || !strings.HasPrefix(index.Name, prefix) ||
			strings.IndexFunc(index.Name, unicode.IsControl) >= 0 || (index.State != "open" && index.State != "closed") {
			return false
		}
		previous = index.Name
	}
	return true
}

func (a *Server) dockerElasticsearchIndexRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/docker/projects/{id}/elasticsearch-indexes/overview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		access, err := a.Store.UserAccess(u.ID)
		if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
			fail(w, http.StatusForbidden, "Elasticsearch 索引概览需要完整管理员权限")
			return
		}
		id := r.PathValue("id")
		if !ValidID(id) {
			fail(w, http.StatusBadRequest, "Elasticsearch 项目标识无效")
			return
		}
		var in ElasticsearchIndexRequest
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if !decode(w, r, &in) {
			return
		}
		if err = in.Validate(); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 65*time.Second)
		defer cancel()
		var out ElasticsearchIndexOverview
		if err = a.Executor.Call(ctx, http.MethodPost, "/v1/docker/projects/"+id+"/elasticsearch-indexes/overview", in, &out); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		if !out.ValidForProject(id, in.Prefix) {
			fail(w, http.StatusBadGateway, "Elasticsearch 索引概览无法核对")
			return
		}
		send(w, http.StatusOK, out)
	}))
}
