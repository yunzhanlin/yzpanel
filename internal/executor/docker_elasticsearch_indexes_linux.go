//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"local/panel/internal/core"
)

func readElasticsearchIndexOverview(ctx context.Context, call func(context.Context, string, string, any, any) (int, error), id, prefix string) (core.ElasticsearchIndexOverview, error) {
	out := core.ElasticsearchIndexOverview{ProjectID: id, Indices: []core.ElasticsearchIndexRow{}}
	var response struct {
		Indices []struct {
			Name       string   `json:"name"`
			Attributes []string `json:"attributes"`
			DataStream string   `json:"data_stream"`
		} `json:"indices"`
	}
	query := url.Values{
		"expand_wildcards": {"open,closed"},
		"filter_path":      {"indices.name,indices.attributes,indices.data_stream"},
	}
	status, err := call(ctx, http.MethodGet, "/_resolve/index/"+prefix+"*?"+query.Encode(), nil, &response)
	if err != nil {
		return out, err
	}
	if status != http.StatusOK {
		return out, errors.New("Elasticsearch 未返回索引概览")
	}
	for _, index := range response.Indices {
		if strings.HasPrefix(index.Name, ".") || index.DataStream != "" ||
			slices.Contains(index.Attributes, "hidden") || slices.Contains(index.Attributes, "system") {
			continue
		}
		open, closed := slices.Contains(index.Attributes, "open"), slices.Contains(index.Attributes, "closed")
		if open == closed {
			return out, errors.New("Elasticsearch 返回了无法核对的索引状态")
		}
		state := "open"
		if closed {
			state = "closed"
		}
		out.Indices = append(out.Indices, core.ElasticsearchIndexRow{Name: index.Name, State: state})
	}
	slices.SortFunc(out.Indices, func(a, b core.ElasticsearchIndexRow) int {
		return strings.Compare(a.Name, b.Name)
	})
	if len(out.Indices) > core.ElasticsearchIndexLimit {
		out.Truncated = true
		out.Indices = out.Indices[:core.ElasticsearchIndexLimit]
	}
	if !out.ValidForProject(id, prefix) {
		return out, errors.New("Elasticsearch 返回了无法核对的索引清单")
	}
	return out, nil
}

func dockerElasticsearchIndexRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/docker/projects/{id}/elasticsearch-indexes/overview", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in core.ElasticsearchIndexRequest
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if !readJSON(w, r, &in) {
			return
		}
		if !core.ValidID(id) || in.Validate() != nil {
			respond(w, http.StatusBadRequest, map[string]string{"error": "Elasticsearch 索引概览参数无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 58*time.Second)
		defer cancel()
		var out core.ElasticsearchIndexOverview
		err := withDockerMutation(ctx, func(bound context.Context) error {
			return withElasticsearchSnapshotProject(bound, id, in.Password, func(client elasticsearchSnapshotHTTP) error {
				var err error
				out, err = readElasticsearchIndexOverview(bound, client.call, id, in.Prefix)
				return err
			})
		})
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, http.StatusOK, out)
	})
}
