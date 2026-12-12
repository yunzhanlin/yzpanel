package core

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const (
	MongoDBDocumentPreviewLimit = 20
	MongoDBDocumentPreviewBytes = 128 << 10
	mongoDBDocumentRoute        = "/mongodb-documents/preview"
)

type MongoDBDocumentPreview struct {
	ProjectID  string            `json:"project_id"`
	Database   string            `json:"database"`
	Collection string            `json:"collection"`
	ObservedAt string            `json:"observed_at"`
	Documents  []json.RawMessage `json:"documents"`
	Omitted    int               `json:"omitted"`
}

func (out MongoDBDocumentPreview) ValidDocuments() bool {
	if out.Documents == nil || out.Omitted < 0 || out.Omitted > MongoDBDocumentPreviewLimit ||
		len(out.Documents) > MongoDBDocumentPreviewLimit-out.Omitted {
		return false
	}
	size := 0
	for _, doc := range out.Documents {
		doc = bytes.TrimSpace(doc)
		size += len(doc)
		if len(doc) == 0 || doc[0] != '{' || size > MongoDBDocumentPreviewBytes || !json.Valid(doc) {
			return false
		}
	}
	return true
}

func (a *Server) mongoDBDocumentPreview(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "仅无站点限制的管理员可读取 MongoDB 文档")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "MongoDB 项目标识或查询参数无效")
		return
	}
	var in MongoDBCreateCollection
	if !decode(w, r, &in) {
		return
	}
	if !in.Valid() {
		fail(w, http.StatusBadRequest, "请选择普通数据库中的有效集合")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	var out MongoDBDocumentPreview
	path := "/v1/docker/projects/" + id + mongoDBDocumentRoute
	if err := a.Executor.Call(ctx, http.MethodPost, path, in, &out); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	_, timeErr := time.Parse(time.RFC3339Nano, out.ObservedAt)
	if out.ProjectID != id || out.Database != in.Database || out.Collection != in.Collection || timeErr != nil || !out.ValidDocuments() {
		fail(w, http.StatusBadGateway, "MongoDB 文档预览身份或容量无法核对")
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	if err != nil || current.Revision != access.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MongoDB 文档读取权限已变化，请刷新")
		return
	}
	if err := a.Store.Audit(user.Username, "docker.mongodb.documents.preview", id+"/"+in.Database+"/"+in.Collection, "success"); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法记录 MongoDB 文档读取，请稍后重试")
		return
	}
	send(w, http.StatusOK, out)
}
