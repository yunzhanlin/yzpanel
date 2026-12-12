//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"local/panel/internal/core"
)

var mongoDBDocumentPreviewScript = mongoDBInventoryAuthentication + `
const database = process.env.YUNZHAN_MONGO_DATABASE;
const collection = process.env.YUNZHAN_MONGO_COLLECTION;
const scoped = db.getSiblingDB(database);
const limit = ` + strconv.Itoa(core.MongoDBDocumentPreviewLimit) + `;
const maxBytes = ` + strconv.Itoa(core.MongoDBDocumentPreviewBytes) + `;
function identity() {
  const result = scoped.runCommand({listCollections: 1, filter: {name: collection}, maxTimeMS: 2000});
  const items = result.cursor?.firstBatch;
  if (result.ok !== 1 || !Array.isArray(items) || String(result.cursor.id) !== "0") quit(26);
  if (items.length !== 1 || items[0].name !== collection || items[0].type !== "collection" || !items[0].info?.uuid) quit(27);
  return EJSON.stringify(items[0].info.uuid, null, 0, {relaxed: false});
}
const before = identity();
const found = scoped.runCommand({
  find: collection, filter: {}, sort: {_id: 1}, limit, batchSize: limit,
  singleBatch: true, allowDiskUse: false, maxTimeMS: 3000
}, {promoteValues: false});
const rows = found.cursor?.firstBatch;
if (Number(found.ok) !== 1 || found.cursor.ns !== database + "." + collection || String(found.cursor.id) !== "0" ||
    !Array.isArray(rows) || rows.length > limit) quit(26);
if (identity() !== before) quit(27);
let bytes = 0;
let omitted = 0;
const documents = [];
for (const row of rows) {
  const document = EJSON.stringify(row, null, 0, {relaxed: false});
  const size = Buffer.byteLength(document, "utf8");
  if (size > maxBytes - bytes) {
    omitted++;
    continue;
  }
  bytes += size;
  documents.push(document);
}
print("` + mongoDBInventoryPrefix + `" + JSON.stringify({database, collection, omitted}).slice(0, -1) +
  ',"documents":[' + documents.join(",") + "]}");
`

func parseMongoDBDocumentPreview(output []byte, in core.MongoDBCreateCollection) (core.MongoDBDocumentPreview, error) {
	var report core.MongoDBDocumentPreview
	raw, err := mongoDBInventoryPayload(output)
	if err != nil || json.Unmarshal(raw, &report) != nil || report.Database != in.Database ||
		report.Collection != in.Collection || !report.ValidDocuments() {
		return core.MongoDBDocumentPreview{}, errors.New("MongoDB 文档预览结果无法核对")
	}
	return report, nil
}

func mongoDBDocumentPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !core.ValidID(id) || r.URL.RawQuery != "" {
		respond(w, http.StatusBadRequest, map[string]string{"error": "MongoDB 项目标识或查询参数无效"})
		return
	}
	var in core.MongoDBCreateCollection
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Valid() {
		respond(w, http.StatusBadRequest, map[string]string{"error": "请选择普通数据库中的有效集合"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	output, err := readMongoDBProjectInventory(ctx, id, mongoDBNativeCommand{
		script: mongoDBDocumentPreviewScript, database: in.Database, collection: in.Collection, documentPreview: true,
	})
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	report, err := parseMongoDBDocumentPreview(output, in)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	report.ProjectID, report.ObservedAt = id, core.Now()
	respond(w, http.StatusOK, report)
}
