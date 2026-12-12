//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"local/panel/internal/core"
)

var mongoDBReadSlots = make(chan struct{}, 3)
var errMongoDBInventoryIdentity = errors.New("无法核对该项目的 MongoDB 容器，请检查项目运行状态")

const mongoDBInventoryPrefix = "yunzhan-mongodb-inventory:"

// The fixed script uses the original credentials from the container's local
// environment. Neither the browser nor the host command line receives them.
const mongoDBInventoryAuthentication = `
const username = process.env.MONGO_INITDB_ROOT_USERNAME;
const password = process.env.MONGO_INITDB_ROOT_PASSWORD;
try {
  if (!username || !password || db.auth(username, password).ok !== 1) quit(21);
} catch (_) {
  quit(21);
}
`

const mongoDBListDatabasesScript = mongoDBInventoryAuthentication + `
const result = db.runCommand({listDatabases: 1, nameOnly: false, authorizedDatabases: false, maxTimeMS: 6000});
if (result.ok !== 1 || !Array.isArray(result.databases)) quit(22);
if (result.databases.length > 2048) quit(23);
print("` + mongoDBInventoryPrefix + `" + JSON.stringify(result.databases.map(item => ({
  name: item.name, size_on_disk_bytes: String(item.sizeOnDisk), empty: item.empty
}))));
`

const mongoDBListCollectionsScript = mongoDBInventoryAuthentication + `
const database = process.env.YUNZHAN_MONGO_DATABASE;
const entry = db.runCommand({listDatabases: 1, nameOnly: true, filter: {name: database}, maxTimeMS: 3000});
if (entry.ok !== 1 || !Array.isArray(entry.databases)) quit(22);
if (entry.databases.length !== 1 || entry.databases[0].name !== database) quit(24);
const result = db.getSiblingDB(database).runCommand({
  listCollections: 1, nameOnly: true, cursor: {batchSize: 1025}, maxTimeMS: 6000
});
if (result.ok !== 1 || !Array.isArray(result.cursor?.firstBatch)) quit(22);
if (String(result.cursor.id) !== "0" || result.cursor.firstBatch.length > 1024) quit(23);
print("` + mongoDBInventoryPrefix + `" + JSON.stringify(result.cursor.firstBatch.map(item => ({
  name: item.name, type: item.type
}))));
`

const mongoDBCreateCollectionScript = mongoDBInventoryAuthentication + `
const database = process.env.YUNZHAN_MONGO_DATABASE;
const collection = process.env.YUNZHAN_MONGO_COLLECTION;
const scoped = db.getSiblingDB(database);
function lookup() {
  const result = scoped.runCommand({listCollections: 1, nameOnly: true, filter: {name: collection}, maxTimeMS: 3000});
  const items = result.cursor?.firstBatch;
  if (result.ok !== 1 || !Array.isArray(items) || String(result.cursor.id) !== "0" || items.length > 1) quit(22);
  if (items.length && (items[0].name !== collection || items[0].type !== "collection")) quit(25);
  return items.length === 1;
}
const alreadyExists = lookup();
if (!alreadyExists) {
  try {
    const result = scoped.runCommand({create: collection, writeConcern: {w: "majority", j: true, wtimeout: 5000}, maxTimeMS: 6000});
    if ((result.ok !== 1 && result.code !== 48) || result.writeConcernError) quit(22);
  } catch (error) {
    if (error.code !== 48) quit(22);
  }
  if (!lookup()) quit(22);
}
print("` + mongoDBInventoryPrefix + `" + JSON.stringify({database, collection, already_exists: alreadyExists}));
`

const mongoDBRuntimeScript = mongoDBInventoryAuthentication + `
const opts = db.runCommand({getCmdLineOpts: 1, maxTimeMS: 3000});
const info = db.runCommand({serverStatus: 1, maxTimeMS: 3000});
if (opts.ok !== 1 || !opts.parsed || info.ok !== 1 || info.process !== "mongod") quit(22);
const net = opts.parsed.net || {};
const security = opts.parsed.security || {};
const storage = opts.parsed.storage || {};
const numbers = [Number(info.uptime), Number(info.connections?.current), Number(info.connections?.available)];
if (!numbers.every(value => Number.isSafeInteger(value) && value >= 0) || !info.storageEngine?.name || !info.version) quit(22);
print("` + mongoDBInventoryPrefix + `" + JSON.stringify({
  version: info.version,
  authorization: security.authorization || "",
  container_bind: net.bindIp || (net.bindIpAll === true ? "*" : ""),
  data_path: storage.dbPath || "",
  storage_engine: info.storageEngine.name,
  uptime_seconds: numbers[0],
  connections: numbers[1],
  connection_capacity: numbers[1] + numbers[2]
}));
`

type mongoDBNativeCommand struct {
	script          string
	database        string
	collection      string
	documentPreview bool
}

type mongoDBContainer struct {
	ID     string `json:"Id"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Status    string `json:"Status"`
		PID       int    `json:"Pid"`
		StartedAt string `json:"StartedAt"`
	} `json:"State"`
}

func inspectMongoDBInventoryContainer(ctx context.Context, project composeMetadata) (mongoDBContainer, error) {
	var result mongoDBContainer
	filters, _ := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + project.Engine}})
	var matches []struct {
		ID string `json:"Id"`
	}
	_, err := dockerRequest(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(filters)), nil, &matches, 256<<10)
	if err != nil || len(matches) != 1 || !core.ValidDockerContainerID(matches[0].ID) {
		return result, errMongoDBInventoryIdentity
	}
	id := matches[0].ID
	raw, err := dockerRequest(ctx, http.MethodGet, "/containers/"+id+"/json", nil, nil, 256<<10)
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &result) != nil {
		return result, errMongoDBInventoryIdentity
	}
	_, timeErr := time.Parse(time.RFC3339Nano, result.State.StartedAt)
	labels := result.Config.Labels
	if result.ID != id || labels["com.docker.compose.project"] != project.Engine ||
		labels["com.docker.compose.service"] != "mongodb" || !strings.EqualFold(labels["com.docker.compose.oneoff"], "false") ||
		!core.MatchesPanelMongoDBImage(project.TemplateID, result.Config.Image) ||
		result.State.Status != "running" || result.State.PID < 1 || timeErr != nil {
		return mongoDBContainer{}, errMongoDBInventoryIdentity
	}
	return result, nil
}

func parseMongoDBDatabases(raw []byte) ([]core.MongoDBDatabase, error) {
	var databases []core.MongoDBDatabase
	if memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &databases) != nil ||
		databases == nil || len(databases) > core.MongoDBDatabaseLimit {
		return nil, errors.New("无法读取完整的 MongoDB 数据库清单")
	}
	seen := make(map[string]bool, len(databases))
	for _, item := range databases {
		size, err := strconv.ParseUint(item.SizeOnDiskBytes, 10, 64)
		if item.Name == "" || len(item.Name) > 255 || !utf8.ValidString(item.Name) || strings.IndexFunc(item.Name, unicode.IsControl) >= 0 ||
			seen[item.Name] || item.Empty == nil || err != nil || strconv.FormatUint(size, 10) != item.SizeOnDiskBytes {
			return nil, errors.New("MongoDB 数据库清单包含无效字段")
		}
		seen[item.Name] = true
	}
	slices.SortFunc(databases, func(a, b core.MongoDBDatabase) int { return strings.Compare(a.Name, b.Name) })
	return databases, nil
}

func mongoDBInventoryPayload(raw []byte) ([]byte, error) {
	var payload []byte
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		value, found := bytes.CutPrefix(line, []byte(mongoDBInventoryPrefix))
		if !found {
			continue
		}
		if payload != nil {
			return nil, errors.New("MongoDB 清单包含重复结果")
		}
		payload = value
	}
	// mongosh can send startup warnings to stdout alongside the fixed result.
	return payload, nil
}

func parseMongoDBInventoryOutput(raw []byte) ([]core.MongoDBDatabase, error) {
	payload, err := mongoDBInventoryPayload(raw)
	if err != nil {
		return nil, err
	}
	return parseMongoDBDatabases(payload)
}

func runMongoDBInventory(ctx context.Context, containerID string, query mongoDBNativeCommand) ([]byte, error) {
	if !core.ValidDockerContainerID(containerID) {
		return nil, errMongoDBInventoryIdentity
	}
	// The fixed database command is bounded inside mongosh. The outer deadline
	// also covers loading mongosh and establishing its local connection.
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	args := []string{"--host", "unix:///run/docker.sock", "exec", "--user", "mongodb"}
	if query.database != "" {
		args = append(args, "--env", "YUNZHAN_MONGO_DATABASE="+query.database)
	}
	if query.collection != "" {
		args = append(args, "--env", "YUNZHAN_MONGO_COLLECTION="+query.collection)
	}
	args = append(args, containerID, "/usr/bin/mongosh", "--norc", "--quiet",
		"mongodb://127.0.0.1:27017/admin?directConnection=true&serverSelectionTimeoutMS=3500", "--eval", query.script)
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	output := &boundedBuffer{max: 1 << 20}
	cmd.Stdout, cmd.WaitDelay = output, time.Second
	if err := cmd.Run(); err != nil {
		if query.documentPreview && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("MongoDB 文档预览超时，请稍后刷新")
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && query.collection == "" {
			return nil, errors.New("MongoDB 清单读取超时，请稍后刷新")
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 21:
				return nil, errors.New("MongoDB 原始凭据验证失败，请核对实例内的账户")
			case 23:
				return nil, errors.New("MongoDB 记录数量超出清单容量")
			case 24:
				return nil, errors.New("所选 MongoDB 数据库已不存在，请重新读取数据库清单")
			case 25:
				return nil, errors.New("同名 MongoDB 视图或时间序列集合已存在")
			}
		}
		if query.documentPreview {
			if exit != nil && exit.ExitCode() == 27 {
				return nil, errors.New("所选 MongoDB 集合已变化或不是普通集合，请刷新清单")
			}
			return nil, errors.New("MongoDB 暂时无法读取该集合的文档")
		}
		if query.collection != "" {
			return nil, errors.New("MongoDB 创建结果无法确认，请刷新集合核对")
		}
		return nil, errors.New("MongoDB 暂时无法返回清单，请检查服务后重试")
	}
	if output.truncated {
		return nil, errors.New("MongoDB 清单超出报告容量")
	}
	return output.Bytes(), nil
}

func readMongoDBProjectInventory(ctx context.Context, id string, query mongoDBNativeCommand) ([]byte, error) {
	if !core.ValidID(id) {
		return nil, errMongoDBInventoryIdentity
	}
	select {
	case mongoDBReadSlots <- struct{}{}:
		defer func() { <-mongoDBReadSlots }()
	default:
		return nil, errors.New("MongoDB 数据库清单读取繁忙，请稍后刷新")
	}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return nil, errMongoDBInventoryIdentity
	}
	defer dir.Close()
	raw, info, err := dir.read("metadata.json", 16<<10)
	var project composeMetadata
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &project) != nil ||
		project.ID != id || project.Engine != "panel_"+id[:12] || !core.IsMongoDBTemplate(project.TemplateID) || project.Services != 1 {
		return nil, errMongoDBInventoryIdentity
	}
	before, err := inspectMongoDBInventoryContainer(ctx, project)
	if err != nil {
		return nil, err
	}
	rawOutput, err := runMongoDBInventory(ctx, before.ID, query)
	if err != nil {
		return nil, err
	}
	after, err := inspectMongoDBInventoryContainer(ctx, project)
	current, currentInfo, fileErr := dir.read("metadata.json", 16<<10)
	if err != nil || fileErr != nil || before.ID != after.ID || before.State != after.State ||
		!sameComposeUpdateFile(info, currentInfo) || !bytes.Equal(raw, current) {
		return nil, errors.New("操作期间 MongoDB 项目已变化，请重新刷新")
	}
	return rawOutput, nil
}

func readMongoDBDatabaseReport(ctx context.Context, id string) (core.MongoDBDatabaseReport, error) {
	var report core.MongoDBDatabaseReport
	output, err := readMongoDBProjectInventory(ctx, id, mongoDBNativeCommand{script: mongoDBListDatabasesScript})
	if err != nil {
		return report, err
	}
	rows, err := parseMongoDBInventoryOutput(output)
	if err != nil {
		return report, err
	}
	return core.MongoDBDatabaseReport{ProjectID: id, ObservedAt: core.Now(), Databases: rows}, nil
}

func parseMongoDBCollectionOutput(output []byte) ([]core.MongoDBCollection, error) {
	raw, err := mongoDBInventoryPayload(output)
	if err != nil {
		return nil, err
	}
	var rows []core.MongoDBCollection
	if memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &rows) != nil || !core.ValidMongoDBCollectionList(rows) {
		return nil, errors.New("无法核对完整的 MongoDB 集合清单")
	}
	slices.SortFunc(rows, func(a, b core.MongoDBCollection) int { return strings.Compare(a.Name, b.Name) })
	return rows, nil
}

func readMongoDBCollectionReport(ctx context.Context, id, database string) (core.MongoDBCollectionReport, error) {
	var report core.MongoDBCollectionReport
	output, err := readMongoDBProjectInventory(ctx, id, mongoDBNativeCommand{script: mongoDBListCollectionsScript, database: database})
	if err != nil {
		return report, err
	}
	rows, err := parseMongoDBCollectionOutput(output)
	if err != nil {
		return report, err
	}
	return core.MongoDBCollectionReport{ProjectID: id, Database: database, ObservedAt: core.Now(), Collections: rows}, nil
}

func createMongoDBCollection(ctx context.Context, id string, in core.MongoDBCreateCollection) (core.MongoDBCreateCollectionReport, error) {
	var report core.MongoDBCreateCollectionReport
	err := withDockerMutation(ctx, func(bound context.Context) error {
		var err error
		report, err = createMongoDBCollectionUnderLease(bound, id, in)
		return err
	})
	return report, err
}

func createMongoDBCollectionUnderLease(ctx context.Context, id string, in core.MongoDBCreateCollection) (core.MongoDBCreateCollectionReport, error) {
	var report core.MongoDBCreateCollectionReport
	if !in.Valid() {
		return report, errors.New("MongoDB 数据库或集合名称无效")
	}
	output, err := readMongoDBProjectInventory(ctx, id, mongoDBNativeCommand{script: mongoDBCreateCollectionScript, database: in.Database, collection: in.Collection})
	if err != nil {
		return report, err
	}
	raw, err := mongoDBInventoryPayload(output)
	var result struct {
		Database      string `json:"database"`
		Collection    string `json:"collection"`
		AlreadyExists *bool  `json:"already_exists"`
	}
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &result) != nil ||
		result.Database != in.Database || result.Collection != in.Collection || result.AlreadyExists == nil {
		return report, errors.New("MongoDB 创建结果无法确认，请刷新集合核对")
	}
	return core.MongoDBCreateCollectionReport{
		ProjectID: id, Database: result.Database, Collection: result.Collection,
		AlreadyExists: *result.AlreadyExists, ObservedAt: core.Now(),
	}, nil
}

func dockerMongoDBRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/docker/projects/{id}/mongodb-documents/preview", mongoDBDocumentPreview)

	m.HandleFunc("GET /v1/docker/projects/{id}/mongodb-runtime", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusBadRequest, map[string]string{"error": "MongoDB 项目标识或查询参数无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		output, err := readMongoDBProjectInventory(ctx, id, mongoDBNativeCommand{script: mongoDBRuntimeScript})
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		raw, err := mongoDBInventoryPayload(output)
		var report core.MongoDBRuntimeReport
		if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &report) != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "MongoDB 原始运行配置无法核对"})
			return
		}
		report.ProjectID, report.ObservedAt = id, core.Now()
		respond(w, http.StatusOK, report)
	})

	m.HandleFunc("POST /v1/docker/projects/{id}/mongodb-collections", func(w http.ResponseWriter, r *http.Request) {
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
			respond(w, http.StatusBadRequest, map[string]string{"error": "MongoDB 数据库或集合名称无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		report, err := createMongoDBCollection(ctx, id, in)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})

	m.HandleFunc("GET /v1/docker/projects/{id}/mongodb-databases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusBadRequest, map[string]string{"error": "MongoDB 项目标识或查询参数无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		report, err := readMongoDBDatabaseReport(ctx, id)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})
	m.HandleFunc("GET /v1/docker/projects/{id}/mongodb-collections", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		database, valid := core.MongoDBCollectionDatabase(r.URL.RawQuery)
		if !core.ValidID(id) || !valid {
			respond(w, http.StatusBadRequest, map[string]string{"error": "MongoDB 项目标识或数据库参数无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		report, err := readMongoDBCollectionReport(ctx, id, database)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})

}
