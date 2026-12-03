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

// The fixed script uses the original credentials from the container's local
// environment. Neither the browser nor the host command line receives them.
const mongoDBListDatabasesScript = `
const username = process.env.MONGO_INITDB_ROOT_USERNAME;
const password = process.env.MONGO_INITDB_ROOT_PASSWORD;
try {
  if (!username || !password || db.auth(username, password).ok !== 1) quit(21);
} catch (_) {
  quit(21);
}
const result = db.runCommand({listDatabases: 1, nameOnly: false, authorizedDatabases: false, maxTimeMS: 6000});
if (result.ok !== 1 || !Array.isArray(result.databases)) quit(22);
if (result.databases.length > 2048) quit(23);
print(JSON.stringify(result.databases.map(item => ({
  name: item.name, size_on_disk_bytes: String(item.sizeOnDisk), empty: item.empty
}))));
`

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

func runMongoDBListDatabases(ctx context.Context, containerID string) ([]core.MongoDBDatabase, error) {
	if !core.ValidDockerContainerID(containerID) {
		return nil, errMongoDBInventoryIdentity
	}
	// The fixed database command is bounded inside mongosh. The outer deadline
	// also covers loading mongosh and establishing its local connection.
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "exec", "--user", "mongodb", containerID,
		"/usr/bin/mongosh", "--norc", "--quiet", "mongodb://127.0.0.1:27017/admin?directConnection=true&serverSelectionTimeoutMS=3500",
		"--eval", mongoDBListDatabasesScript)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	output := &boundedBuffer{max: 1 << 20}
	cmd.Stdout, cmd.WaitDelay = output, time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("MongoDB 数据库清单读取超时，请稍后刷新")
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 21:
				return nil, errors.New("MongoDB 原始凭据验证失败，请核对实例内的账户")
			case 23:
				return nil, errors.New("MongoDB 数据库数量超出清单容量")
			}
		}
		return nil, errors.New("MongoDB 暂时无法返回数据库清单，请检查服务后重试")
	}
	if output.truncated {
		return nil, errors.New("MongoDB 数据库清单超出报告容量")
	}
	return parseMongoDBDatabases(output.Bytes())
}

func readMongoDBDatabaseReport(ctx context.Context, id string) (core.MongoDBDatabaseReport, error) {
	var report core.MongoDBDatabaseReport
	if !core.ValidID(id) {
		return report, errMongoDBInventoryIdentity
	}
	select {
	case mongoDBReadSlots <- struct{}{}:
		defer func() { <-mongoDBReadSlots }()
	default:
		return report, errors.New("MongoDB 数据库清单读取繁忙，请稍后刷新")
	}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return report, errMongoDBInventoryIdentity
	}
	defer dir.Close()
	raw, info, err := dir.read("metadata.json", 16<<10)
	var project composeMetadata
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &project) != nil ||
		project.ID != id || project.Engine != "panel_"+id[:12] || !core.IsMongoDBTemplate(project.TemplateID) || project.Services != 1 {
		return report, errMongoDBInventoryIdentity
	}
	before, err := inspectMongoDBInventoryContainer(ctx, project)
	if err != nil {
		return report, err
	}
	rows, err := runMongoDBListDatabases(ctx, before.ID)
	if err != nil {
		return report, err
	}
	after, err := inspectMongoDBInventoryContainer(ctx, project)
	current, currentInfo, fileErr := dir.read("metadata.json", 16<<10)
	if err != nil || fileErr != nil || before.ID != after.ID || before.State != after.State ||
		!sameComposeUpdateFile(info, currentInfo) || !bytes.Equal(raw, current) {
		return report, errors.New("读取期间 MongoDB 项目已变化，请重新刷新")
	}
	return core.MongoDBDatabaseReport{ProjectID: id, ObservedAt: core.Now(), Databases: rows}, nil
}

func dockerMongoDBRoutes(m *http.ServeMux) {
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
}
