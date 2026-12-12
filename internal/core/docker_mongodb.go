package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MongoDBLegacyTemplate = "mongodb"
	MongoDB8038Template   = "mongodb-8038"
	mongoDB8038AppVersion = "8.0.38-compat1"
)

func IsMongoDBTemplate(template string) bool {
	return template == MongoDBLegacyTemplate || template == MongoDB8038Template
}

func mongoDBTemplateImage(template string) string {
	if template == MongoDB8038Template {
		return dockerMongoDB8038Image
	}
	return dockerMongoDBImage
}

// MongoDBKernelCompatibility checks the kernel for the requested pinned recipe.
func MongoDBKernelCompatibility(template string) error {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return errors.New("无法读取当前 Linux 内核版本，不能确认 MongoDB 8.0 兼容性")
	}
	var signature []byte
	if template == MongoDB8038Template && strings.HasPrefix(string(release), "7.0.") {
		kernelBuild, _ := os.ReadFile("/proc/sys/kernel/version")
		if strings.Contains(string(kernelBuild), "Ubuntu") {
			signature, _ = os.ReadFile("/proc/version_signature")
		}
	}
	return mongoDBKernelCompatibilityOn(template, string(release), string(signature))
}

func mongoDBKernelCompatibilityOn(template, release, ubuntuSignature string) error {
	release = strings.TrimSpace(release)
	number := release
	// MongoDB 8.0.37+ reads the upstream patch level from the Ubuntu kernel
	// signature. Only accept the 7.0 branch named by the running kernel.
	if template == MongoDB8038Template && strings.HasPrefix(release, "7.0.") {
		fields := strings.Fields(ubuntuSignature)
		if len(fields) == 3 && fields[0] == "Ubuntu" && strings.HasPrefix(fields[2], "7.0.") {
			number = fields[2]
		}
	}
	if end := strings.IndexAny(number, "-+"); end >= 0 {
		number = number[:end]
	}
	parts := strings.Split(number, ".")
	var version [3]int
	for i := range version {
		if i >= len(parts) {
			return errors.New("无法识别当前 Linux 内核版本，不能确认 MongoDB 8.0 兼容性")
		}
		value, err := strconv.Atoi(parts[i])
		if err != nil || value < 0 {
			return errors.New("无法识别当前 Linux 内核版本，不能确认 MongoDB 8.0 兼容性")
		}
		version[i] = value
	}
	major, minor, patch := version[0], version[1], version[2]
	// The affected range is 6.19 through 7.0.13 inclusive.
	if (major == 6 && minor >= 19) || (major == 7 && minor == 0 && patch < 14) {
		return fmt.Errorf("此 MongoDB 镜像与 Linux 内核 %s 不兼容。需要 Linux 6.19 以前或上游 7.0.14 及以上的内核", release)
	}
	return nil
}

func mongoDBCompose(template string, port int, password string) string {
	health := fmt.Sprintf(`["CMD-SHELL", "mongosh --username paneladmin --password '%s' --authenticationDatabase admin --quiet --eval 'quit(db.adminCommand({ping:1}).ok ? 0 : 2)'"]`, password)
	if template == MongoDB8038Template {
		health = `["CMD", "mongosh", "--quiet", "--eval", "const admin = db.getSiblingDB('admin'); const auth = admin.auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); quit(auth.ok === 1 && admin.runCommand({ping:1}).ok === 1 ? 0 : 2)"]`
	}
	return fmt.Sprintf(`services:
  mongodb:
    image: %s
    restart: unless-stopped
    environment:
      MONGO_INITDB_ROOT_USERNAME: paneladmin
      MONGO_INITDB_ROOT_PASSWORD: "%s"
    ports:
      - "127.0.0.1:%d:27017"
    volumes:
      - data:/data/db
    healthcheck:
      test: %s
      interval: 15s
      timeout: 20s
      retries: 18
      start_period: 60s
volumes:
  data: {}
`, mongoDBTemplateImage(template), password, port, health)
}

func MongoDB8038ComposeMatches(source string, port int, password string) bool {
	return len(password) == 64 && ValidID(password[:32]) && ValidID(password[32:]) &&
		source == mongoDBCompose(MongoDB8038Template, port, password)
}

func MatchesPanelMongoDBImage(template, image string) bool {
	return IsMongoDBTemplate(template) && image == mongoDBTemplateImage(template)
}

const MongoDBDatabaseLimit = 2048

type MongoDBDatabase struct {
	Name            string `json:"name"`
	SizeOnDiskBytes string `json:"size_on_disk_bytes"`
	Empty           *bool  `json:"empty"`
}

type MongoDBDatabaseReport struct {
	ProjectID  string            `json:"project_id"`
	ObservedAt string            `json:"observed_at"`
	Databases  []MongoDBDatabase `json:"databases"`
}

const MongoDBCollectionLimit = 1024

type MongoDBCollection struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type MongoDBCollectionReport struct {
	ProjectID   string              `json:"project_id"`
	Database    string              `json:"database"`
	ObservedAt  string              `json:"observed_at"`
	Collections []MongoDBCollection `json:"collections"`
}

func MongoDBCollectionDatabase(rawQuery string) (string, bool) {
	query, err := url.ParseQuery(rawQuery)
	names := query["database"]
	if err != nil || len(query) != 1 || len(names) != 1 {
		return "", false
	}
	name := names[0]
	return name, validMongoDBDatabaseName(name)
}

func validMongoDBDatabaseName(name string) bool {
	return name != "" && len(name) <= 63 && utf8.ValidString(name) &&
		!strings.ContainsAny(name, ` /\."$`) && strings.IndexFunc(name, unicode.IsControl) < 0
}

type MongoDBCreateCollection struct {
	Database   string `json:"database"`
	Collection string `json:"collection"`
}

func (in MongoDBCreateCollection) Valid() bool {
	database, collection := in.Database, in.Collection
	switch strings.ToLower(database) {
	case "admin", "config", "local":
		return false
	}
	return validMongoDBDatabaseName(database) && !strings.ContainsAny(database, "*<>:|?") &&
		collection != "" && strings.TrimSpace(collection) == collection && len(database)+1+len(collection) <= 255 &&
		utf8.ValidString(collection) && !strings.Contains(collection, "$") &&
		!strings.HasPrefix(strings.ToLower(collection), "system.") && strings.IndexFunc(collection, unicode.IsControl) < 0
}

type MongoDBCreateCollectionReport struct {
	ProjectID     string `json:"project_id"`
	Database      string `json:"database"`
	Collection    string `json:"collection"`
	AlreadyExists bool   `json:"already_exists"`
	ObservedAt    string `json:"observed_at"`
}

func ValidMongoDBCollectionList(rows []MongoDBCollection) bool {
	if rows == nil || len(rows) > MongoDBCollectionLimit {
		return false
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if row.Name == "" || len(row.Name) > 255 || !utf8.ValidString(row.Name) || strings.IndexFunc(row.Name, unicode.IsControl) >= 0 ||
			(row.Type != "collection" && row.Type != "view" && row.Type != "timeseries") || seen[row.Name] {
			return false
		}
		seen[row.Name] = true
	}
	return true
}

type MongoDBRuntimeReport struct {
	ProjectID          string `json:"project_id"`
	ObservedAt         string `json:"observed_at"`
	Version            string `json:"version"`
	Authorization      string `json:"authorization"`
	ContainerBind      string `json:"container_bind"`
	DataPath           string `json:"data_path"`
	StorageEngine      string `json:"storage_engine"`
	UptimeSeconds      int64  `json:"uptime_seconds"`
	Connections        int64  `json:"connections"`
	ConnectionCapacity int64  `json:"connection_capacity"`
}

func (v MongoDBRuntimeReport) valid() bool {
	if v.Authorization != "enabled" && v.Authorization != "disabled" && v.Authorization != "" {
		return false
	}
	for _, value := range []string{v.Version, v.ContainerBind, v.DataPath, v.StorageEngine} {
		if len(value) > 255 || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return false
		}
	}
	return v.Version != "" && v.StorageEngine != "" && v.UptimeSeconds >= 0 && v.Connections >= 0 &&
		v.ConnectionCapacity > 0 && v.ConnectionCapacity >= v.Connections
}

func (a *Server) dockerMongoDBRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/docker/projects/{id}"+mongoDBDocumentRoute, a.authorize(a.mongoDBDocumentPreview))

	m.HandleFunc("GET /api/docker/projects/{id}/mongodb-runtime", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !ValidID(id) || r.URL.RawQuery != "" {
			fail(w, http.StatusBadRequest, "MongoDB 项目标识或查询参数无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		var report MongoDBRuntimeReport
		if err := a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects/"+id+"/mongodb-runtime", nil, &report); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, report.ObservedAt)
		if report.ProjectID != id || timeErr != nil || !report.valid() {
			fail(w, http.StatusBadGateway, "MongoDB 原始运行配置无法核对")
			return
		}
		send(w, http.StatusOK, report)
	}))

	m.HandleFunc("POST /api/docker/projects/{id}/mongodb-collections", a.authorize(func(w http.ResponseWriter, r *http.Request, user identity) {
		w.Header().Set("Cache-Control", "no-store")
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
			fail(w, http.StatusBadRequest, "MongoDB 数据库或集合名称无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		var report MongoDBCreateCollectionReport
		path := "/v1/docker/projects/" + id + "/mongodb-collections"
		if err := a.Executor.Call(ctx, http.MethodPost, path, in, &report); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, report.ObservedAt)
		if report.ProjectID != id || report.Database != in.Database || report.Collection != in.Collection || timeErr != nil {
			fail(w, http.StatusBadGateway, "MongoDB 创建结果身份无法核对，请刷新集合")
			return
		}
		outcome := "success"
		if report.AlreadyExists {
			outcome = "already_exists"
		}
		_ = a.Store.Audit(user.Username, "docker.mongodb.collection.create", id+"/"+in.Database+"/"+in.Collection, outcome)
		send(w, http.StatusOK, report)
	}))

	m.HandleFunc("GET /api/docker/projects/{id}/mongodb-databases", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !ValidID(id) || r.URL.RawQuery != "" {
			fail(w, http.StatusBadRequest, "MongoDB 项目标识或查询参数无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		var report MongoDBDatabaseReport
		if err := a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects/"+id+"/mongodb-databases", nil, &report); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, report.ObservedAt)
		if report.ProjectID != id || timeErr != nil || report.Databases == nil || len(report.Databases) > MongoDBDatabaseLimit {
			fail(w, http.StatusBadGateway, "MongoDB 数据库清单身份无法核对")
			return
		}
		send(w, http.StatusOK, report)
	}))
	m.HandleFunc("GET /api/docker/projects/{id}/mongodb-collections", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		database, valid := MongoDBCollectionDatabase(r.URL.RawQuery)
		if !ValidID(id) || !valid {
			fail(w, http.StatusBadRequest, "MongoDB 项目标识或数据库参数无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
		defer cancel()
		var report MongoDBCollectionReport
		path := "/v1/docker/projects/" + id + "/mongodb-collections?" + url.Values{"database": {database}}.Encode()
		if err := a.Executor.Call(ctx, http.MethodGet, path, nil, &report); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, report.ObservedAt)
		if report.ProjectID != id || report.Database != database || timeErr != nil || !ValidMongoDBCollectionList(report.Collections) {
			fail(w, http.StatusBadGateway, "MongoDB 集合清单身份无法核对")
			return
		}
		send(w, http.StatusOK, report)
	}))

}
