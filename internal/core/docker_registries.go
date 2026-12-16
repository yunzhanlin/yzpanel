package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (s *Store) migrateDockerRegistries() error {
	const schema = `CREATE TABLE IF NOT EXISTS docker_registries(id TEXT PRIMARY KEY,host TEXT NOT NULL,username TEXT NOT NULL,revision TEXT NOT NULL,secret BLOB NOT NULL,name TEXT NOT NULL,namespace TEXT NOT NULL,note TEXT NOT NULL,UNIQUE(host,username,namespace))`
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var old int
	if e = tx.QueryRow("SELECT count(*) FROM pragma_table_info('docker_registries') WHERE name='id' AND NOT EXISTS(SELECT 1 FROM pragma_table_info('docker_registries') WHERE name='namespace')").Scan(&old); e != nil {
		return e
	}
	if old != 0 {
		if _, e = tx.Exec("ALTER TABLE docker_registries RENAME TO docker_registries_m839"); e != nil {
			return e
		}
	}
	if _, e = tx.Exec(schema); e != nil {
		return e
	}
	if old != 0 {
		if _, e = tx.Exec("INSERT INTO docker_registries SELECT id,host,username,revision,secret,host,'','' FROM docker_registries_m839;DROP TABLE docker_registries_m839"); e != nil {
			return e
		}
	}
	return tx.Commit()
}

type dockerRegistry struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Note      string `json:"note"`
	ID        string `json:"id"`
	Host      string `json:"host"`
	Username  string `json:"username"`
	Revision  string `json:"revision"`
}
type registryInput struct {
	dockerRegistry
	Password   string `json:"password"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	ImageID    string `json:"image_id"`
	Confirm    string `json:"confirm"`
}

type RegistryTransfer struct {
	Action     string `json:"action"`
	Host       string `json:"host"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ImageID    string `json:"image_id"`
}

func ValidRegistryPullReference(ref string) bool {
	host, path, ok := strings.Cut(ref, "/")
	name, tag, tagged := strings.Cut(path, ":")
	return ok && tagged && len(ref) <= 200 && registryHostValid(host) && registryRepo.MatchString(name) && registryTag.MatchString(tag)
}
func (t RegistryTransfer) Valid() bool {
	if !ValidRegistryPullReference(t.Host+"/"+t.Repository+":"+t.Tag) || !registryHostValid(t.Host) || !registryRepo.MatchString(t.Repository) || !registryTag.MatchString(t.Tag) || len(t.Username) > 128 || len(t.Password) > 4096 || (t.Username == "") != (t.Password == "") {
		return false
	}
	return t.Action == "pull" && t.ImageID == "" || t.Action == "push" && strings.HasPrefix(t.ImageID, "sha256:") && registryDigestValid(strings.TrimPrefix(t.ImageID, "sha256:"))
}
func registryHostValid(host string) bool {
	name, port, custom := strings.Cut(host, ":")
	if custom {
		n, e := strconv.Atoi(port)
		if e != nil || n <= 0 || n > 65535 || port != strconv.Itoa(n) {
			return false
		}
	}
	return ValidDomain(name)
}
func (r dockerRegistry) purpose() string {
	return "docker-registry:" + r.ID + "|" + r.Host + "|" + r.Username + "|" + r.Revision
}

var registryRepo = regexp.MustCompile(`^[a-z0-9]+([._/-][a-z0-9]+)*$`)
var registryTag = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)

// Docker Hub uses separate HTTPS requests for authorization and registry access.
func registryHTTPClient() *http.Client {
	client := webhookLoopbackAllowlist(nil).httpClient()
	transport := client.Transport.(*http.Transport)
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 10 * time.Second
	client.Timeout = 18 * time.Second
	return client
}

func registryQuery(ctx context.Context, c *http.Client, item dockerRegistry, password, repo string) ([]string, error) {
	host := item.Host
	hub := host == "docker.io" || host == "registry-1.docker.io"
	if hub {
		host = "registry-1.docker.io"
	}
	endpoint := "https://" + host + "/v2/"
	if repo != "" {
		endpoint += repo + "/tags/list?n=100"
	}
	req, e := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if e != nil {
		return nil, e
	}
	if hub {
		values := url.Values{"service": {"registry.docker.io"}}
		if repo != "" {
			values.Set("scope", "repository:"+repo+":pull")
		}
		auth, _ := http.NewRequestWithContext(ctx, "GET", "https://auth.docker.io/token?"+values.Encode(), nil)
		if item.Username != "" {
			auth.SetBasicAuth(item.Username, password)
		}
		res, e := c.Do(auth)
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		var token struct {
			Token string `json:"token"`
		}
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&token) != nil || token.Token == "" {
			return nil, errors.New("仓库授权失败")
		}
		req.Header.Set("Authorization", "Bearer "+token.Token)
	} else if item.Username != "" {
		req.SetBasicAuth(item.Username, password)
	}
	res, e := c.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("仓库请求失败")
	}
	var out struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(data) > 65536 || json.Unmarshal(data, &out) != nil || !strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
		return nil, errors.New("仓库回执无效")
	}
	if repo == "" {
		if !strings.EqualFold(res.Header.Get("Docker-Distribution-Api-Version"), "registry/2.0") {
			return nil, errors.New("无法确认仓库协议")
		}
		return []string{}, nil
	}
	if out.Name != repo || len(out.Tags) > 100 {
		return nil, errors.New("仓库结果不匹配")
	}
	for _, tag := range out.Tags {
		if !registryTag.MatchString(tag) {
			return nil, errors.New("标签无效")
		}
	}
	return out.Tags, nil
}

func (a *Server) dockerRegistries(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, e := a.Store.UserAccess(u.ID)
	if e != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, 403, "仓库管理限完整主机管理员")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, 400, "不接受查询参数")
		return
	}
	db := a.Store.DB
	if r.Method == "GET" {
		rows, e := db.QueryContext(r.Context(), "SELECT id,host,username,revision,name,namespace,note FROM docker_registries ORDER BY host,username")
		if e != nil {
			fail(w, 503, "读取仓库失败")
			return
		}
		defer rows.Close()
		list := []dockerRegistry{}
		for rows.Next() {
			var v dockerRegistry
			if rows.Scan(&v.ID, &v.Host, &v.Username, &v.Revision, &v.Name, &v.Namespace, &v.Note) != nil {
				fail(w, 503, "仓库记录异常")
				return
			}
			list = append(list, v)
		}
		if rows.Err() != nil {
			fail(w, 503, "读取仓库失败")
			return
		}
		send(w, 200, map[string]any{"registries": list})
		return
	}
	var in registryInput
	if !decode(w, r, &in) {
		return
	}
	action := r.PathValue("action")
	transfer := action == "pull" || action == "push"
	if !transfer && action != "add" && action != "edit" && action != "delete" && action != "check" && action != "tags" {
		fail(w, 400, "未知仓库操作")
		return
	}
	if action == "add" {
		in.ID = ID()
	} else if !ValidID(in.ID) || !ValidID(in.Revision) {
		fail(w, 400, "仓库版本无效")
		return
	}
	if a.Store.Audit(u.Username, "docker.registry."+action, in.ID, "requested") != nil {
		fail(w, 503, "审计不可用")
		return
	}
	result := "failed"
	defer func() { a.Store.Audit(u.Username, "docker.registry."+action, in.ID, result) }()
	if transfer || action == "check" || action == "tags" {
		var enc []byte
		e = db.QueryRow("SELECT host,username,secret,namespace FROM docker_registries WHERE id=? AND revision=?", in.ID, in.Revision).Scan(&in.Host, &in.Username, &enc, &in.Namespace)
		if e != nil || !registryHostValid(in.Host) {
			fail(w, 409, "请刷新仓库列表")
			return
		}
		if (transfer || action == "tags") && in.Namespace != "" && !strings.HasPrefix(in.Repository, in.Namespace+"/") {
			in.Repository = in.Namespace + "/" + in.Repository
		}
		if action == "tags" && (len(in.Repository) > 255 || !registryRepo.MatchString(in.Repository)) {
			fail(w, 400, "镜像名称无效")
			return
		}
		if action == "check" {
			in.Repository = ""
		}
		secret, e := decryptCredential(a.Store.encryptionKey, in.purpose(), enc)
		if e != nil {
			fail(w, 409, "仓库凭据不可用")
			return
		}
		defer clear(secret)
		if transfer {
			op := RegistryTransfer{Action: action, Host: in.Host, Repository: in.Repository, Tag: in.Tag, Username: in.Username, Password: string(secret), ImageID: in.ImageID}
			ref := in.Host + "/" + in.Repository + ":" + in.Tag
			if !op.Valid() || in.Confirm != ref {
				fail(w, 400, "请核对仓库、镜像名称和标签")
				return
			}
			if _, e := registryQuery(r.Context(), registryHTTPClient(), in.dockerRegistry, op.Password, ""); e != nil {
				fail(w, 409, "仓库连接检查未通过，未提交镜像传输")
				return
			}
			var revision string
			if db.QueryRow("SELECT revision FROM docker_registries WHERE id=?", in.ID).Scan(&revision) != nil || revision != in.Revision {
				fail(w, 409, "仓库记录已变化")
				return
			}
			var out struct {
				Image  string `json:"image"`
				Action string `json:"action"`
			}
			if a.Executor == nil || a.Executor.Client == nil {
				fail(w, 503, "执行器不可用")
				return
			}
			transport := *a.Executor.Client
			transport.Timeout = 125 * time.Second
			transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			rpc := ExecutorClient{Client: &transport}
			if rpc.Call(r.Context(), http.MethodPost, "/v1/docker/registry-transfer", op, &out) != nil || out.Image != ref || out.Action != action {
				fail(w, 409, "传输结果未确认，请核对镜像标签、权限和仓库")
				return
			}
			result = "verified"
			send(w, 200, out)
			return
		}
		tags, e := registryQuery(r.Context(), registryHTTPClient(), in.dockerRegistry, string(secret), in.Repository)
		if e != nil {
			if errors.Is(e, errWebhookDestinationDenied) {
				fail(w, 409, "域名解析到非公网地址，请检查仓库 DNS 或代理设置")
				return
			}
			fail(w, 409, "仓库请求失败，请核对 HTTPS 地址、认证方式和访问权限")
			return
		}
		result = "verified"
		send(w, 200, map[string]any{"tags": tags, "repository": in.Repository})
		return
	}
	if action == "delete" {
		res, e := db.Exec("DELETE FROM docker_registries WHERE id=? AND revision=?", in.ID, in.Revision)
		if e != nil {
			fail(w, 503, "仓库删除失败")
			return
		}
		if n, _ := res.RowsAffected(); n != 1 {
			fail(w, 409, "记录已变化")
			return
		}
	} else {
		in.Name = strings.TrimSpace(in.Name)
		if in.Name == "" {
			in.Name = in.Host
		}
		if len([]rune(in.Name)) > 100 || len([]rune(in.Note)) > 256 || strings.ContainsAny(in.Name+in.Note, "\x00\r\n") || len(in.Namespace) > 200 || in.Namespace != "" && !registryRepo.MatchString(in.Namespace) {
			fail(w, 400, "仓库名、命名空间或备注无效")
			return
		}
		if !registryHostValid(in.Host) || len(in.Username) > 128 || strings.TrimSpace(in.Username) != in.Username || strings.ContainsAny(in.Username, ":|\r\n\x00") || len(in.Password) > 4096 || (in.Username == "") != (in.Password == "") {
			fail(w, 400, "请填写有效域名及配套的账号和令牌")
			return
		}
		old := in.Revision
		in.Revision = ID()
		enc, e := encryptCredential(a.Store.encryptionKey, in.purpose(), []byte(in.Password))
		if e != nil {
			fail(w, 503, "凭据加密不可用")
			return
		}
		if action == "add" {
			_, e = db.Exec("INSERT INTO docker_registries(id,host,username,revision,secret,name,namespace,note) VALUES(?,?,?,?,?,?,?,?)", in.ID, in.Host, in.Username, in.Revision, enc, in.Name, in.Namespace, in.Note)
		} else {
			res, err := db.Exec("UPDATE docker_registries SET host=?,username=?,revision=?,secret=?,name=?,namespace=?,note=? WHERE id=? AND revision=?", in.Host, in.Username, in.Revision, enc, in.Name, in.Namespace, in.Note, in.ID, old)
			if err != nil {
				e = err
			} else if n, _ := res.RowsAffected(); n != 1 {
				fail(w, 409, "记录已变化")
				return
			}
		}
		if e != nil {
			fail(w, 409, "仓库账号重复或保存失败")
			return
		}
	}
	result = "completed"
	send(w, 200, map[string]bool{"ok": true})
}
