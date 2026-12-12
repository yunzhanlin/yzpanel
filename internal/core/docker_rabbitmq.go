package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const RabbitMQLegacyTemplate = "rabbitmq"
const RabbitMQ440Template = "rabbitmq-440"
const rabbitMQ440AppVersion = "4.4.0-compat1"

const RabbitMQQueueLimit = 1024
const RabbitMQVHostLimit = 256

type RabbitMQQueueRow struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	State          string `json:"state"`
	Durable        *bool  `json:"durable"`
	Ready          *int64 `json:"messages_ready"`
	Unacknowledged *int64 `json:"messages_unacknowledged"`
	Consumers      *int64 `json:"consumers"`
}

type RabbitMQQueueReport struct {
	ProjectID  string             `json:"project_id"`
	ObservedAt string             `json:"observed_at"`
	VHosts     []string           `json:"virtual_hosts"`
	VHost      string             `json:"virtual_host"`
	Queues     []RabbitMQQueueRow `json:"queues"`
}

func ValidRabbitMQName(name string) bool {
	return name != "" && len(name) <= 255 && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsControl) < 0
}

func RabbitMQQueueVHost(raw string) (string, error) {
	if raw == "" {
		return "/", nil
	}
	// An empty selection requests only the virtual host inventory.
	if raw == "vhosts_only=1" {
		return "", nil
	}
	if len(raw) > 1024 {
		return "", errors.New("RabbitMQ 虚拟主机参数无效")
	}
	values, err := url.ParseQuery(raw)
	if err != nil || len(values) != 1 || len(values["vhost"]) != 1 || !ValidRabbitMQName(values.Get("vhost")) {
		return "", errors.New("RabbitMQ 虚拟主机参数无效")
	}
	return values.Get("vhost"), nil
}

// The separate queue query avoids launching two CLI processes in one request.
func RabbitMQQueueScope(raw string) (vhost string, queuesOnly bool, err error) {
	if len(raw) > 1024 {
		return "", false, errors.New("RabbitMQ 虚拟主机参数无效")
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", false, err
	}
	if !values.Has("queues_only") {
		vhost, err := RabbitMQQueueVHost(raw)
		return vhost, false, err
	}
	if len(values) != 2 || len(values["queues_only"]) != 1 || values.Get("queues_only") != "1" ||
		len(values["vhost"]) != 1 || !ValidRabbitMQName(values.Get("vhost")) {
		return "", false, errors.New("RabbitMQ 虚拟主机参数无效")
	}
	return values.Get("vhost"), true, nil
}

func IsRabbitMQTemplate(value string) bool {
	return value == RabbitMQLegacyTemplate || value == RabbitMQ440Template
}

func rabbitMQTemplateImage(template string) string {
	switch template {
	case RabbitMQLegacyTemplate:
		return dockerRabbitMQImage
	case RabbitMQ440Template:
		return dockerRabbitMQ440Image
	}
	return ""
}

func MatchesPanelRabbitMQImage(template, value string) bool {
	return IsRabbitMQTemplate(template) && value == rabbitMQTemplateImage(template)
}

func rabbitMQCompose(id string, port int, password string) string {
	return fmt.Sprintf(`services:
  rabbitmq:
    image: %s
    restart: unless-stopped
    hostname: cloudstack-rabbitmq
    environment:
      RABBITMQ_DEFAULT_USER: paneladmin
      RABBITMQ_DEFAULT_PASS: "%s"
      RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS: "+S 2:2 +SDcpu 1 +SDio 1"
    mem_limit: 512m
    ports:
      - "127.0.0.1:%d:15672"
      - "127.0.0.1:%d:5672"
    volumes:
      - data:/var/lib/rabbitmq
    healthcheck:
      test: ["CMD", "rabbitmq-diagnostics", "-q", "check_running"]
      interval: 15s
      timeout: 20s
      retries: 20
      start_period: 120s
volumes:
  data: {}
`, rabbitMQTemplateImage(id), password, port, port+1)
}

func RabbitMQ440ComposeMatches(content string, port int, password string) bool {
	return port >= 1024 && port < 65535 && len(password) == 64 &&
		dockerIDPattern.MatchString(password) && content == rabbitMQCompose(RabbitMQ440Template, port, password)
}

func originalRabbitMQPassword(content string, port int) (string, bool) {
	const prefix = "\n      RABBITMQ_DEFAULT_PASS: \""
	_, after, exists := strings.Cut(content, prefix)
	password, _, closed := strings.Cut(after, "\"")
	return password, exists && closed && port >= 1024 && port < 65535 &&
		len(password) == 64 && dockerIDPattern.MatchString(password) &&
		content == rabbitMQCompose(RabbitMQLegacyTemplate, port, password)
}

func IsOriginalRabbitMQCompose(content string, port int) bool {
	_, ok := originalRabbitMQPassword(content, port)
	return ok
}

// Migrated projects retain their endpoint, hostname and original credentials.
// Their copied volume was provisioned and verified by the system executor,
// so Compose refers to it as an existing volume and never creates a blank one.
func RabbitMQMigratedCompose(content string, port int, jobID string) (string, error) {
	password, ok := originalRabbitMQPassword(content, port)
	if !ok || !ValidID(jobID) {
		return "", errors.New("RabbitMQ 原配置或迁移任务身份不符")
	}
	target := rabbitMQCompose(RabbitMQ440Template, port, password)
	return strings.TrimSuffix(target, "  data: {}\n") +
		"  data:\n    external: true\n    name: panel_rabbitmq_" + jobID + "\n", nil
}

type RabbitMQQueueDeclaration struct {
	VHost string `json:"virtual_host"`
	Name  string `json:"name"`
	Type  string `json:"type"`
}

func (in RabbitMQQueueDeclaration) Valid() bool {
	return ValidRabbitMQName(in.VHost) && in.VHost != "." && in.VHost != ".." &&
		ValidRabbitMQName(in.Name) && strings.TrimSpace(in.Name) == in.Name &&
		in.Name != "." && in.Name != ".." && !strings.HasPrefix(in.Name, "amq.") &&
		(in.Type == "classic" || in.Type == "quorum")
}

type RabbitMQQueueDeclarationReport struct {
	RabbitMQQueueDeclaration
	ProjectID     string `json:"project_id"`
	AlreadyExists bool   `json:"already_exists"`
	ObservedAt    string `json:"observed_at"`
}

func (a *Server) dockerRabbitMQRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/docker/projects/{id}/rabbitmq-topology", a.authorize(a.rabbitMQTopology))

	m.HandleFunc("POST /api/docker/projects/{id}/rabbitmq-queues", a.authorize(func(w http.ResponseWriter, r *http.Request, user identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !ValidID(id) || r.URL.RawQuery != "" {
			fail(w, http.StatusBadRequest, "RabbitMQ 项目标识或查询参数无效")
			return
		}
		var input RabbitMQQueueDeclaration
		if !decode(w, r, &input) {
			return
		}
		if !input.Valid() {
			fail(w, http.StatusBadRequest, "RabbitMQ 虚拟主机、队列名称或类型无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		var report RabbitMQQueueDeclarationReport
		path := "/v1/docker/projects/" + id + "/rabbitmq-queues"
		if err := a.Executor.Call(ctx, http.MethodPost, path, input, &report); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, report.ObservedAt)
		if report.ProjectID != id || report.RabbitMQQueueDeclaration != input || timeErr != nil {
			fail(w, http.StatusBadGateway, "RabbitMQ 队列声明回执无法核对，请刷新队列")
			return
		}
		result := "success"
		if report.AlreadyExists {
			result = "already_exists"
		}
		_ = a.Store.Audit(user.Username, "docker.rabbitmq.queue.declare", id+"/"+input.VHost+"/"+input.Name, result)
		send(w, http.StatusOK, report)
	}))

	a.rabbitMQMigrationPreflightRoute(m)
	m.HandleFunc("GET /api/docker/projects/{id}/rabbitmq-queues", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		id := r.PathValue("id")
		vhost, queuesOnly, err := RabbitMQQueueScope(r.URL.RawQuery)
		if !ValidID(id) || err != nil {
			fail(w, http.StatusBadRequest, "RabbitMQ 项目或虚拟主机标识无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 57*time.Second)
		defer cancel()
		var result RabbitMQQueueReport
		values := url.Values{"vhost": {vhost}}
		if queuesOnly {
			values.Set("queues_only", "1")
		}
		query := values.Encode()
		if vhost == "" {
			query = "vhosts_only=1"
		}
		route := "/v1/docker/projects/" + id + "/rabbitmq-queues?" + query
		if err := a.Executor.Call(ctx, http.MethodGet, route, nil, &result); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		if result.ProjectID != id || result.VHost != vhost || result.ObservedAt == "" || len(result.VHosts) == 0 ||
			result.Queues == nil || (vhost == "" && len(result.Queues) != 0) ||
			(queuesOnly && (len(result.VHosts) != 1 || result.VHosts[0] != vhost)) {
			fail(w, http.StatusBadGateway, "RabbitMQ 队列报告身份无法核对")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		send(w, http.StatusOK, result)
	}))
}
