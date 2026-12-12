//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

type rabbitMQManagementQueue struct {
	Name       string `json:"name"`
	VHost      string `json:"vhost"`
	Type       string `json:"type"`
	Durable    *bool  `json:"durable"`
	AutoDelete *bool  `json:"auto_delete"`
}

func (queue rabbitMQManagementQueue) matches(want core.RabbitMQQueueDeclaration) bool {
	return queue.Name == want.Name && queue.VHost == want.VHost && queue.Type == want.Type &&
		queue.Durable != nil && *queue.Durable && queue.AutoDelete != nil && !*queue.AutoDelete
}

func rabbitMQManagementPassword(ctx context.Context, containerID string) (string, bool) {
	var config struct {
		ID     string `json:"Id"`
		Config struct {
			Env []string `json:"Env"`
		} `json:"Config"`
	}
	raw, err := dockerRequest(ctx, http.MethodGet, "/containers/"+containerID+"/json", nil, nil, 256<<10)
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &config) != nil || config.ID != containerID {
		return "", false
	}
	var user, password string
	userCount, passwordCount := 0, 0
	for _, value := range config.Config.Env {
		key, content, _ := strings.Cut(value, "=")
		switch key {
		case "RABBITMQ_DEFAULT_USER":
			user, userCount = content, userCount+1
		case "RABBITMQ_DEFAULT_PASS":
			password, passwordCount = content, passwordCount+1
		}
	}
	return password, userCount == 1 && passwordCount == 1 && user == "paneladmin" &&
		len(password) == 64 && core.ValidID(password[:32]) && core.ValidID(password[32:])
}

func declareRabbitMQQueue(ctx context.Context, id string, input core.RabbitMQQueueDeclaration) (core.RabbitMQQueueDeclarationReport, error) {
	var report core.RabbitMQQueueDeclarationReport
	err := withDockerMutation(ctx, func(bound context.Context) error {
		var err error
		report, err = declareRabbitMQQueueUnderLease(bound, id, input)
		return err
	})
	return report, err
}

func declareRabbitMQQueueUnderLease(ctx context.Context, id string, input core.RabbitMQQueueDeclaration) (core.RabbitMQQueueDeclarationReport, error) {
	var report core.RabbitMQQueueDeclarationReport
	if !core.ValidID(id) || !input.Valid() {
		return report, errRabbitMQIdentity
	}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return report, errRabbitMQIdentity
	}
	defer dir.Close()
	raw, info, err := dir.read("metadata.json", 16<<10)
	if err != nil {
		return report, errRabbitMQIdentity
	}
	project, err := rabbitMQProject(raw, id)
	if err != nil || project.HostPort < 1024 || project.HostPort >= 65535 {
		return report, errRabbitMQIdentity
	}
	original, err := inspectRabbitMQ(ctx, project)
	if err != nil || rabbitMQVerifyLoopbackBindings(ctx, original.ID, project) != nil {
		return report, errRabbitMQIdentity
	}
	password, ok := rabbitMQManagementPassword(ctx, original.ID)
	if !ok {
		return report, errors.New("RabbitMQ 原管理凭据无法核对")
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(project.HostPort))
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
			if network != "tcp" || target != address {
				return nil, errRabbitMQIdentity
			}
			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			// Verify the running generation after connecting, before putting
			// management credentials on the socket.
			current, err := inspectRabbitMQ(ctx, project)
			if err != nil || original.ID != current.ID || original.State.rabbitMQProcessState != current.State.rabbitMQProcessState {
				_ = conn.Close()
				return nil, errRabbitMQIdentity
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	path := "http://" + address + "/api/queues/" + url.PathEscape(input.VHost) + "/" + url.PathEscape(input.Name)
	exchange := func(method string, body io.Reader) (rabbitMQManagementQueue, int, error) {
		var queue rabbitMQManagementQueue
		req, err := http.NewRequestWithContext(ctx, method, path, body)
		if err != nil {
			return queue, 0, err
		}
		req.SetBasicAuth("paneladmin", password)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(req)
		if err != nil {
			return queue, 0, errors.New("RabbitMQ 管理接口未能确认结果，请刷新队列")
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			return queue, response.StatusCode, errors.New("RabbitMQ 管理接口拒绝原项目的管理凭据")
		}
		if method != http.MethodGet || response.StatusCode != http.StatusOK {
			return queue, response.StatusCode, nil
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
		if err != nil || len(bodyBytes) > 256<<10 || memcachedDaemonJSON(bodyBytes) != nil || json.Unmarshal(bodyBytes, &queue) != nil {
			return queue, response.StatusCode, errors.New("RabbitMQ 原队列信息无法核对")
		}
		return queue, response.StatusCode, nil
	}
	queue, status, err := exchange(http.MethodGet, nil)
	if err != nil {
		return report, err
	}
	alreadyExists := status == http.StatusOK
	switch status {
	case http.StatusOK:
		if !queue.matches(input) {
			return report, errors.New("同名 RabbitMQ 队列的类型或持久化设置不一致")
		}
	case http.StatusNotFound:
		body, _ := json.Marshal(map[string]any{"durable": true, "auto_delete": false, "arguments": map[string]string{"x-queue-type": input.Type}})
		_, status, err = exchange(http.MethodPut, bytes.NewReader(body))
		if err != nil {
			return report, err
		}
		if status != http.StatusCreated && status != http.StatusNoContent && status != http.StatusOK {
			return report, errors.New("RabbitMQ 拒绝声明队列，请核对虚拟主机和同名队列")
		}
		queue, status, err = exchange(http.MethodGet, nil)
		if err != nil || status != http.StatusOK || !queue.matches(input) {
			return report, errors.New("RabbitMQ 未能核对声明后的队列，请刷新队列")
		}
	default:
		return report, errors.New("RabbitMQ 未能核对当前队列，请刷新后重试")
	}
	current, err := inspectRabbitMQ(ctx, project)
	actual, actualInfo, fileErr := dir.read("metadata.json", 16<<10)
	if err != nil || fileErr != nil || original.ID != current.ID || original.State.rabbitMQProcessState != current.State.rabbitMQProcessState ||
		!sameComposeUpdateFile(info, actualInfo) || !bytes.Equal(raw, actual) {
		return report, errors.New("声明期间 RabbitMQ 项目已变化，请刷新队列")
	}
	return core.RabbitMQQueueDeclarationReport{
		RabbitMQQueueDeclaration: input, ProjectID: id, ObservedAt: core.Now(), AlreadyExists: alreadyExists,
	}, nil
}

func rabbitMQQueueDeclarationRoute(m *http.ServeMux) {
	m.HandleFunc("POST /v1/docker/projects/{id}/rabbitmq-queues", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusBadRequest, map[string]string{"error": "RabbitMQ 项目标识或查询参数无效"})
			return
		}
		var input core.RabbitMQQueueDeclaration
		if !readJSON(w, r, &input) {
			return
		}
		if !input.Valid() {
			respond(w, http.StatusBadRequest, map[string]string{"error": "RabbitMQ 虚拟主机、队列名称或类型无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
		defer cancel()
		report, err := declareRabbitMQQueue(ctx, id, input)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})
}
