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
	"strings"
	"sync"
	"time"

	"local/panel/internal/core"
)

var rabbitMQReadSlots = make(chan struct{}, 3)
var errRabbitMQIdentity = errors.New("无法唯一核对该项目的原 RabbitMQ 容器，请检查项目运行状态")

type rabbitMQVolumeMount struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Driver      string `json:"Driver"`
	Destination string `json:"Destination"`
	Source      string `json:"Source"`
	RW          bool   `json:"RW"`
}

type rabbitMQProcessState struct {
	Status    string `json:"Status"`
	PID       int    `json:"Pid"`
	StartedAt string `json:"StartedAt"`
}

type rabbitMQContainer struct {
	Mounts []rabbitMQVolumeMount `json:"Mounts"`
	ID     string                `json:"Id"`
	Config struct {
		Image    string            `json:"Image"`
		Hostname string            `json:"Hostname"`
		Labels   map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		rabbitMQProcessState
		Health struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

func rabbitMQProject(raw []byte, id string) (composeMetadata, error) {
	var value composeMetadata
	if !core.ValidID(id) || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &value) != nil || value.ID != id ||
		value.Engine != "panel_"+id[:12] || !core.IsRabbitMQTemplate(value.TemplateID) || value.Services != 1 ||
		!dockerResourceNamePattern.MatchString(value.Name) {
		return value, errRabbitMQIdentity
	}
	return value, nil
}

func inspectRabbitMQ(ctx context.Context, project composeMetadata) (rabbitMQContainer, error) {
	var result rabbitMQContainer
	filters, _ := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + project.Engine}})
	var rows []struct {
		ID string `json:"Id"`
	}
	if _, err := dockerRequest(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(filters)), nil, &rows, 256<<10); err != nil ||
		len(rows) != 1 || !core.ValidDockerContainerID(rows[0].ID) {
		return result, errRabbitMQIdentity
	}
	id := rows[0].ID
	raw, err := dockerRequest(ctx, http.MethodGet, "/containers/"+id+"/json", nil, nil, 256<<10)
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &result) != nil ||
		result.ID != id || result.Config.Labels["com.docker.compose.project"] != project.Engine ||
		result.Config.Labels["com.docker.compose.service"] != "rabbitmq" ||
		!strings.EqualFold(result.Config.Labels["com.docker.compose.oneoff"], "false") ||
		!core.MatchesPanelRabbitMQImage(project.TemplateID, result.Config.Image) || result.State.Status != "running" || result.State.PID < 1 {
		return result, errRabbitMQIdentity
	}
	if _, err := time.Parse(time.RFC3339Nano, result.State.StartedAt); err != nil {
		return result, errRabbitMQIdentity
	}
	return result, nil
}

func rabbitMQMigrationRead(ctx context.Context, id string, args ...string) ([]byte, error) {
	// The broker RPC still has a six-second deadline. Allow additional time
	// for starting its CLI on a slower host during a migration health check.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return rabbitMQRead(ctx, id, args...)
}

// Queue reports share one deadline across the complete observation. An
// individual CLI can use the remaining time when process startup is slow.
func rabbitMQRead(ctx context.Context, id string, args ...string) ([]byte, error) {
	// The selected name is a single positional argument. No shell, published
	// port, network password, CLI node override or client-defined command.
	// Keep the short-lived CLI from sizing Erlang schedulers to the entire host
	// when it shares the broker's memory and CPU resources.
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", append(
		[]string{"--host", "unix:///run/docker.sock", "exec", "--user", "rabbitmq", "--env", "HOME=/var/lib/rabbitmq",
			"--env", "RABBITMQ_CTL_ERL_ARGS=+S 2:2 +SDcpu 1 +SDio 1", id,
			"rabbitmqctl", "--quiet", "--timeout", "6", "--formatter", "json"}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	out, stderr := &boundedBuffer{max: 256 << 10}, &boundedBuffer{max: 2048}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, stderr, time.Second
	if !core.ValidDockerContainerID(id) {
		return nil, errRabbitMQIdentity
	}
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return nil, errors.New("RabbitMQ 未能返回队列数据，请核对服务状态后重试")
	}
	if out.truncated {
		return nil, errors.New("RabbitMQ 查询超出报告容量，无法提供完整结果")
	}
	return out.Bytes(), nil
}

func rabbitMQVHosts(raw []byte) ([]string, error) {
	var rows []struct {
		Name string `json:"name"`
	}
	if memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &rows) != nil || len(rows) == 0 || len(rows) > core.RabbitMQVHostLimit {
		return nil, errors.New("无法读取完整的 RabbitMQ 虚拟主机清单")
	}
	names := make([]string, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if !core.ValidRabbitMQName(row.Name) || seen[row.Name] {
			return nil, errors.New("RabbitMQ 虚拟主机清单包含无效或重复名称")
		}
		seen[row.Name] = true
		names = append(names, row.Name)
	}
	slices.Sort(names)
	return names, nil
}

func rabbitMQQueues(raw []byte) ([]core.RabbitMQQueueRow, error) {
	var rows []core.RabbitMQQueueRow
	if memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > core.RabbitMQQueueLimit {
		return nil, errors.New("无法读取完整的 RabbitMQ 队列清单")
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if !core.ValidRabbitMQName(row.Name) || seen[row.Name] || !core.ValidRabbitMQName(row.Type) ||
			!core.ValidRabbitMQName(row.State) || row.Durable == nil ||
			row.Ready != nil && *row.Ready < 0 || row.Unacknowledged != nil && *row.Unacknowledged < 0 ||
			row.Consumers != nil && *row.Consumers < 0 {
			return nil, errors.New("RabbitMQ 队列报告包含无效字段")
		}
		seen[row.Name] = true
	}
	slices.SortFunc(rows, func(a, b core.RabbitMQQueueRow) int { return strings.Compare(a.Name, b.Name) })
	return rows, nil
}

func withRabbitMQInventory(ctx context.Context, id string, read func(string) error) error {
	select {
	case rabbitMQReadSlots <- struct{}{}:
		defer func() { <-rabbitMQReadSlots }()
	default:
		return errors.New("RabbitMQ 队列读取繁忙，请稍后刷新")
	}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return errRabbitMQIdentity
	}
	defer dir.Close()
	raw, info, err := dir.read("metadata.json", 16<<10)
	if err != nil {
		return errRabbitMQIdentity
	}
	project, err := rabbitMQProject(raw, id)
	if err != nil {
		return err
	}
	before, err := inspectRabbitMQ(ctx, project)
	if err != nil {
		return err
	}
	if err := read(before.ID); err != nil {
		return err
	}
	after, err := inspectRabbitMQ(ctx, project)
	current, currentInfo, fileErr := dir.read("metadata.json", 16<<10)
	if err != nil || fileErr != nil || before.ID != after.ID || before.State.rabbitMQProcessState != after.State.rabbitMQProcessState ||
		!sameComposeUpdateFile(info, currentInfo) || !bytes.Equal(raw, current) {
		return errors.New("读取期间 RabbitMQ 项目已变化，请重新刷新")
	}
	return nil
}

func readRabbitMQQueueReport(ctx context.Context, id, vhost string, queuesOnly bool) (core.RabbitMQQueueReport, error) {
	var report core.RabbitMQQueueReport
	err := withRabbitMQInventory(ctx, id, func(containerID string) error {
		names := []string{vhost}
		if !queuesOnly {
			hosts, err := rabbitMQRead(ctx, containerID, "list_vhosts", "name")
			if err != nil {
				return err
			}
			names, err = rabbitMQVHosts(hosts)
			if err != nil {
				return err
			}
		}
		report.VHosts, report.VHost, report.Queues = names, vhost, []core.RabbitMQQueueRow{}
		if vhost != "" && slices.Contains(names, vhost) {
			output, err := rabbitMQRead(ctx, containerID, "list_queues", "--vhost="+vhost, "name", "type",
				"state", "durable", "messages_ready", "messages_unacknowledged", "consumers")
			if err != nil {
				return err
			}
			report.Queues, err = rabbitMQQueues(output)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return report, err
	}
	report.ProjectID, report.ObservedAt = id, core.Now()
	return report, nil
}

type rabbitMQQueueKey struct {
	project    string
	vhost      string
	queuesOnly bool
}

type rabbitMQQueueRead struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	report  core.RabbitMQQueueReport
	err     error
}

type rabbitMQQueueReads struct {
	mu     sync.Mutex
	active map[rabbitMQQueueKey]*rabbitMQQueueRead
}

func (q *rabbitMQQueueReads) read(ctx context.Context, key rabbitMQQueueKey,
	load func(context.Context, string, string) (core.RabbitMQQueueReport, error),
) (core.RabbitMQQueueReport, error) {
	if err := ctx.Err(); err != nil {
		return core.RabbitMQQueueReport{}, err
	}
	q.mu.Lock()
	current := q.active[key]
	if current == nil {
		if q.active == nil {
			q.active = make(map[rabbitMQQueueKey]*rabbitMQQueueRead)
		}
		// The fixed query depends only on the validated project and vhost.
		// Keep its own deadline so one departing caller cannot cancel other readers.
		shared, cancel := context.WithTimeout(context.Background(), 52*time.Second)
		current = &rabbitMQQueueRead{done: make(chan struct{}), cancel: cancel}
		q.active[key] = current
		go func() {
			defer cancel()
			current.report, current.err = load(shared, key.project, key.vhost)
			q.mu.Lock()
			if q.active[key] == current {
				delete(q.active, key)
			}
			close(current.done)
			q.mu.Unlock()
		}()
	}
	current.waiters++
	q.mu.Unlock()

	select {
	case <-ctx.Done():
		q.mu.Lock()
		if q.active[key] == current {
			current.waiters--
			if current.waiters == 0 {
				delete(q.active, key)
				current.cancel()
			}
		}
		q.mu.Unlock()
		return core.RabbitMQQueueReport{}, ctx.Err()
	case <-current.done:
		return current.report, current.err
	}
}

func dockerRabbitMQRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/docker/projects/{id}/rabbitmq-topology", rabbitMQTopology)
	rabbitMQQueueDeclarationRoute(m)
	rabbitMQMigrationPreflightRoute(m)
	var queues rabbitMQQueueReads
	m.HandleFunc("GET /v1/docker/projects/{id}/rabbitmq-queues", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		vhost, queuesOnly, err := core.RabbitMQQueueScope(r.URL.RawQuery)
		if !core.ValidID(id) || err != nil {
			respond(w, 400, map[string]string{"error": "RabbitMQ 项目或虚拟主机标识无效"})
			return
		}
		report, err := queues.read(r.Context(), rabbitMQQueueKey{project: id, vhost: vhost, queuesOnly: queuesOnly},
			func(ctx context.Context, project, name string) (core.RabbitMQQueueReport, error) {
				return readRabbitMQQueueReport(ctx, project, name, queuesOnly)
			})
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, report)
	})
}
