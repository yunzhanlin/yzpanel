//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"local/panel/internal/core"
)

func readRabbitMQTopology(ctx context.Context, id, vhost string) (core.RabbitMQTopology, error) {
	var out core.RabbitMQTopology
	err := withRabbitMQInventory(ctx, id, func(containerID string) error {
		exchanges, err := rabbitMQRead(ctx, containerID, "list_exchanges", "--vhost="+vhost, "name", "type", "durable", "auto_delete", "internal")
		if err != nil {
			return err
		}
		if memcachedDaemonJSON(exchanges) != nil || json.Unmarshal(exchanges, &out.Exchanges) != nil {
			return errors.New("无法读取完整的 RabbitMQ 交换机清单")
		}
		bindings, err := rabbitMQRead(ctx, containerID, "list_bindings", "--vhost="+vhost, "source_name", "destination_name", "destination_kind", "routing_key", "arguments")
		if err != nil {
			return err
		}
		if memcachedDaemonJSON(bindings) != nil || json.Unmarshal(bindings, &out.Bindings) != nil || !out.ValidRows() {
			return errors.New("无法读取完整的 RabbitMQ 路由拓扑")
		}
		if !slices.ContainsFunc(out.Exchanges, func(row core.RabbitMQExchange) bool { return row.Name == "" }) {
			return errors.New("原虚拟主机未返回默认交换机，请刷新清单")
		}
		return nil
	})
	if err != nil {
		return core.RabbitMQTopology{}, err
	}
	slices.SortFunc(out.Exchanges, func(a, b core.RabbitMQExchange) int {
		return strings.Compare(a.Name, b.Name)
	})
	slices.SortStableFunc(out.Bindings, func(a, b core.RabbitMQBinding) int {
		if n := strings.Compare(a.Source, b.Source); n != 0 {
			return n
		}
		if n := strings.Compare(a.Destination, b.Destination); n != 0 {
			return n
		}
		return strings.Compare(a.RoutingKey, b.RoutingKey)
	})
	out.ProjectID, out.VHost, out.ObservedAt = id, vhost, core.Now()
	return out, nil
}

func rabbitMQTopology(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	vhost, err := core.RabbitMQQueueVHost(r.URL.RawQuery)
	if !core.ValidID(id) || err != nil || vhost == "" || r.URL.RawQuery == "" {
		respond(w, http.StatusBadRequest, map[string]string{"error": "RabbitMQ 项目或虚拟主机标识无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 39*time.Second)
	defer cancel()
	out, err := readRabbitMQTopology(ctx, id, vhost)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, out)
}
