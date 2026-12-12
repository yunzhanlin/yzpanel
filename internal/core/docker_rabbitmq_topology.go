package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const RabbitMQTopologyLimit = 1024

type RabbitMQExchange struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Durable    *bool  `json:"durable"`
	AutoDelete *bool  `json:"auto_delete"`
	Internal   *bool  `json:"internal"`
}

type RabbitMQBinding struct {
	Source      string          `json:"source_name"`
	Destination string          `json:"destination_name"`
	Kind        string          `json:"destination_kind"`
	RoutingKey  string          `json:"routing_key"`
	Arguments   json.RawMessage `json:"arguments"`
}

type RabbitMQTopology struct {
	ProjectID  string             `json:"project_id"`
	ObservedAt string             `json:"observed_at"`
	VHost      string             `json:"virtual_host"`
	Exchanges  []RabbitMQExchange `json:"exchanges"`
	Bindings   []RabbitMQBinding  `json:"bindings"`
}

func (out RabbitMQTopology) ValidRows() bool {
	if out.Exchanges == nil || out.Bindings == nil || len(out.Exchanges) > RabbitMQTopologyLimit || len(out.Bindings) > RabbitMQTopologyLimit {
		return false
	}
	names := make(map[string]bool, len(out.Exchanges))
	for _, exchange := range out.Exchanges {
		if names[exchange.Name] || exchange.Name != "" && !ValidRabbitMQName(exchange.Name) ||
			!ValidRabbitMQName(exchange.Type) || exchange.Durable == nil || exchange.AutoDelete == nil || exchange.Internal == nil {
			return false
		}
		names[exchange.Name] = true
	}
	for _, binding := range out.Bindings {
		if binding.Source != "" && !ValidRabbitMQName(binding.Source) ||
			!ValidRabbitMQName(binding.Destination) && (binding.Destination != "" || binding.Kind != "exchange") ||
			binding.Kind != "queue" && binding.Kind != "exchange" ||
			len(binding.RoutingKey) > 255 || !utf8.ValidString(binding.RoutingKey) ||
			strings.IndexFunc(binding.RoutingKey, unicode.IsControl) >= 0 ||
			len(binding.Arguments) > 16<<10 || !json.Valid(binding.Arguments) {
			return false
		}
	}
	return true
}

func (a *Server) rabbitMQTopology(w http.ResponseWriter, r *http.Request, _ identity) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	vhost, err := RabbitMQQueueVHost(r.URL.RawQuery)
	if !ValidID(id) || err != nil || vhost == "" || r.URL.RawQuery == "" {
		fail(w, http.StatusBadRequest, "RabbitMQ 项目或虚拟主机标识无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 46*time.Second)
	defer cancel()
	var out RabbitMQTopology
	path := "/v1/docker/projects/" + id + "/rabbitmq-topology?" + url.Values{"vhost": {vhost}}.Encode()
	if err := a.Executor.Call(ctx, http.MethodGet, path, nil, &out); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	_, timeErr := time.Parse(time.RFC3339Nano, out.ObservedAt)
	if out.ProjectID != id || out.VHost != vhost || timeErr != nil || !out.ValidRows() {
		fail(w, http.StatusBadGateway, "RabbitMQ 路由拓扑清单无法核对")
		return
	}
	send(w, http.StatusOK, out)
}
