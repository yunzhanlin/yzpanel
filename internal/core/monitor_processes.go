package core

import (
	"context"
	"net/http"
	"time"
)

type MonitorProcess struct {
	PID           int      `json:"pid"`
	Name          string   `json:"name"`
	CPUPercent    float64  `json:"cpu_percent"`
	Memory        uint64   `json:"memory"`
	ReadRate      float64  `json:"read_rate"`
	WriteRate     float64  `json:"write_rate"`
	State         string   `json:"state"`
	NetworkRXRate *float64 `json:"network_rx_rate"`
	NetworkTXRate *float64 `json:"network_tx_rate"`
	NetworkState  string   `json:"network_state"`

	CPUAvailable bool   `json:"cpu_available"`
	IOAvailable  bool   `json:"io_available"`
	StartTime    uint64 `json:"start_time"`
}

// CPU facts accompany the live process observation, independently of the
// historical graph buckets. A missing frequency is not a measured zero.
type MonitorCPU struct {
	LogicalCores    int      `json:"logical_cores"`
	FrequencyMHz    *float64 `json:"frequency_mhz"`
	FrequencySource string   `json:"frequency_source,omitempty"`
	SampledAt       string   `json:"sampled_at"`
}

func (a *Server) monitorProcessRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/monitor/processes", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		sortBy := r.URL.Query().Get("sort")
		if !ValidMonitorProcessSort(sortBy) {
			fail(w, 400, "进程排序无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var out struct {
			Processes          []MonitorProcess `json:"processes"`
			NetworkScope       string           `json:"network_scope"`
			TCPConnections     *int             `json:"tcp_connections"`
			CPU                *MonitorCPU      `json:"cpu"`
			Partial            bool             `json:"partial"`
			DisplayLimited     bool             `json:"display_limited"`
			SampleLimit        int              `json:"sample_limit"`
			DisplayLimit       int              `json:"display_limit"`
			SampledProcesses   int              `json:"sampled_processes"`
			DisplayedProcesses int              `json:"displayed_processes"`
		}
		if err := a.Executor.Call(ctx, http.MethodGet, "/v1/monitor/processes?sort="+sortBy, nil, &out); err != nil {
			fail(w, 503, "进程排行暂不可读取")
			return
		}
		if out.Processes == nil {
			out.Processes = []MonitorProcess{}
		}
		send(w, 200, out)
	}))
}

// Query values never become command arguments or filesystem paths.
func ValidMonitorProcessSort(value string) bool {
	switch value {
	case "", "cpu", "memory", "disk", "network":
		return true
	}
	return false
}
