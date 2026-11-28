package core

import (
	"encoding/json"
	"math"
)

// Each interface has its own counters and link identity. Container/bridge
// counters must not be added to the physical interface carrying them again.
type MonitorNetworkCounter struct {
	RX        uint64   `json:"rx"`
	TX        uint64   `json:"tx"`
	SpeedMbps *float64 `json:"speed_mbps"`
	Physical  bool     `json:"physical"`
	Up        bool     `json:"up"`
	Default   bool     `json:"default"`
}

func validMonitorInterface(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func validMonitorUtilization(v MonitorSnapshot) bool {
	const maxCounter = uint64(1<<63 - 1)
	if (v.NetworkRX == nil) != (v.NetworkTX == nil) || v.NetworkRX != nil && (*v.NetworkRX > maxCounter || *v.NetworkTX > maxCounter) {
		return false
	}
	if v.Load1 != nil && (math.IsNaN(*v.Load1) || math.IsInf(*v.Load1, 0) || *v.Load1 < 0 || *v.Load1 > 1e6) {
		return false
	}
	if len(v.DiskBusyMillis) > 128 || len(v.NetworkCounters) > 128 {
		return false
	}
	for name, value := range v.DiskBusyMillis {
		if !validMonitorInterface(name) || value > maxCounter {
			return false
		}
	}
	for name, value := range v.NetworkCounters {
		if !validMonitorInterface(name) || value.RX > maxCounter || value.TX > maxCounter {
			return false
		}
		if value.SpeedMbps != nil && (math.IsNaN(*value.SpeedMbps) || math.IsInf(*value.SpeedMbps, 0) || *value.SpeedMbps <= 0 || *value.SpeedMbps > 1e6) {
			return false
		}
	}
	return true
}

func monitorCounterJSON[T any](values map[string]T) (any, error) {
	if len(values) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(values)
	return string(raw), err
}

// Device addition/removal, counter wrap/reset and a missing member break the
// whole aggregate. A partial set cannot claim that all disks were idle.
func monitorDiskUtilization(previous, current map[string]uint64, seconds float64) *float64 {
	if !(seconds > 0) || math.IsInf(seconds, 0) || len(current) == 0 || len(current) != len(previous) {
		return nil
	}
	var maximum float64
	for name, value := range current {
		old, ok := previous[name]
		if !ok || value < old {
			return nil
		}
		busy := math.Min(100, float64(value-old)*100/(seconds*1000))
		maximum = math.Max(maximum, busy)
	}
	return nullable(maximum)
}

func selectedMonitorInterfaces(values map[string]MonitorNetworkCounter, selected string) map[string]MonitorNetworkCounter {
	out := map[string]MonitorNetworkCounter{}
	if selected != "" {
		if value, ok := values[selected]; ok && value.Up {
			out[selected] = value
		}
		return out
	}
	for name, value := range values {
		if value.Up && value.Physical {
			out[name] = value
		}
	}
	if len(out) == 0 {
		for name, value := range values {
			if value.Up && value.Default {
				out[name] = value
			}
		}
	}
	return out
}

// A configured Mbps value describes the selected interfaces' total bandwidth
// budget. With no override, report the busiest link relative to its own speed.
// Full duplex RX/TX are independent; use the busier direction, not RX+TX.
func monitorNetworkUtilization(previous, current map[string]MonitorNetworkCounter, selected string, budgetMbps, seconds float64) *float64 {
	if !(seconds > 0) || math.IsInf(seconds, 0) || math.IsNaN(budgetMbps) || math.IsInf(budgetMbps, 0) || budgetMbps < 0 || budgetMbps > 1e6 {
		return nil
	}
	old, live := selectedMonitorInterfaces(previous, selected), selectedMonitorInterfaces(current, selected)
	if len(live) == 0 || len(live) != len(old) {
		return nil
	}
	var maximum, rx, tx float64
	for name, value := range live {
		before, ok := old[name]
		if !ok || value.RX < before.RX || value.TX < before.TX {
			return nil
		}
		rxRate, txRate := float64(value.RX-before.RX)/seconds, float64(value.TX-before.TX)/seconds
		rx += rxRate
		tx += txRate
		if budgetMbps == 0 {
			if value.SpeedMbps == nil || before.SpeedMbps == nil || *value.SpeedMbps <= 0 || *value.SpeedMbps != *before.SpeedMbps {
				return nil
			}
			maximum = math.Max(maximum, math.Max(rxRate, txRate)*8*100/(*value.SpeedMbps*1e6))
		}
	}
	if budgetMbps > 0 {
		maximum = math.Max(rx, tx) * 8 * 100 / (budgetMbps * 1e6)
	}
	if math.IsNaN(maximum) || math.IsInf(maximum, 0) || maximum > 1e6 {
		return nil
	}
	return nullable(maximum)
}
