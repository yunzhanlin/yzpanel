//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"math"
	"os"
	"testing"
)

// Opt in only on an explicitly selected Linux acceptance host. No service,
// configuration or installed executable is changed by this read-only sample.
func TestNativeMonitorUtilizationSnapshotRawCounterContract(t *testing.T) {
	if os.Getenv("PANEL_QA_REAL_MONITOR") != "1" {
		t.Skip("real Linux monitoring acceptance host not selected")
	}
	beforeDisk, err := monitorDiskBusyCounters("/sys/block")
	if err != nil {
		t.Fatal(err)
	}
	beforeNet, err := monitorNetworkCounters("/sys/class/net", "/proc/net/dev", "/proc/net/route")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var snapshot core.MonitorSnapshot
	if err = json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal("executor/Core JSON contract", err)
	}
	if len(snapshot.DiskBusyMillis) == 0 || len(snapshot.NetworkCounters) == 0 || snapshot.Load1 == nil || snapshot.NetworkRX == nil || snapshot.NetworkTX == nil {
		t.Fatal("real raw utilization components omitted")
	}
	afterDisk, err := monitorDiskBusyCounters("/sys/block")
	if err != nil {
		t.Fatal(err)
	}
	afterNet, err := monitorNetworkCounters("/sys/class/net", "/proc/net/dev", "/proc/net/route")
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range snapshot.DiskBusyMillis {
		first, ok1 := beforeDisk[name]
		last, ok2 := afterDisk[name]
		if !ok1 || !ok2 || first > value || value > last {
			t.Fatal("raw disk counter not bounded by actual kernel reads", name)
		}
	}
	for name, value := range snapshot.NetworkCounters {
		first, ok1 := beforeNet[name]
		last, ok2 := afterNet[name]
		if !ok1 || !ok2 || first.RX > value.RX || value.RX > last.RX || first.TX > value.TX || value.TX > last.TX {
			t.Fatal("raw network counter not bounded by actual kernel reads", name)
		}
		if value.SpeedMbps != nil && (math.IsNaN(*value.SpeedMbps) || *value.SpeedMbps <= 0) {
			t.Fatal("unknown speed fabricated", name)
		}
	}
}
