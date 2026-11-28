package core

import (
	"math"
	"testing"
	"time"
)

func TestMonitorDiskUtilizationUsesBusiestDeviceAndPreservesZero(t *testing.T) {
	old := map[string]uint64{"vda": 1000, "vdb": 2000}
	value := monitorDiskUtilization(old, map[string]uint64{"vda": 8500, "vdb": 5000}, 15)
	if value == nil || *value != 50 {
		t.Fatal("busiest disk utilization", value)
	}
	value = monitorDiskUtilization(old, old, 15)
	if value == nil || *value != 0 {
		t.Fatal("measured idle disk is zero")
	}
	for _, current := range []map[string]uint64{nil, {}, {"vda": 8500}, {"vda": 8500, "vdb": 1000}, {"vda": 8500, "vdc": 5000}} {
		if monitorDiskUtilization(old, current, 15) != nil {
			t.Fatal("unknown/reset/device-change was fabricated")
		}
	}
}

func TestMonitorMissingNetworkAndLoadStayUnknownWithoutDiscardingCPU(t *testing.T) {
	s := testStore(t)
	base := time.Unix(1701000000, 0)
	first := monitorFixture(1000, 400, 0, 0, 40, 50, "isolated-components")
	if _, err := s.RecordMonitorSnapshot(base, first); err != nil {
		t.Fatal(err)
	}
	missing := monitorFixture(1300, 460, 0, 0, 40, 50, "isolated-components")
	missing.NetworkRX, missing.NetworkTX, missing.Load1 = nil, nil, nil
	out, err := s.RecordMonitorSnapshot(base.Add(15*time.Second), missing)
	if err != nil || out.CPUPercent == nil || *out.CPUPercent != 80 || out.RXRate != nil || out.TXRate != nil || out.Load1 != nil {
		t.Fatal("missing component contaminated unrelated measurement", out, err)
	}
	var nulls bool
	if err := s.DB.QueryRow(`SELECT network_rx IS NULL AND network_tx IS NULL AND load_1 IS NULL FROM monitor_samples WHERE sampled_at=?`, base.Add(15*time.Second).Unix()).Scan(&nulls); err != nil || !nulls {
		t.Fatal("unknown raw data became zero", err)
	}
	for i := 2; i <= 3; i++ {
		out, err = s.RecordMonitorSnapshot(base.Add(time.Duration(i)*15*time.Second), monitorFixture(uint64(1000+i*300), uint64(400+i*60), 0, 0, 40, 50, "isolated-components"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 && (out.RXRate != nil || out.TXRate != nil) {
			t.Fatal("network reappearance fabricated a baseline")
		}
		if i == 3 && (out.RXRate == nil || out.TXRate == nil || *out.RXRate != 0 || *out.TXRate != 0) {
			t.Fatal("measured zero lost")
		}
	}
}

func TestMonitorNetworkUtilizationExcludesDuplicateVirtualTrafficAndUsesFullDuplex(t *testing.T) {
	makeCounters := func(rx, tx uint64) map[string]MonitorNetworkCounter {
		return map[string]MonitorNetworkCounter{
			"eth0":    {RX: rx, TX: tx, SpeedMbps: nullable(100), Physical: true, Up: true},
			"docker0": {RX: rx * 100, TX: tx * 100, SpeedMbps: nullable(10000), Up: true},
		}
	}
	old, live := makeCounters(0, 0), makeCounters(93_750_000, 93_750_000)
	value := monitorNetworkUtilization(old, live, "", 0, 15)
	if value == nil || *value != 50 {
		t.Fatal("virtual double count or RX+TX sum", value)
	}
	value = monitorNetworkUtilization(old, live, "", 10, 15)
	if value == nil || *value != 500 {
		t.Fatal("configured bandwidth excess must remain visible", value)
	}
}

func TestMonitorNetworkUnknownSpeedCanUseExplicitBandwidthWithoutInventingZero(t *testing.T) {
	old := map[string]MonitorNetworkCounter{"eth0": {Up: true, Default: true}}
	live := map[string]MonitorNetworkCounter{"eth0": {RX: 18_750_000, Up: true, Default: true}}
	if monitorNetworkUtilization(old, live, "", 0, 15) != nil {
		t.Fatal("missing speed claimed known utilization")
	}
	value := monitorNetworkUtilization(old, live, "", 10, 15)
	if value == nil || *value != 100 {
		t.Fatal("explicit VPS bandwidth", value)
	}
	value = monitorNetworkUtilization(old, old, "eth0", 10, 15)
	if value == nil || *value != 0 {
		t.Fatal("measured quiet interface is valid zero")
	}
	if monitorNetworkUtilization(old, live, "missing0", 10, 15) != nil {
		t.Fatal("missing configured interface")
	}
}

func TestMonitorUtilizationRejectsResetTopologyAndInvalidCounters(t *testing.T) {
	old := map[string]MonitorNetworkCounter{"eth0": {RX: 100, TX: 100, SpeedMbps: nullable(100), Up: true, Physical: true}}
	for _, live := range []map[string]MonitorNetworkCounter{
		{"eth0": {RX: 99, TX: 100, SpeedMbps: nullable(100), Up: true, Physical: true}},
		{"eth0": {RX: 100, TX: 100, SpeedMbps: nullable(1000), Up: true, Physical: true}},
		{"eth1": {RX: 100, TX: 100, SpeedMbps: nullable(100), Up: true, Physical: true}},
		{"eth0": {RX: 100, TX: 100, SpeedMbps: nullable(100), Up: false, Physical: true}},
	} {
		if monitorNetworkUtilization(old, live, "", 0, 15) != nil {
			t.Fatal("reset/topology/speed change crossed")
		}
	}
	for _, seconds := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		if monitorDiskUtilization(map[string]uint64{"vda": 1}, map[string]uint64{"vda": 2}, seconds) != nil || monitorNetworkUtilization(old, old, "", 0, seconds) != nil {
			t.Fatal("invalid time interval")
		}
	}
	for _, snapshot := range []MonitorSnapshot{
		{Load1: nullable(math.Inf(1))}, {Load1: nullable(-1)},
		{DiskBusyMillis: map[string]uint64{"../vda": 1}},
		{NetworkCounters: map[string]MonitorNetworkCounter{"eth0": {RX: 1 << 63}}},
		{NetworkCounters: map[string]MonitorNetworkCounter{"eth0": {SpeedMbps: nullable(math.NaN())}}},
	} {
		if validMonitorUtilization(snapshot) {
			t.Fatal("invalid component accepted")
		}
	}
	if !validMonitorUtilization(MonitorSnapshot{Load1: nullable(0), DiskBusyMillis: map[string]uint64{"vda": 0}}) {
		t.Fatal("measured zeros rejected")
	}
}
