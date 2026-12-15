//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcParsingAndPIDReuse(t *testing.T) {
	fields := make([]string, 22)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0], fields[11], fields[12], fields[19], fields[21] = "R", "12", "8", "100", "4"
	proc, err := parseProcStat(42, "42 (nginx worker (test)) "+strings.Join(fields, " "), 4096)
	if err != nil || proc.Name != "nginx worker (test)" || proc.Ticks != 20 || proc.RSS != 16384 {
		t.Fatalf("unexpected process: %+v %v", proc, err)
	}
	read, write, available := parseProcIO("read_bytes: 120\nwrite_bytes: 80\n")
	if read != 120 || write != 80 || !available {
		t.Fatalf("unexpected IO %d %d", read, write)
	}
	before := map[int]procSample{42: {PID: 42, StartTime: 100, Ticks: 20, Read: 120, Write: 80, IOAvailable: true}}
	after := map[int]procSample{42: {PID: 42, Name: "nginx", State: "R", StartTime: 100, Ticks: 25, Read: 220, Write: 100, RSS: 16384, IOAvailable: true}}
	rows := computeProcesses(before, after, 1000, 1100, time.Second)
	if len(rows) != 1 || rows[0].CPUPercent != 5 || rows[0].ReadRate != 100 || rows[0].WriteRate != 20 {
		t.Fatalf("unexpected ranking: %+v", rows)
	}
	after[42] = procSample{PID: 42, StartTime: 200, Ticks: 25}
	rows = computeProcesses(before, after, 1000, 1100, time.Second)
	if rows[0].CPUPercent != 0 || rows[0].ReadRate != 0 {
		t.Fatalf("PID reuse inherited counters: %+v", rows)
	}
}

func TestCountEstablishedTCP(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "net"), 0700); err != nil {
		t.Fatal(err)
	}
	tcp := "sl local_address rem_address st\n0: a b 01\n1: a b 0A\n2: a b 01\n"
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(tcp), 0600); err != nil {
		t.Fatal(err)
	}
	count, err := countEstablishedTCP(root)
	if err != nil || count != 2 {
		t.Fatalf("IPv4 count = %d, %v", count, err)
	}
	if err = os.WriteFile(filepath.Join(root, "net", "tcp6"), []byte("sl local_address rem_address st\n0: a b 01\n"), 0600); err != nil {
		t.Fatal(err)
	}
	count, err = countEstablishedTCP(root)
	if err != nil || count != 3 {
		t.Fatalf("IPv4+IPv6 count = %d, %v", count, err)
	}
	if err = os.Remove(filepath.Join(root, "net", "tcp")); err != nil {
		t.Fatal(err)
	}
	if _, err = countEstablishedTCP(root); err == nil {
		t.Fatal("missing IPv4 table must not look like zero connections")
	}
}

func TestTaskProcAvailabilityDistinguishesActualZeroMissingCountersAndReusedPID(t *testing.T) {
	for _, raw := range []string{"", "read_bytes: 0\n", "read_bytes: 0\nwrite_bytes: bad\n", "read_bytes: 0\nread_bytes: 1\nwrite_bytes: 0\n", "read_bytes: 00\nwrite_bytes: 0\n"} {
		if _, _, known := parseProcIO(raw); known {
			t.Fatal("incomplete/corrupt IO reported as known", raw)
		}
	}
	read, write, known := parseProcIO("read_bytes: 0\nwrite_bytes: 0\n")
	if read != 0 || write != 0 || !known {
		t.Fatal("actual zero IO became unavailable")
	}
	first := map[int]procSample{42: {PID: 42, StartTime: 1, IOAvailable: true}}
	second := map[int]procSample{42: {PID: 42, StartTime: 1, IOAvailable: true}}
	rows := computeProcesses(first, second, 100, 200, time.Second)
	if len(rows) != 1 || !rows[0].CPUAvailable || !rows[0].IOAvailable || rows[0].CPUPercent != 0 || rows[0].ReadRate != 0 || rows[0].StartTime != 1 {
		t.Fatal(rows)
	}
	next := second[42]
	next.StartTime = 2
	second[42] = next
	rows = computeProcesses(first, second, 100, 200, time.Second)
	if rows[0].CPUAvailable || rows[0].IOAvailable || rows[0].StartTime != 2 {
		t.Fatal("reused PID borrowed old counters", rows)
	}
}

func TestTaskActualKernelSnapshotHasMeasuredCPUAndIOSelfRates(t *testing.T) {
	if os.Getenv("PANEL_QA_TASK_REPORT_NATIVE") != "1" {
		t.Skip("explicit actual Root kernel telemetry qualification required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("actual Root telemetry required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	service := &Service{Config: Config{Run: RunCommand}}
	value, err := service.moduleTasks(ctx, "report", core.AppModuleInput{})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, ok := value.(map[string]any)
	if !ok {
		t.Fatal("not an actual process snapshot")
	}
	rawSampleTime, _ := snapshot["sampled_at"].(string)
	sampledAt, timestampErr := time.Parse(time.RFC3339, rawSampleTime)
	interval, intervalOK := snapshot["sample_interval_ms"].(int64)
	if timestampErr != nil || sampledAt.Location() != time.UTC || sampledAt.Before(time.Now().Add(-5*time.Second)) ||
		!intervalOK || interval < 250 || interval > 5000 {
		t.Fatal("snapshot must retain its actual sample time and interval", snapshot["sampled_at"], snapshot["sample_interval_ms"])
	}
	rows, ok := snapshot["processes"].([]map[string]any)
	if !ok || len(rows) == 0 || len(rows) > 500 {
		t.Fatal("actual bounded process rows absent")
	}
	for _, row := range rows {
		if row["pid"] != os.Getpid() {
			continue
		}
		if row["cpu_available"] != true || row["io_available"] != true {
			t.Fatal("actual self counters incorrectly marked unavailable", row)
		}
		for _, key := range []string{"cpu_percent", "read_rate", "write_rate"} {
			v, ok := row[key].(float64)
			if !ok || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				t.Fatal("invalid measured rate", key, row[key])
			}
		}
		if row["start_time"].(uint64) == 0 || row["memory"].(uint64) == 0 {
			t.Fatal("original process identity/RSS missing")
		}
		t.Logf("actual kernel self PID %d has measured CPU %.3f percent, read %.3f bytes/s, write %.3f bytes/s; no process signal requested", os.Getpid(), row["cpu_percent"], row["read_rate"], row["write_rate"])
		return
	}
	t.Fatal("original native self process missing from bounded snapshot")
}

func TestTaskEffectiveUIDAndThreads(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "42")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(strings.Repeat("0 ", 22))
	f[17], f[19] = "7", "100"
	raw := "42 (worker) " + strings.Join(f, " ")
	sample, err := parseProcStat(42, raw, 4096)
	if err != nil || sample.Threads != 7 {
		t.Fatal(sample, err)
	}
	for name, data := range map[string]string{"stat": raw, "status": "Uid:\t1 0 1 1\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if uid := taskEffectiveUID(base, sample); uid == nil || *uid != 0 {
		t.Fatal(uid)
	}
	sample.StartTime++
	if taskEffectiveUID(base, sample) != nil {
		t.Fatal("reused pid")
	}
}

func TestTaskLiveThreadOwner(t *testing.T) {
	samples, _, err := readProcessSample("/proc")
	if err != nil {
		t.Fatal(err)
	}
	sample, ok := samples[os.Getpid()]
	if !ok {
		t.Skip("self outside process sample")
	}
	uid := taskEffectiveUID("/proc", sample)
	if uid == nil || int(*uid) != os.Geteuid() || sample.Threads < 1 {
		t.Fatal("current process identity or thread count mismatch")
	}
	t.Logf("threads=%d, effective UID matched", sample.Threads)
}
