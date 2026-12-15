//go:build linux

package executor

import (
	"bufio"
	"context"
	"errors"
	"local/panel/internal/core"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type procSample struct {
	PID       int
	Threads   uint64
	Name      string
	State     string
	StartTime uint64
	Ticks     uint64
	RSS       uint64
	Read      uint64
	Write     uint64

	IOAvailable bool
}

func (s *Service) monitorProcessRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/monitor/processes", func(w http.ResponseWriter, r *http.Request) {
		sortBy := r.URL.Query().Get("sort")
		if !core.ValidMonitorProcessSort(sortBy) {
			respond(w, 400, map[string]string{"error": "进程排序无效"})
			return
		}
		result := s.sharedProcessSample(r.Context(), collectMonitorProcessSample)
		if r.Context().Err() != nil {
			return
		}
		if result.Err != nil {
			respond(w, 500, map[string]string{"error": "读取进程状态失败"})
			return
		}
		processes := append([]core.MonitorProcess(nil), result.Processes...)
		rankMonitorProcesses(processes, sortBy)
		if len(processes) > 500 {
			processes = processes[:500]
		}
		respond(w, 200, map[string]any{"processes": processes, "tcp_connections": result.TCPConnections, "network_scope": "persistent_established_tcp", "cpu": result.CPU})
	})
}

func collectMonitorProcessSample(ctx context.Context) monitorProcessResult {
	first, totalFirst, err := readProcessSample("/proc")
	if err != nil {
		return monitorProcessResult{Err: err}
	}
	started := time.Now()
	networkFirst := readProcessNetwork(ctx, "/proc", first)
	select {
	case <-ctx.Done():
		return monitorProcessResult{Err: ctx.Err()}
	case <-time.After(250 * time.Millisecond):
	}
	second, totalSecond, err := readProcessSample("/proc")
	if err != nil {
		return monitorProcessResult{Err: err}
	}
	processes := computeProcesses(first, second, totalFirst, totalSecond, time.Since(started))
	networkSecond := readProcessNetwork(ctx, "/proc", second)
	if ctx.Err() != nil {
		return monitorProcessResult{Err: ctx.Err()}
	}
	applyProcessNetwork(processes, networkFirst, networkSecond, first, second)
	result := monitorProcessResult{Processes: processes, CPU: sampleCPUInfo("/proc/cpuinfo")}
	if count, countErr := countEstablishedTCP("/proc"); countErr == nil {
		result.TCPConnections = &count
	}
	return result
}

func countEstablishedTCP(procRoot string) (int, error) {
	count := 0
	for _, name := range []string{"tcp", "tcp6"} {
		file, err := os.Open(filepath.Join(procRoot, "net", name))
		if errors.Is(err, os.ErrNotExist) && name == "tcp6" {
			continue
		}
		if err != nil {
			return 0, err
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 65536)
		rows := 0
		header := false
		for scanner.Scan() {
			rows++
			if rows > 1000000 {
				_ = file.Close()
				return 0, errors.New("TCP socket count exceeds limit")
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) == 0 {
				continue
			}
			if !header {
				if len(fields) < 4 || fields[0] != "sl" || fields[3] != "st" {
					_ = file.Close()
					return 0, errors.New("invalid TCP socket table header")
				}
				header = true
				continue
			}
			if len(fields) < 4 || !strings.HasSuffix(fields[0], ":") || len(fields[3]) != 2 {
				_ = file.Close()
				return 0, errors.New("invalid TCP socket row")
			}
			_, slotErr := strconv.ParseUint(strings.TrimSuffix(fields[0], ":"), 10, 64)
			state, stateErr := strconv.ParseUint(fields[3], 16, 8)
			if slotErr != nil || stateErr != nil || state == 0 {
				_ = file.Close()
				return 0, errors.New("invalid TCP socket row counters")
			}
			if state == 1 {
				count++
			}
		}
		err = scanner.Err()
		_ = file.Close()
		if err != nil {
			return 0, err
		}
		if !header {
			return 0, errors.New("missing TCP socket table header")
		}
	}
	return count, nil
}

func readProcessSample(base string) (map[int]procSample, uint64, error) {
	stat, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return nil, 0, err
	}
	accounting, err := parseCPUAccounting(string(stat))
	if err != nil {
		return nil, 0, err
	}
	total := accounting.Total
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, 0, err
	}
	out := map[int]procSample{}
	for _, entry := range entries {
		if len(out) >= 2000 {
			break
		}
		pid, parseErr := strconv.Atoi(entry.Name())
		if parseErr != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(base, entry.Name(), "stat"))
		if readErr != nil {
			continue
		}
		proc, parseErr := parseProcStat(pid, string(data), uint64(os.Getpagesize()))
		if parseErr != nil {
			continue
		}
		ioData, ioErr := os.ReadFile(filepath.Join(base, entry.Name(), "io"))
		if ioErr == nil {
			proc.Read, proc.Write, proc.IOAvailable = parseProcIO(string(ioData))
		}
		out[pid] = proc
	}
	return out, total, nil
}

func parseProcStat(pid int, data string, pageSize uint64) (procSample, error) {
	var out procSample
	end := strings.LastIndex(data, ")")
	start := strings.Index(data, "(")
	if start < 0 || end <= start || end+1 >= len(data) || !strings.HasPrefix(data, strconv.Itoa(pid)+" (") {
		return out, errors.New("进程状态格式无效")
	}
	fields := strings.Fields(data[end+1:])
	if len(fields) < 22 {
		return out, errors.New("进程状态字段不足")
	}
	userTicks, e1 := strconv.ParseUint(fields[11], 10, 64)
	systemTicks, e2 := strconv.ParseUint(fields[12], 10, 64)
	startTime, e3 := strconv.ParseUint(fields[19], 10, 64)
	rssPages, e4 := strconv.ParseUint(fields[21], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || pageSize == 0 || userTicks > math.MaxUint64-systemTicks || rssPages > math.MaxUint64/pageSize {
		return out, errors.New("进程状态数值无效")
	}
	name := data[start+1 : end]
	if len(name) > 50 {
		name = name[:50]
	}
	// Field 20, relative to state (field 3). Missing counts must not appear as zero.
	threads, err := strconv.ParseUint(fields[17], 10, 32)
	if err != nil {
		threads = 0
	}
	return procSample{PID: pid, Threads: threads, Name: name, State: fields[0], StartTime: startTime, Ticks: userTicks + systemTicks, RSS: rssPages * pageSize}, nil
}

func parseProcIO(data string) (uint64, uint64, bool) {
	if len(data) > 8192 {
		return 0, 0, false
	}
	var read, write uint64
	seen := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "read_bytes:" && fields[0] != "write_bytes:" {
			continue
		}
		if len(fields) != 2 || seen[fields[0]] {
			return 0, 0, false
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != fields[1] {
			return 0, 0, false
		}
		seen[fields[0]] = true
		switch fields[0] {
		case "read_bytes:":
			read = value
		case "write_bytes:":
			write = value
		}
	}
	if len(seen) != 2 {
		return 0, 0, false
	}
	return read, write, true
}

func computeProcesses(before, after map[int]procSample, totalBefore, totalAfter uint64, elapsed time.Duration) []core.MonitorProcess {
	out := []core.MonitorProcess{}
	seconds := elapsed.Seconds()
	for pid, next := range after {
		p := core.MonitorProcess{PID: pid, Name: next.Name, Memory: next.RSS, State: next.State, StartTime: next.StartTime}
		if old, ok := before[pid]; ok && old.StartTime == next.StartTime && seconds > 0 {
			if totalAfter > totalBefore && next.Ticks >= old.Ticks {
				p.CPUPercent = float64(next.Ticks-old.Ticks) * 100 / float64(totalAfter-totalBefore)
				p.CPUAvailable = true
			}
			if old.IOAvailable && next.IOAvailable && next.Read >= old.Read && next.Write >= old.Write {
				p.IOAvailable = true
				p.ReadRate = float64(next.Read-old.Read) / seconds
				p.WriteRate = float64(next.Write-old.Write) / seconds
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPUAvailable != out[j].CPUAvailable {
			return out[i].CPUAvailable
		}
		if out[i].CPUPercent == out[j].CPUPercent {
			return out[i].Memory > out[j].Memory
		}
		return out[i].CPUPercent > out[j].CPUPercent
	})
	return out
}

func rankMonitorProcesses(rows []core.MonitorProcess, sortBy string) {
	score := func(p core.MonitorProcess) float64 {
		switch sortBy {
		case "memory":
			return float64(p.Memory)
		case "disk":
			return p.ReadRate + p.WriteRate
		case "network":
			if p.NetworkState == "measured" && p.NetworkRXRate != nil && p.NetworkTXRate != nil {
				return *p.NetworkRXRate + *p.NetworkTXRate
			}
			return -1
		}
		return p.CPUPercent
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := score(rows[i]), score(rows[j])
		if a == b {
			return rows[i].PID < rows[j].PID
		}
		return a > b
	})
}

func processSnapshotLimits(first, second map[int]procSample, displayed int) map[string]any {
	limited := displayed < len(second)
	return map[string]any{"sample_limit": 2000, "display_limit": 500, "sampled_processes": len(second), "displayed_processes": displayed, "display_limited": limited, "partial": len(first) >= 2000 || len(second) >= 2000 || limited}
}

// This display value is independent of the ownership checks used for signalling.
func taskEffectiveUID(base string, sample procSample) *uint32 {
	if sample.StartTime == 0 {
		return nil
	}
	dir := filepath.Join(base, strconv.Itoa(sample.PID))
	data, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return nil
	}
	var uid *uint32
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line)
		if uid != nil || len(fields) != 5 || fields[0] != "Uid:" {
			return nil
		}
		n, e := strconv.ParseUint(fields[2], 10, 32)
		if e != nil {
			return nil
		}
		value := uint32(n)
		uid = &value
	}
	if uid == nil {
		return nil
	}
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	current, e := parseProcStat(sample.PID, string(stat), uint64(os.Getpagesize()))
	if err != nil || e != nil || sample.StartTime != current.StartTime {
		return nil
	}
	return uid
}
