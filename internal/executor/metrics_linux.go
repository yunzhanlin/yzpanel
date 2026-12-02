//go:build linux

package executor

import (
	"encoding/json"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var cpuState struct {
	sync.Mutex
	total, idle uint64
}

func Snapshot() map[string]any {
	out := map[string]any{"os": "Linux", "arch": runtime.GOARCH, "cpu_cores": runtime.NumCPU(),
		"cpu_available": false, "memory_available": false, "disk_percent_available": false}
	hostname, _ := os.Hostname()
	out["hostname"] = hostname
	out["network_addresses"] = networkAddresses()
	var uts syscall.Utsname
	if syscall.Uname(&uts) == nil {
		release := make([]byte, 0, len(uts.Release))
		for _, c := range uts.Release {
			if c == 0 {
				break
			}
			release = append(release, byte(c))
		}
		out["kernel"] = string(release)
	}
	if b, e := os.ReadFile("/etc/os-release"); e == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				out["os"] = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			}
		}
	}
	if b, e := os.ReadFile("/proc/meminfo"); e == nil {
		vals := map[string]uint64{}
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				v, err := strconv.ParseUint(f[1], 10, 64)
				if err == nil && v <= math.MaxUint64/1024 {
					vals[strings.TrimSuffix(f[0], ":")] = v * 1024
				}
			}
		}
		total := vals["MemTotal"]
		available, measured := vals["MemAvailable"]
		if measured && total > 0 && available <= total {
			out["memory_available"] = true
			out["memory_total"] = total
			out["memory_used"] = total - available
			out["memory_percent"] = float64(total-available) * 100 / float64(total)
		}
	}
	if b, e := os.ReadFile("/proc/stat"); e == nil {
		if accounting, err := parseCPUAccounting(string(b)); err == nil {
			total, idle := accounting.Total, accounting.Idle
			cpuState.Lock()
			percent := float64(0)
			if cpuState.total > 0 && total > cpuState.total && idle >= cpuState.idle && idle-cpuState.idle <= total-cpuState.total {
				out["cpu_available"] = true
				percent = (1 - float64(idle-cpuState.idle)/float64(total-cpuState.total)) * 100
			}
			cpuState.total = total
			cpuState.idle = idle
			cpuState.Unlock()
			out["cpu_percent"] = percent
			out["cpu_total"] = total
			out["cpu_idle"] = idle
			out["cpu_user_ticks"] = accounting.User
			out["cpu_system_ticks"] = accounting.System
		}
	}
	if count, err := countEstablishedTCP("/proc"); err == nil {
		out["tcp_connections"] = count
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/srv/panel", &fs) == nil {
		total, used, available := diskUsage(fs)
		out["disk_total"] = total
		out["disk_used"] = used
		out["disk_available"] = available
		if total > 0 {
			out["disk_percent_available"] = true
			out["disk_percent"] = float64(used) * 100 / float64(total)
		}
	}
	if b, e := os.ReadFile("/proc/uptime"); e == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			n, _ := strconv.ParseFloat(f[0], 64)
			out["uptime_seconds"] = n
		}
	}
	if b, e := os.ReadFile("/proc/loadavg"); e == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			out["load"] = strings.Join(f[:3], " / ")
			if n, err := strconv.ParseFloat(f[0], 64); err == nil && n >= 0 && n <= 1e6 && !math.IsNaN(n) && !math.IsInf(n, 0) {
				out["load_1"] = n
			}
		}
	}
	if read, write, ok := blockIOCounters("/sys/block"); ok {
		out["disk_read_bytes"] = read
		out["disk_write_bytes"] = write
	}
	if values, err := monitorDiskBusyCounters("/sys/block"); err == nil && len(values) > 0 {
		out["disk_busy_millis"] = values
	}
	if values, err := monitorNetworkCounters("/sys/class/net", "/proc/net/dev", "/proc/net/route"); err == nil && len(values) > 0 {
		out["network_counters"] = values
		var rx, tx uint64
		complete := true
		for _, value := range values {
			if value.RX > uint64(1<<63-1)-rx || value.TX > uint64(1<<63-1)-tx {
				complete = false
				break
			}
			rx += value.RX
			tx += value.TX
		}
		if complete {
			out["network_rx"] = rx
			out["network_tx"] = tx
		}
	}
	if b, e := os.ReadFile("/proc/sys/kernel/random/boot_id"); e == nil {
		var boot string
		if json.Unmarshal([]byte(`"`+strings.TrimSpace(string(b))+`"`), &boot) == nil {
			out["boot_id"] = boot
		}
	}
	return out
}

func networkAddresses() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return []string{}
	}
	var addresses []net.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if values, err := iface.Addrs(); err == nil {
			addresses = append(addresses, values...)
		}
	}
	return normalizedNetworkAddresses(addresses)
}

func normalizedNetworkAddresses(addresses []net.Addr) []string {
	seen := map[string]bool{}
	for _, address := range addresses {
		if address == nil {
			continue
		}
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if ip.IsGlobalUnicast() && !ip.IsLoopback() {
			seen[ip.String()] = true
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

func diskUsage(fs syscall.Statfs_t) (total, used, available uint64) {
	blockSize := uint64(fs.Bsize)
	total = fs.Blocks * blockSize
	if fs.Bfree <= fs.Blocks {
		used = (fs.Blocks - fs.Bfree) * blockSize
	}
	if fs.Bavail <= fs.Blocks {
		available = fs.Bavail * blockSize
	}
	return
}

func blockIOCounters(root string) (uint64, uint64, bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0, false
	}
	var read, write uint64
	var found bool
	for _, entry := range entries {
		name := entry.Name()
		if !(strings.HasPrefix(name, "sd") || strings.HasPrefix(name, "vd") || strings.HasPrefix(name, "xvd") || strings.HasPrefix(name, "nvme") || strings.HasPrefix(name, "mmcblk")) {
			continue
		}
		contents, readErr := os.ReadFile(filepath.Join(root, name, "stat"))
		if readErr != nil {
			continue
		}
		fields := strings.Fields(string(contents))
		if len(fields) < 7 {
			continue
		}
		readSectors, e1 := strconv.ParseUint(fields[2], 10, 64)
		writeSectors, e2 := strconv.ParseUint(fields[6], 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		read += readSectors * 512
		write += writeSectors * 512
		found = true
	}
	return read, write, found
}
