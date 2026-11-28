package executor

import (
	"errors"
	"local/panel/internal/core"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func metricInterfaceName(name string) bool {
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

func monitorDiskBusyCounters(root string) (map[string]uint64, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		if !metricInterfaceName(name) || len(out) >= 128 {
			return nil, errors.New("invalid block device inventory")
		}
		raw, err := os.ReadFile(filepath.Join(root, name, "stat"))
		if err != nil {
			return nil, err
		}
		fields := strings.Fields(string(raw))
		if len(fields) < 11 {
			return nil, errors.New("incomplete block device statistics")
		}
		var busy uint64
		for i, value := range fields[:11] {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return nil, errors.New("invalid block device counter")
			}
			if i == 9 {
				busy = n
			}
		}
		if busy > 1<<63-1 {
			return nil, errors.New("block device counter exceeds storage bound")
		}
		out[name] = busy
	}
	return out, nil
}

func monitorNetworkDeviceCounters(data string) (map[string]core.MonitorNetworkCounter, error) {
	lines := strings.Split(strings.TrimSpace(data), "\n")
	if len(lines) < 2 || !strings.Contains(lines[0], "Receive") || !strings.Contains(lines[0], "Transmit") || strings.Count(lines[1], "bytes") != 2 {
		return nil, errors.New("invalid network device header")
	}
	out := map[string]core.MonitorNetworkCounter{}
	for _, line := range lines[2:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, errors.New("invalid network device row")
		}
		name := strings.TrimSpace(parts[0])
		if name == "lo" {
			continue
		}
		if !metricInterfaceName(name) || len(out) >= 128 {
			return nil, errors.New("invalid network device inventory")
		}
		if _, exists := out[name]; exists {
			return nil, errors.New("duplicate network interface")
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 16 {
			return nil, errors.New("incomplete network counters")
		}
		var value core.MonitorNetworkCounter
		for i, field := range fields[:16] {
			n, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				return nil, errors.New("invalid network counter")
			}
			if i == 0 {
				value.RX = n
			}
			if i == 8 {
				value.TX = n
			}
		}
		if value.RX > 1<<63-1 || value.TX > 1<<63-1 {
			return nil, errors.New("network counter exceeds storage bound")
		}
		out[name] = value
	}
	return out, nil
}

func monitorDefaultInterfaces(data string) map[string]bool {
	out := map[string]bool{}
	minimum := uint64(math.MaxUint64)
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, e1 := strconv.ParseUint(f[3], 16, 32)
		metric, e2 := strconv.ParseUint(f[6], 10, 32)
		if e1 != nil || e2 != nil || flags&1 == 0 || !metricInterfaceName(f[0]) {
			continue
		}
		if metric < minimum {
			clear(out)
			minimum = metric
		}
		if metric == minimum {
			out[f[0]] = true
		}
	}
	return out
}

func monitorNetworkCounters(sysNet, procDev, procRoute string) (map[string]core.MonitorNetworkCounter, error) {
	raw, err := os.ReadFile(procDev)
	if err != nil {
		return nil, err
	}
	out, err := monitorNetworkDeviceCounters(string(raw))
	if err != nil {
		return nil, err
	}
	routes, _ := os.ReadFile(procRoute)
	defaults := monitorDefaultInterfaces(string(routes))
	for name, value := range out {
		base := filepath.Join(sysNet, name)
		flags, readErr := os.ReadFile(filepath.Join(base, "flags"))
		if readErr != nil {
			return nil, readErr
		}
		n, parseErr := strconv.ParseUint(strings.TrimSpace(string(flags)), 0, 32)
		if parseErr != nil {
			return nil, parseErr
		}
		value.Up = n&1 != 0
		value.Default = defaults[name]
		_, physicalErr := os.Stat(filepath.Join(base, "device"))
		value.Physical = physicalErr == nil
		if speed, readErr := os.ReadFile(filepath.Join(base, "speed")); readErr == nil {
			mbps, parseErr := strconv.ParseFloat(strings.TrimSpace(string(speed)), 64)
			if parseErr == nil && !math.IsNaN(mbps) && !math.IsInf(mbps, 0) && mbps > 0 && mbps <= 1e6 {
				value.SpeedMbps = &mbps
			}
		}
		out[name] = value
	}
	return out, nil
}
