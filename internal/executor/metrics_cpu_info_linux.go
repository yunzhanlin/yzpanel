//go:build linux

package executor

import (
	"io"
	"local/panel/internal/core"
	"os"
	"runtime"
)

func sampleCPUInfo(path string) *core.MonitorCPU {
	out := &core.MonitorCPU{LogicalCores: runtime.NumCPU(), SampledAt: core.Now()}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, cpuInfoReadLimit+1))
	if err != nil {
		return out
	}
	if mhz, err := parseCPUFrequencyMHz(string(raw)); err == nil {
		out.FrequencyMHz = &mhz
		out.FrequencySource = "proc_cpuinfo"
	}
	return out
}
