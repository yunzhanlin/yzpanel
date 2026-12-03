package executor

import (
	"errors"
	"fmt"
	"local/panel/internal/runtimecatalog"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func runtimeBuildTimeout(family string) time.Duration {
	// PHP's complete CLI/FPM and extension build can exceed two hours on a
	// small server. Keep a finite budget without expanding other installers.
	if family == "php" {
		return 4 * time.Hour
	}
	return 110 * time.Minute
}

func buildJobsFor(cpu int, available uint64) int {
	if available == 0 {
		return 1
	}
	if cpu < 1 {
		cpu = 1
	}
	if cpu > 4 {
		cpu = 4
	}
	// Leave capacity for the running panel, websites and database services.
	if available > 0 {
		jobs := 1
		if available > 512<<20 {
			jobs = int((available - (512 << 20)) / (512 << 20))
			if jobs < 1 {
				jobs = 1
			}
		}
		if jobs < cpu {
			cpu = jobs
		}
	}
	return cpu
}

func memoryAvailable(contents []byte) uint64 {
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "MemAvailable:" && fields[2] == "kB" {
			kb, err := strconv.ParseUint(fields[1], 10, 52)
			if err == nil {
				return kb * 1024
			}
		}
	}
	return 0
}

func runtimeBuildJobs() int {
	available, err := runtimeBuildMemory(os.ReadFile)
	if err != nil {
		return 1
	}
	return buildJobsFor(runtime.NumCPU(), available)
}

// Read the actual unified cgroup and its ancestors. The mount root is not
// generally this service's cgroup; reading only its memory.max misses limits
// configured on the installer, its slice, or the containing host workload.
func runtimeBuildMemory(read func(string) ([]byte, error)) (uint64, error) {
	info, err := read("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	available := memoryAvailable(info)
	if available == 0 {
		return 0, errors.New("available memory unknown or exhausted")
	}
	data, err := read("/proc/self/cgroup")
	if err != nil {
		return 0, err
	}
	group := ""
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			group = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if group == "" || !strings.HasPrefix(group, "/") || path.Clean(group) != group || strings.Contains(group, "/../") {
		return 0, errors.New("unified memory cgroup unavailable")
	}
	for {
		base := "/sys/fs/cgroup" + strings.TrimSuffix(group, "/")
		var current uint64
		readCurrent := false
		for _, name := range []string{"memory.high", "memory.max"} {
			limitData, err := read(base + "/" + name)
			if errors.Is(err, os.ErrNotExist) && group == "/" {
				continue
			}
			if err != nil {
				return 0, err
			}
			value := strings.TrimSpace(string(limitData))
			if value == "max" {
				continue
			}
			limit, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return 0, err
			}
			if !readCurrent {
				currentData, err := read(base + "/memory.current")
				if err != nil {
					return 0, err
				}
				current, err = strconv.ParseUint(strings.TrimSpace(string(currentData)), 10, 64)
				if err != nil {
					return 0, err
				}
				readCurrent = true
			}
			free := uint64(0)
			if limit > current {
				free = limit - current
			}
			if free < available {
				available = free
			}
		}
		if group == "/" {
			break
		}
		group = path.Dir(group)
	}
	return available, nil
}

func admitRuntimeBuild(family, extension string, read func(string) ([]byte, error)) (uint64, error) {
	minimum := uint64(256 << 20)
	if family == "php" && extension == "" {
		// The fixed fileinfo/libmagic build has exceeded 1 GiB for one cc1
		// process on a real Debian 12 build. A 512 MiB admission check cannot
		// support this recipe even with only one compiler worker.
		minimum = 1024 << 20
	}
	return admitRuntimeBuildMinimum(minimum, read)
}

// Only these exact reviewed sources use the bounded string-table recipe.
// The two transformed fileinfo targets passed a native 768 MiB cgroup; the
// subsequent full 8.2.35 build's parent recorded a 645 MiB cumulative peak.
// Require 64 MiB beyond that probe budget, not the old integer-table floor.
// This is startup admission only: unit limits, compiler flags and job count
// remain unchanged, and full acceptance is still required for each version.
func boundedPHPBuildSource(r runtimecatalog.Release) bool {
	known, ok := runtimecatalog.Find(r.ID)
	if !ok || known != r || r.Family != "php" || r.ID != "php-"+r.Version || r.URL != "https://www.php.net/distributions/php-"+r.Version+".tar.gz" {
		return false
	}
	// The 8.2 and 8.3 updates ship the same pinned database input as
	// their predecessors. 8.4 and 8.5 use upstream's string tables.
	return runtimecatalog.PHPCompilerWitnessRequired(r)
}

func admitRuntimeReleaseBuild(r runtimecatalog.Release, extension string, read func(string) ([]byte, error)) (uint64, error) {
	if extension == "" && boundedPHPBuildSource(r) {
		return admitRuntimeBuildMinimum(832<<20, read)
	}
	return admitRuntimeBuild(r.Family, extension, read)
}

func admitRuntimeBuildMinimum(minimum uint64, read func(string) ([]byte, error)) (uint64, error) {
	available, err := runtimeBuildMemory(read)
	if err != nil {
		return 0, errors.New("无法确认构建内存余量，已停止本次安装；请检查系统监控和任务资源限制后重试")
	}
	if available < minimum {
		return available, fmt.Errorf("可用构建内存约 %d MiB，低于本次最低启动余量 %d MiB；请释放内存或调整任务资源限制后重试原任务", available>>20, minimum>>20)
	}
	return available, nil
}
