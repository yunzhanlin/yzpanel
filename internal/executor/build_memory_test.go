package executor

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

func buildMemoryFixture(values map[string]string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if value, ok := values[name]; ok {
			if value == "<unreadable>" {
				return nil, os.ErrPermission
			}
			return []byte(value), nil
		}
		switch {
		case name == "/proc/meminfo":
			return []byte("MemAvailable: 8388608 kB\n"), nil
		case name == "/proc/self/cgroup":
			return []byte("0::/system.slice/system-panel\\x2dinstall.slice/panel-install@owned.service\n"), nil
		case strings.HasSuffix(name, "/memory.high"), strings.HasSuffix(name, "/memory.max"):
			return []byte("max\n"), nil
		case strings.HasSuffix(name, "/memory.current"):
			return []byte("0\n"), nil
		}
		return nil, os.ErrNotExist
	}
}

func TestBuildMemoryUsesActualServiceAndAncestorLimits(t *testing.T) {
	const mib = uint64(1 << 20)
	unit := "/sys/fs/cgroup/system.slice/system-panel\\x2dinstall.slice/panel-install@owned.service"
	parent := "/sys/fs/cgroup/system.slice/system-panel\\x2dinstall.slice"
	for _, c := range []struct {
		name    string
		values  map[string]string
		want    uint64
		wantErr bool
	}{
		{"physical", nil, 8 << 30, false},
		{"own-hard", map[string]string{unit + "/memory.max": strconv.FormatUint(1024*mib, 10), unit + "/memory.current": strconv.FormatUint(256*mib, 10)}, 768 * mib, false},
		{"own-soft", map[string]string{unit + "/memory.high": strconv.FormatUint(640*mib, 10), unit + "/memory.current": strconv.FormatUint(128*mib, 10)}, 512 * mib, false},
		{"parent", map[string]string{unit + "/memory.max": strconv.FormatUint(2<<30, 10), parent + "/memory.max": strconv.FormatUint(768*mib, 10), parent + "/memory.current": strconv.FormatUint(512*mib, 10)}, 256 * mib, false},
		{"exhausted", map[string]string{unit + "/memory.max": "512", unit + "/memory.current": "513"}, 0, false},
		{"physical-smaller", map[string]string{"/proc/meminfo": "MemAvailable: 131072 kB\n", unit + "/memory.max": "1073741824"}, 128 * mib, false},
		{"container-root", map[string]string{"/proc/self/cgroup": "0::/\n", "/sys/fs/cgroup/memory.max": "1073741824", "/sys/fs/cgroup/memory.current": "805306368"}, 256 * mib, false},
		{"bad-group", map[string]string{"/proc/self/cgroup": "0::/../../other\n"}, 0, true},
		{"legacy-unconfirmed", map[string]string{"/proc/self/cgroup": "5:memory:/unknown\n"}, 0, true},
		{"unreadable", map[string]string{unit + "/memory.max": "<unreadable>"}, 0, true},
		{"bad-counter", map[string]string{unit + "/memory.max": "1073741824", unit + "/memory.current": "invalid"}, 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := runtimeBuildMemory(buildMemoryFixture(c.values))
			if (err != nil) != c.wantErr || (!c.wantErr && got != c.want) {
				t.Fatalf("memory=%d err=%v expected=%d error=%v", got, err, c.want, c.wantErr)
			}
		})
	}
}

func TestBuildAdmissionUsesMeasuredHeadroomAndSafeFallback(t *testing.T) {
	read := buildMemoryFixture(map[string]string{"/proc/meminfo": "MemAvailable: 393216 kB\n"})
	if _, err := admitRuntimeBuild("php", "", read); err == nil || !strings.Contains(err.Error(), "重试原任务") {
		t.Fatal("PHP started without its admission headroom", err)
	}
	if _, err := admitRuntimeBuild("php", "redis", read); err != nil {
		t.Fatal("extension admission incorrectly requires full PHP build headroom", err)
	}
	if _, err := admitRuntimeBuild("nginx", "", read); err != nil {
		t.Fatal(err)
	}
	if _, err := admitRuntimeBuild("php", "", func(string) ([]byte, error) { return nil, errors.New("unavailable") }); err == nil {
		t.Fatal("unknown memory admitted")
	}
	if buildJobsFor(32, 0) != 1 {
		t.Fatal("unknown memory used unrestricted parallelism")
	}
}

func TestFullPHPAdmissionRequiresOneGiBWithoutRaisingOtherRecipeFloors(t *testing.T) {
	for _, mib := range []uint64{512, 800, 1023, 1024, 1300} {
		read := buildMemoryFixture(map[string]string{"/proc/meminfo": "MemAvailable: " + strconv.FormatUint(mib*1024, 10) + " kB\n"})
		if _, err := admitRuntimeBuild("php", "", read); (err != nil) != (mib < 1024) {
			t.Fatal("full PHP admission boundary", mib, err)
		}
		if _, err := admitRuntimeBuild("php", "redis", read); err != nil {
			t.Fatal("extension floor changed", mib, err)
		}
		if _, err := admitRuntimeBuild("nginx", "", read); err != nil {
			t.Fatal("Nginx floor changed", mib, err)
		}
	}
}
