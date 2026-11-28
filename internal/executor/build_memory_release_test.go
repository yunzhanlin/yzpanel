package executor

import (
	"errors"
	"local/panel/internal/runtimecatalog"
	"strconv"
	"strings"
	"testing"
)

func TestBoundedPHPAdmissionMatchesExactSourcesAndPreservesHistoricalFloors(t *testing.T) {
	for _, version := range []string{"8.2.35", "8.3.36", "8.4.27", "8.5.12", "8.2.33", "8.3.33", "8.4.25", "8.5.10"} {
		r, ok := runtimecatalog.Find("php-" + version)
		if !ok {
			t.Fatal(version)
		}
		bounded := version == "8.2.35" || version == "8.3.36" || version == "8.4.27" || version == "8.5.12"
		floor := uint64(1024)
		if bounded {
			floor = 832
		}
		for _, mib := range []uint64{512, 768, 831, 832, 904, 1023, 1024, 1300} {
			read := buildMemoryFixture(map[string]string{"/proc/meminfo": "MemAvailable: " + strconv.FormatUint(mib*1024, 10) + " kB\n"})
			t.Run(version+"/"+strconv.FormatUint(mib, 10), func(t *testing.T) {
				available, err := admitRuntimeReleaseBuild(r, "", read)
				if (err != nil) != (mib < floor) || available != mib<<20 {
					t.Fatal("source-specific startup admission", r.ID, available, err)
				}
				if err != nil && !strings.Contains(err.Error(), strconv.FormatUint(floor, 10)+" MiB") {
					t.Fatal("wrong source's diagnostic floor", err)
				}
				if mib <= 1024 && buildJobsFor(32, available) != 1 {
					t.Fatal("admission increased compiler parallelism")
				}
			})
		}
	}
}

func TestBoundedPHPAdmissionRejectsBorrowedSourceAuthorityAndUnknownResources(t *testing.T) {
	r, _ := runtimecatalog.Find("php-8.3.36")
	read := buildMemoryFixture(map[string]string{"/proc/meminfo": "MemAvailable: 925696 kB\n"}) // Actual refused start was about 904 MiB.
	for name, change := range map[string]func(*runtimecatalog.Release){
		"ID":       func(v *runtimecatalog.Release) { v.ID = "php-8.3.360" },
		"family":   func(v *runtimecatalog.Release) { v.Family = "other" },
		"version":  func(v *runtimecatalog.Release) { v.Version = "8.3.36-dev" },
		"source":   func(v *runtimecatalog.Release) { v.URL = "https://example.invalid/php.tar.gz" },
		"digest":   func(v *runtimecatalog.Release) { v.SHA256 = strings.Repeat("0", 64) },
		"metadata": func(v *runtimecatalog.Release) { v.Source += " changed" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := r
			change(&foreign)
			if boundedPHPBuildSource(foreign) {
				t.Fatal("unreviewed source borrowed the bounded recipe")
			}
			if foreign.Family == "php" {
				if _, err := admitRuntimeReleaseBuild(foreign, "", read); err == nil {
					t.Fatal("unreviewed PHP bypassed the historical floor")
				}
			}
		})
	}
	if _, err := admitRuntimeReleaseBuild(r, "", func(string) ([]byte, error) { return nil, errors.New("unavailable") }); err == nil {
		t.Fatal("unknown resources admitted by new source identity")
	}
	unit := "/sys/fs/cgroup/system.slice/system-panel\\x2dinstall.slice/panel-install@owned.service"
	parent := "/sys/fs/cgroup/system.slice/system-panel\\x2dinstall.slice"
	for _, ancestor := range []string{unit, parent, "/sys/fs/cgroup/system.slice"} {
		read := buildMemoryFixture(map[string]string{ancestor + "/memory.high": strconv.FormatUint(1000<<20, 10), ancestor + "/memory.current": strconv.FormatUint(200<<20, 10)})
		if available, err := admitRuntimeReleaseBuild(r, "", read); err == nil || available != 800<<20 {
			t.Fatal("new source ignored an actual ancestor budget", ancestor, available, err)
		}
	}
}

func TestBoundedPHPAdmissionDoesNotChangeExtensionsOrOtherFamilies(t *testing.T) {
	for _, id := range []string{"php-8.3.36", runtimecatalog.Nginx[0].ID, runtimecatalog.Apache[0].ID, runtimecatalog.Redis[0].ID} {
		r, ok := runtimecatalog.Find(id)
		if !ok {
			t.Fatal(id)
		}
		extension := ""
		if r.Family == "php" {
			extension = "redis"
		}
		for _, mib := range []uint64{255, 256, 512} {
			read := buildMemoryFixture(map[string]string{"/proc/meminfo": "MemAvailable: " + strconv.FormatUint(mib*1024, 10) + " kB\n"})
			if _, err := admitRuntimeReleaseBuild(r, extension, read); (err != nil) != (mib < 256) {
				t.Fatal("unrelated recipe floor changed", id, mib, err)
			}
		}
	}
}
