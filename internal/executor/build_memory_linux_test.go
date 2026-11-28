//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type buildMemoryReceipt struct {
	Available uint64 `json:"available"`
	Physical  uint64 `json:"physical"`
	Error     string `json:"error,omitempty"`
	Jobs      int    `json:"jobs"`
	High      string `json:"high"`
	Max       string `json:"max"`
}

func TestM281BuildBudgetChild(t *testing.T) {
	if os.Getenv("PANEL_M281_BUDGET_CHILD") != "1" {
		t.Skip("private systemd helper")
	}
	mode := os.Getenv("PANEL_M281_BUDGET_MODE")
	available, err := runtimeBuildMemory(os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	group := strings.TrimSpace(strings.TrimPrefix(string(data), "0::"))
	root := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(group, "/"))
	high, err := os.ReadFile(root + "/memory.high")
	if err != nil {
		t.Fatal(err)
	}
	maximum, err := os.ReadFile(root + "/memory.max")
	if err != nil {
		t.Fatal(err)
	}
	r := buildMemoryReceipt{Available: available, Jobs: runtimeBuildJobs(), High: strings.TrimSpace(string(high)), Max: strings.TrimSpace(string(maximum))}
	info, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "MemTotal:" {
			kb, e := strconv.ParseUint(fields[1], 10, 52)
			if e != nil {
				t.Fatal(e)
			}
			r.Physical = kb * 1024
		}
	}
	if mode == "admit-low" || mode == "admit-ok" || mode == "defaults" {
		family := "nginx"
		if mode == "admit-low" || mode == "defaults" {
			family = "php"
		}
		_, admissionErr := admitRuntimeBuild(family, "", os.ReadFile)
		if admissionErr != nil {
			r.Error = admissionErr.Error()
		}
		if (mode == "admit-low") != (admissionErr != nil) {
			t.Fatal("unexpected measured admission", r)
		}
	}
	encoded, _ := json.Marshal(r)
	if err = os.WriteFile(os.Getenv("PANEL_M281_BUDGET_RECEIPT"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if mode == "oom" {
		// The Python allocator exceeds only this fixture's 64 MiB cgroup.
		// OOMPolicy=stop must terminate this helper and its child together.
		cmd := exec.Command("/usr/bin/python3", "-c", "import time; pages=[]\nfor i in range(48):\n pages.append(bytearray(4*1024*1024)); time.sleep(0.05)\ntime.sleep(10)")
		if err = cmd.Run(); err != nil {
			t.Fatal("fixture allocator exited before service manager stop", err)
		}
		t.Fatal("allocator escaped memory limit")
	}
}

func TestRuntimeBuildActualSystemdAdmissionAndOOM(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M281_REAL_BUDGET") != "1" {
		t.Skip("explicit owned Debian12 cgroup acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-recovery595-clean-debian12" && host != "lima-panel-recovery602-clean-debian12" {
		t.Fatal("unexpected fixture host")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(binary, "/var/lib/panel-m281-qa/") {
		t.Fatal("private fixture executable required")
	}
	template, err := os.ReadFile("/var/lib/panel-m281-qa/panel-install@.service")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(template, []byte("ExecStart=/opt/panel/bin/panel-executor --install-job %i")) != 1 {
		t.Fatal("unknown installer template")
	}
	protected := map[string]string{}
	commandFor := func(t *testing.T) func(...string) string {
		return func(args ...string) string {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("owned fixture systemctl: %v %s", err, out)
			}
			return strings.TrimSpace(string(out))
		}
	}
	command := commandFor(t)
	for _, unit := range []string{"panel", "panel-executor", "panel-gateway", "nginx"} {
		pid := command("show", unit, "-p", "MainPID", "--value")
		if pid == "0" {
			t.Fatal("baseline service inactive", unit)
		}
		protected[unit] = pid
	}
	for _, mode := range []string{"defaults", "admit-low", "admit-ok", "success", "oom"} {
		t.Run(mode, func(t *testing.T) {
			command := commandFor(t)
			info, e := os.ReadFile("/proc/meminfo")
			required := uint64(256 << 20)
			if mode == "defaults" {
				required = 1280 << 20
			}
			if mode == "admit-ok" {
				required = 384 << 20
			}
			if e != nil || memoryAvailable(info) < required {
				t.Fatal("insufficient measured headroom for isolated 64MiB fixture", e)
			}
			work, e := os.MkdirTemp("/var/lib/panel-m281-qa", "native-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(work)
			id := core.ID()
			unit := "panel-m281-budget-" + id + ".service"
			file := "/etc/systemd/system/" + unit
			dropdir := file + ".d"
			drop := dropdir + "/90-owned-budget.conf"
			if _, e = os.Lstat(file); !os.IsNotExist(e) {
				t.Fatal("fixture unit exists")
			}
			if _, e = os.Lstat(dropdir); !os.IsNotExist(e) {
				t.Fatal("fixture overrides exist")
			}
			receipt := filepath.Join(work, "receipt.json")
			body := strings.Replace(string(template), "ExecStart=/opt/panel/bin/panel-executor --install-job %i", "ExecStart="+binary+" -test.run=^TestM281BuildBudgetChild$ -test.v", 1)
			body += "\nEnvironment=PANEL_M281_BUDGET_CHILD=1 PANEL_M281_BUDGET_MODE=" + mode + " PANEL_M281_BUDGET_RECEIPT=" + receipt + " GOMAXPROCS=1 GOMEMLIMIT=128MiB\nReadWritePaths=" + work + "\nLimitCORE=0\n"
			high, maximum := "48M", "64M"
			if mode == "admit-ok" {
				high, maximum = "448M", "512M"
			}
			if mode == "oom" {
				// Reach the hard bound directly; a lower soft bound can spend
				// the fixture deadline reclaiming instead of exercising OOM.
				high = maximum
			}
			limits := []byte("[Service]\nMemorySwapMax=0\nTimeoutStartSec=45s\n")
			if mode != "defaults" {
				limits = append(limits, []byte("MemoryHigh="+high+"\nMemoryMax="+maximum+"\n")...)
			}
			if e = os.WriteFile(file, []byte(body), 0644); e != nil {
				t.Fatal(e)
			}
			if e = os.Mkdir(dropdir, 0755); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(drop, limits, 0644); e != nil {
				t.Fatal(e)
			}
			defer func() {
				defer func() {
					if current, e := os.ReadFile(file); e == nil && string(current) == body {
						os.Remove(file)
					} else {
						t.Error("unit changed; retained for inspection")
					}
					if current, e := os.ReadFile(drop); e == nil && bytes.Equal(current, limits) {
						os.Remove(drop)
						os.Remove(dropdir)
					} else {
						t.Error("limits changed; retained for inspection")
					}
					command("daemon-reload")
				}()
				command("stop", unit)
				// Successful oneshots may already have been unloaded. Reset
				// only a unit that still has an actual failed state.
				if command("show", unit, "-p", "ActiveState", "--value") == "failed" {
					command("reset-failed", unit)
				}
			}()
			command("daemon-reload")
			command("start", "--no-block", unit)
			deadline := time.Now().Add(55 * time.Second)
			for {
				active := command("show", unit, "-p", "ActiveState", "--value")
				_, receiptErr := os.Stat(receipt)
				if (active == "inactive" && receiptErr == nil) || active == "failed" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("fixture did not terminate")
				}
				time.Sleep(100 * time.Millisecond)
			}
			result := command("show", unit, "-p", "Result", "--value")
			if mode == "oom" {
				if result != "oom-kill" {
					t.Fatal("actual cgroup OOM not observed", result)
				}
				observed, err := decodeRuntimeInstallUnitObservation(command("show", unit, "--property="+runtimeInstallUnitProperties))
				state, detail := observed.result("running")
				if err != nil || state != "failed" || !strings.Contains(detail, "内存不足") {
					t.Fatal("actual OOM classification lost", observed, state, detail, err)
				}
			} else if result != "success" {
				t.Fatal("fixture failed", result)
			}
			data, e := os.ReadFile(receipt)
			if e != nil {
				t.Fatal("receipt absent", e)
			}
			var got buildMemoryReceipt
			if e = json.Unmarshal(data, &got); e != nil {
				t.Fatal(e)
			}
			want, wantHigh := uint64(64<<20), uint64(48<<20)
			if mode == "admit-ok" {
				want, wantHigh = 512<<20, 448<<20
			}
			if mode == "oom" {
				wantHigh = want
			}
			actual, e := strconv.ParseUint(got.Max, 10, 64)
			actualHigh, highErr := strconv.ParseUint(got.High, 10, 64)
			if mode == "defaults" {
				if e != nil || highErr != nil || got.Physical == 0 || actualHigh >= actual || actual >= got.Physical {
					t.Fatal("default memory bounds not applied", got)
				}
				near := func(a, b uint64) bool {
					if a > b {
						return a-b <= 65536
					}
					return b-a <= 65536
				}
				if !near(actualHigh, got.Physical*3/5) || !near(actual, got.Physical*13/20) {
					t.Fatal("default percentages differ in kernel", got)
				}
			} else if e != nil || highErr != nil || actual != want || actualHigh != wantHigh {
				t.Fatal("operator limit not enforced", got, e)
			}
			if got.Available >= actual || (mode != "defaults" && got.Jobs != 1) {
				t.Fatal("actual cgroup headroom or parallelism ignored", got)
			}
			if mode == "admit-low" && !strings.Contains(got.Error, "重试原任务") {
				t.Fatal("admission failure lost", got)
			}
			t.Log(fmt.Sprintf("actual mode=%s hard=%d available=%d jobs=%d result=%s", mode, actual, got.Available, got.Jobs, result))
		})
	}
	for unit, pid := range protected {
		if command("show", unit, "-p", "MainPID", "--value") != pid {
			t.Error("unrelated service changed", unit)
		}
	}
	client := http.Client{Timeout: 10 * time.Second}
	response, err := client.Get("http://127.0.0.1:19100/api/ready")
	if err != nil {
		t.Fatal("Core readiness lost", err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("Core readiness", response.StatusCode)
	}
}
