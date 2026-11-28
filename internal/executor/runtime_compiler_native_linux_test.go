//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRuntimeCompilerNativeCollectionAndUnknownChildren(t *testing.T) {
	if os.Getenv("PANEL_QA_RUNTIME_COLLECTION_NATIVE") != "1" {
		t.Skip("explicit confined private Debian12 native service required")
	}
	text, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	path, err := decodeRuntimeCompilerCgroup(string(text))
	if err != nil || !strings.HasPrefix(filepath.Base(path), "panel-own-runtime-m355-") {
		t.Fatal("not this exact private native probe", err)
	}
	base := filepath.Join("/var/cache/panel-build", "native-collection-"+strings.TrimSuffix(filepath.Base(path), ".service"))
	if err := ownedRuntimePath(base, true); err != nil {
		t.Fatal(err)
	}
	if scope, err := beginRuntimeCompilerScope(); err != nil {
		t.Fatal(err)
	} else {
		scope.Close()
	}
	probe := `import json,os,pathlib,subprocess,sys,time
work=pathlib.Path.cwd()
child=r'''import json,os,pathlib,sys,time
identity={}
for line in pathlib.Path('/proc/self/status').read_text().splitlines():
 if line.startswith(('CapInh:','CapPrm:','CapEff:','CapAmb:','NoNewPrivs:')):
  k,v=line.split(':',1);identity[k]=v.strip()
assert os.geteuid()!=0 and all(identity[k]=='0000000000000000' for k in ('CapInh','CapPrm','CapEff','CapAmb')) and identity['NoNewPrivs']=='1'
pathlib.Path(sys.argv[1]).write_text(json.dumps({'pid':os.getpid(),'pgid':os.getpgid(0),'uid':os.geteuid(),'cgroup':pathlib.Path('/proc/self/cgroup').read_text(),'identity':identity}))
time.sleep(60)
'''
children=[]
for name,new_session in (('same-group',False),('new-session',True)):
 children.append(subprocess.Popen(['/usr/bin/python3','-c',child,str(work/(name+'.json'))],start_new_session=new_session,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True))
deadline=time.monotonic()+10
while True:
 try:
  witnesses=[json.loads((work/(name+'.json')).read_text()) for name in ('same-group','new-session')]
  break
 except (FileNotFoundError,json.JSONDecodeError):
  assert all(p.poll() is None for p in children) and time.monotonic()<deadline
  time.sleep(.01)
assert witnesses[0]['pgid']==os.getpgid(0) and witnesses[1]['pgid']==witnesses[1]['pid'] and witnesses[1]['pgid']!=os.getpgid(0)
(work/'ready').write_text('two actual child witnesses')
if sys.argv[1]!='background-success': time.sleep(60)
`
	proofs := []map[string]any{}
	for iteration := 0; iteration < 4; iteration++ {
		for _, mode := range []string{"background-success", "cancel", "deadline"} {
			name := fmt.Sprintf("%02d-%s", iteration, mode)
			work := filepath.Join(base, name)
			if err := os.Mkdir(work, 0777); err != nil {
				t.Fatal(err)
			}
			// Only disposable QA work is public to the unprivileged test builder.
			if err := os.Chmod(work, 0777); err != nil {
				t.Fatal(err)
			}
			timeout := 20 * time.Second
			if mode == "deadline" {
				timeout = 3 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			result := make(chan error, 1)
			log := filepath.Join(base, name+".log")
			go func() { result <- buildCommand(ctx, work, log, "/usr/bin/python3", "-c", probe, mode) }()
			deadline := time.Now().Add(12 * time.Second)
			for {
				if _, err := os.Stat(filepath.Join(work, "ready")); err == nil {
					break
				}
				if time.Now().After(deadline) {
					cancel()
					t.Fatal("real child witnesses missing", <-result)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if mode == "cancel" {
				cancel()
			}
			err := <-result
			cancel()
			if err == nil || mode == "background-success" && !strings.Contains(err.Error(), "后台子进程") || mode == "cancel" && !errors.Is(err, context.Canceled) || mode == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("native completion/cancellation not bounded", mode, err)
			}
			logBytes, readErr := os.ReadFile(log)
			if readErr != nil || !strings.Contains(string(logBytes), "compiler-collection-v2 ") || !strings.Contains(string(logBytes), "compiler-wait pid=") {
				t.Fatal("private collection witnesses missing", readErr)
			}
			children := []map[string]any{}
			for _, leaf := range []string{"same-group", "new-session"} {
				data, err := os.ReadFile(filepath.Join(work, leaf+".json"))
				if err != nil {
					t.Fatal(err)
				}
				var witness struct {
					PID, PGID, UID int
					Cgroup         string
					Identity       map[string]string
				}
				if json.Unmarshal(data, &witness) != nil || witness.PID < 2 || witness.UID == 0 || witness.Cgroup != string(text) {
					t.Fatal("native child identity changed")
				}
				for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
					if witness.Identity[key] != "0000000000000000" {
						t.Fatal("child kept capabilities", key)
					}
				}
				if witness.Identity["NoNewPrivs"] != "1" {
					t.Fatal("child can gain new privileges")
				}
				if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(witness.PID))); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("live child or zombie remains", witness.PID, err)
				}
				var item map[string]any
				json.Unmarshal(data, &item)
				children = append(children, item)
			}
			sum := sha256.Sum256(logBytes)
			proofs = append(proofs, map[string]any{"mode": mode, "iteration": iteration, "collected_and_reaped": true, "children": children, "log_SHA256": hex.EncodeToString(sum[:])})
		}
	}
	// Unknown live processes must not be killed, and an already exited child
	// must not have its wait status consumed during a new command's preflight.
	for _, exited := range []bool{false, true} {
		program := "/usr/bin/sleep"
		args := []string{"60"}
		if exited {
			program = "/usr/bin/true"
			args = nil
		}
		unknown := exec.Command(program, args...)
		if err := unknown.Start(); err != nil {
			t.Fatal(err)
		}
		if exited {
			fd, err := unix.PidfdOpen(unknown.Process.Pid, 0)
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
				n, err := unix.Poll(poll, 10)
				if err != nil {
					t.Fatal(err)
				}
				if n > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("actual exited child missing")
				}
			}
			unix.Close(fd)
		}
		log := filepath.Join(base, fmt.Sprintf("must-not-create-%t.log", exited))
		err := buildCommand(context.Background(), base, log, "/usr/bin/true")
		if err == nil {
			t.Fatal("unknown child admitted")
		}
		if _, err := os.Stat(log); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused command mutated log")
		}
		if !exited {
			if err := unknown.Process.Signal(syscall.Signal(0)); err != nil {
				t.Fatal("unknown live child was signaled", err)
			}
			unknown.Process.Kill()
		}
		waitErr := unknown.Wait()
		if exited && waitErr != nil || !exited && !strings.Contains(fmt.Sprint(waitErr), "killed") {
			t.Fatal("unknown wait status was stolen", waitErr)
		}
	}
	// A failed probe adopted as an ALREADY exited orphan is not an active
	// background compiler. Its numeric exit witness is retained, then drained.
	for _, exitStatus := range []int{0, 37} {
		work := filepath.Join(base, fmt.Sprintf("exited-%d", exitStatus))
		if err := os.Mkdir(work, 0755); err != nil {
			t.Fatal(err)
		}
		script := `import os,pathlib,time
pid=os.fork()
if pid==0:os._exit(int(os.environ['EXIT_STATUS']))
deadline=time.monotonic()+3
while pathlib.Path('/proc',str(pid),'stat').read_text().split()[2]!='Z':
 assert time.monotonic()<deadline
 time.sleep(.001)
os._exit(0)
`
		// The command's controlled arguments carry the status; production does
		// not inherit arbitrary environment values into the build account.
		script = strings.Replace(script, "int(os.environ['EXIT_STATUS'])", strconv.Itoa(exitStatus), 1)
		log := filepath.Join(base, fmt.Sprintf("exited-%d.log", exitStatus))
		if err := buildCommand(context.Background(), work, log, "/usr/bin/python3", "-c", script); err != nil {
			t.Fatal("already exited configure-like probe misclassified", err)
		}
		data, err := os.ReadFile(log)
		if err != nil || !strings.Contains(string(data), "compiler-collection-v2 member_snapshots=0 reaped=1 ") || !strings.Contains(string(data), fmt.Sprintf(" exit=%d signal=0", exitStatus)) {
			t.Fatal("exited orphan wait witness missing", err, string(data))
		}
	}
	proof, err := json.MarshalIndent(map[string]any{"passed": true, "contract": nativeCompilerCollectionContract, "actual_cgroup": path, "cases": proofs, "unknown_live_and_zombie_preserved": true, "already_exited_probe_statuses": []int{0, 37}, "runtime_installed": false, "full_P0_passed": false}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(base, "native-collection-proof.json"), proof, 0600); err != nil {
		t.Fatal(err)
	}
}
