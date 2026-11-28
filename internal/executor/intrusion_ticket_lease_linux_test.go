//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func intrusionTicketPublicationFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, intrusionBackendProgram, intrusionTicketBinding) {
	t.Helper()
	s, lock, g, program, _ := intrusionBackendObserverFixture(t)
	if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, program); err != nil {
		t.Fatal(err)
	}
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err != nil {
		t.Fatal(err)
	}
	binding, err := s.publishIntrusionTicketAction(context.Background(), lock, g, raw)
	if err != nil {
		t.Fatal(err)
	}
	return s, lock, g, raw, program, binding
}

func intrusionTicketTestSH(t *testing.T, s *Service, g intrusionBackendGuard) *os.File {
	t.Helper()
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "dispatch.lock")
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_SH); err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestIntrusionTicketLeasePublicationRequiresOriginalArmAndStage(t *testing.T) {
	s, lock, g := intrusionBackendGuardFixture(t)
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.publishIntrusionTicketAction(context.Background(), lock, g, raw); err == nil {
		t.Fatal("published without original arm")
	}
	if _, err = os.Lstat(filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unarmed publication wrote state", err)
	}
	s, lock, g, raw, _, binding := intrusionTicketPublicationFixture(t)
	root, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Lstat("dispatch.lock")
	if err != nil || !intrusionTicketLeaseInfo(info, binding) {
		t.Fatal("original empty sealed lease", err)
	}
	before, err := root.ReadFile("binding.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.publishIntrusionTicketAction(context.Background(), lock, g, raw); err == nil {
		t.Fatal("replayed publication repaired original attempt")
	}
	after, err := root.ReadFile("binding.json")
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("original publication changed", err)
	}
	entries, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer entries.Close()
	names, err := entries.Readdirnames(-1)
	if err != nil || len(names) != 3 {
		t.Fatal("not exact publication files", names, err)
	}
}

func TestIntrusionTicketLeaseDrainWaitsForOriginalWorkAndRetainsEX(t *testing.T) {
	s, lock, g, raw, _, _ := intrusionTicketPublicationFixture(t)
	held := intrusionTicketTestSH(t, s, g)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if fd, err := s.drainIntrusionTicketDispatch(ctx, lock, g, raw); !errors.Is(err, context.DeadlineExceeded) || fd != nil {
		if fd != nil {
			fd.Close()
		}
		t.Fatal("active SH treated as drained", err)
	}
	held.Close()
	exclusive, err := s.drainIntrusionTicketDispatch(context.Background(), lock, g, raw)
	if err != nil || exclusive == nil {
		t.Fatal("original work did not drain", err)
	}
	defer exclusive.Close()
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "dispatch.lock")
	late, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	if err = unix.Flock(int(late.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
		t.Fatal("late work entered while observer owns EX", err)
	}
}

func TestIntrusionTicketLeaseRejectsReplacementAndIncompletePublication(t *testing.T) {
	for _, kind := range []string{"replacement-inode", "symlink", "fifo", "content", "mode", "binding", "module", "missing-module", "arm"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, _, _ := intrusionTicketPublicationFixture(t)
			held := intrusionTicketTestSH(t, s, g)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			path := filepath.Join(base, "dispatch.lock")
			switch kind {
			case "replacement-inode", "symlink", "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				var err error
				if kind == "replacement-inode" {
					err = os.WriteFile(path, nil, 0600)
				} else if kind == "symlink" {
					err = os.Symlink("absent", path)
				} else {
					err = unix.Mkfifo(path, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
			case "content":
				if err := os.WriteFile(path, []byte("unknown"), 0600); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "binding":
				if err := os.WriteFile(filepath.Join(base, "binding.json"), []byte("partial original"), 0600); err != nil {
					t.Fatal(err)
				}
			case "module":
				if err := os.WriteFile(filepath.Join(base, "ticket-action.py"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-module":
				if err := os.Remove(filepath.Join(base, "ticket-action.py")); err != nil {
					t.Fatal(err)
				}
			case "arm":
				if err := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionBackendRecoveryDirectory, intrusionBackendOperationName(g), "arm.json"), []byte("unknown original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if fd, err := s.drainIntrusionTicketDispatch(ctx, lock, g, raw); err == nil || errors.Is(err, context.DeadlineExceeded) || fd != nil {
				if fd != nil {
					fd.Close()
				}
				t.Fatal("unsafe named inode/publication accepted or waited as original", err)
			}
			held.Close()
		})
	}
}

func TestIntrusionTicketLeaseObserverFencesBeforeDrainAndCachedReadStillDrains(t *testing.T) {
	s, lock, g, raw, program, _ := intrusionTicketPublicationFixture(t)
	held := intrusionTicketTestSH(t, s, g)
	lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type observed struct {
		value intrusionBackendObserverRecord
		err   error
	}
	done := make(chan observed, 1)
	validate := func(context.Context, intrusionBackendArm) error { return nil } // constructed unit adapter only
	go func() {
		r, e := s.observeIntrusionBackendAt(ctx, g.ID, g.Attempt, program, validate)
		done <- observed{r, e}
	}()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendRecoveryDirectory, intrusionBackendOperationName(g))
	fence := filepath.Join(base, "fence.json")
	observation := filepath.Join(base, "observation.json")
	until := time.Now().Add(time.Second)
	for {
		if _, e := os.Stat(fence); e == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("fence was not published before waiting")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Lstat(observation); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("observation published while original server SH active", err)
	}
	select {
	case r := <-done:
		t.Fatal("observer returned before drain", r.err)
	default:
	}
	held.Close()
	first := <-done
	if first.err != nil || first.value.State != "needs_attention" {
		t.Fatal("drained observation", first.err, first.value)
	}
	saved, err := os.ReadFile(observation)
	if err != nil {
		t.Fatal(err)
	}
	held = intrusionTicketTestSH(t, s, g)
	short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err = s.observeIntrusionBackendAt(short, g.ID, g.Attempt, program, validate)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("cached observation bypassed active original work", err)
	}
	held.Close()
	again, err := s.observeIntrusionBackendAt(context.Background(), g.ID, g.Attempt, program, validate)
	after, _ := os.ReadFile(observation)
	if err != nil || again != first.value || !bytes.Equal(saved, after) {
		t.Fatal("cached receipt changed", err)
	}
	_, pending, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(pending, raw) {
		t.Fatal("observer changed original pending", err)
	}
	if err = os.Remove(fence); err != nil {
		t.Fatal(err)
	}
	if _, err = s.observeIntrusionBackendAt(context.Background(), g.ID, g.Attempt, program, validate); err == nil {
		t.Fatal("cached receipt repaired a missing fence")
	}
	if _, err = os.Lstat(fence); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing fence was rewritten", err)
	}
}

func TestIntrusionTicketLeaseOrphanNamespaceIsNotUnpublished(t *testing.T) {
	s, lock, g, program, _ := intrusionBackendObserverFixture(t)
	if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, program); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	r, err := s.observeIntrusionBackendAt(context.Background(), g.ID, g.Attempt, program, func(context.Context, intrusionBackendArm) error { return nil })
	if err != nil || r.State != "needs_attention" {
		t.Fatal("orphan ticket evidence classified as no dispatch", err, r)
	}
}

func TestIntrusionTicketLeasePythonSHInterop(t *testing.T) {
	for _, kind := range []string{"normal-return", "holder-death"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, _, _ := intrusionTicketPublicationFixture(t)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			// Actual production method AST and real Python flock/Go flock. The
			// callback is a source fixture, NOT Fail2ban or a native action.
			script := `import ast,fcntl,json,os,pathlib,stat,sys,threading,time
tree=ast.parse(sys.stdin.read());wanted={'_panel_read_file','_panel_lease_check','_panel_open_lease','_panel_handoff'};original=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='Action');methods=[n for n in original.body if isinstance(n,ast.FunctionDef)and n.name in wanted];assert {n.name for n in methods}==wanted
original.body=methods;original.bases=[];env={'os':os,'stat':stat,'fcntl':fcntl,'pathlib':pathlib};exec(compile(ast.Module(body=[original],type_ignores=[]),'actual-lease-methods','exec'),env)
base=pathlib.Path(sys.argv[1]);binding=(base/'binding.json').read_bytes();sealed=json.loads(binding);obj=env['Action'].__new__(env['Action']);obj._panel_directory=base;obj._panel_binding_raw=binding;obj._panel_lease_identity=(sealed['lease_device'],sealed['lease_inode']);obj._panel_gate=threading.Lock();obj._panel_latched=False
obj._panel_parents={}
for p in(base,*base.parents):
 s=p.lstat();assert stat.S_ISDIR(s.st_mode)and s.st_uid==0 and not s.st_mode&0o7022;obj._panel_parents[str(p)]=(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode)
def callback():
 with(base/'fixture-entered').open('x')as f:f.write('source fixture only\n');f.flush();os.fsync(f.fileno())
 deadline=time.monotonic()+4
 while not(base/'fixture-release').exists():
  if time.monotonic()>deadline:raise TimeoutError('fixture callback deadline')
  time.sleep(.01)
 return {'source_fixture_only':True}
obj._panel_transfer_once=callback;obj._panel_read=lambda:{'source_fixture_only':True}
assert obj._panel_handoff()=={'source_fixture_only':True}
print('source Python SH released')`
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", script, base)
			cmd.Stdin = strings.NewReader(intrusionTicketActionBody)
			var log bytes.Buffer
			cmd.Stdout = &log
			cmd.Stderr = &log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			until := time.Now().Add(3 * time.Second)
			for {
				if _, e := os.Stat(filepath.Join(base, "fixture-entered")); e == nil {
					break
				}
				if time.Now().After(until) {
					t.Fatal("actual Python lease did not enter", log.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
			fd, err := s.drainIntrusionTicketDispatch(short, lock, g, raw)
			stop()
			if fd != nil {
				fd.Close()
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("Python SH did not exclude Go EX", err, log.String())
			}
			if kind == "normal-return" {
				if err = os.WriteFile(filepath.Join(base, "fixture-release"), []byte("release source fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err = cmd.Process.Kill(); err != nil {
					t.Fatal(err)
				}
			}
			err = cmd.Wait()
			waited = true
			if kind == "normal-return" && err != nil {
				t.Fatal("Python source method", err, log.String())
			}
			if kind == "holder-death" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatal("source lease holder was not killed", err)
				}
			}
			fd, err = s.drainIntrusionTicketDispatch(context.Background(), lock, g, raw)
			if err != nil || fd == nil {
				t.Fatal("Go EX did not drain original Python lease", err)
			}
			fd.Close()
		})
	}
}
