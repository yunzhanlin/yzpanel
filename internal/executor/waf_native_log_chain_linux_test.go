//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"filippo.io/age"
)

func nativeChainFixture(t *testing.T) (*Service, verifiedSystemBundle, wafNativeLogManifest, map[string][]byte) {
	t.Helper()
	v, r, stage, work, target := nativeLogRecoveryFixture(t)
	if _, e := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil); e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: filepath.Dir(work)})
	v, m, files := nativeHistoryFixture(t)
	ancestors, e := s.captureRecoveredNativeLogs(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if len(ancestors) != 1 {
		t.Fatal("old recovered history missing", len(ancestors))
	}
	m.Format = wafNativeLogChainFormat
	m.Recovered = ancestors
	return s, v, m, files
}

func nativeChainCipher(t *testing.T, s *Service, v verifiedSystemBundle, m wafNativeLogManifest, files map[string][]byte, kind string) []byte {
	t.Helper()
	raw, _ := json.Marshal(m)
	_, _, groups, e := decodeNativeLogEnvelope(raw, v)
	if e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	recipient, e := age.NewScryptRecipient(restoreTestPass)
	if e != nil {
		t.Fatal(e)
	}
	encrypted, e := age.Encrypt(&out, recipient)
	if e != nil {
		t.Fatal(e)
	}
	gz := gzip.NewWriter(encrypted)
	tw := tar.NewWriter(gz)
	if e = writeRecoveryTarBytes(tw, "manifest.json", raw); e != nil {
		t.Fatal(e)
	}
	for _, g := range groups {
		for i, entry := range g.manifest.Members {
			data := files[entry.Path]
			if g.prefix != "primary/" {
				root, _, _, err := s.readRecoveredNativeLogGroup(context.Background(), g.report.CipherSHA256, true)
				if err != nil {
					t.Fatal(err)
				}
				data, err = readNativeLogStageBytes(root, entry.Path, wafBodyLogLimit)
				root.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			name := g.prefix + entry.Path
			mode := int64(0600)
			flag := byte(tar.TypeReg)
			if g.prefix != "primary/" && i == 0 {
				switch kind {
				case "path":
					name = "recovered/../outside"
				case "mode":
					mode = 0644
				case "link":
					flag = tar.TypeSymlink
					data = nil
				case "data":
					data = bytes.Repeat([]byte{'x'}, len(data))
				}
			}
			if e = tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Typeflag: flag, Size: int64(len(data)), Linkname: "outside"}); e != nil {
				t.Fatal(e)
			}
			if _, e = tw.Write(data); e != nil {
				t.Fatal(e)
			}
		}
	}
	if kind == "extra" {
		if e = writeRecoveryTarBytes(tw, "unknown", []byte("x")); e != nil {
			t.Fatal(e)
		}
	}
	if e = errors.Join(tw.Close(), gz.Close(), encrypted.Close()); e != nil {
		t.Fatal(e)
	}
	return out.Bytes()
}

func stageNativeChainFixture(t *testing.T, v verifiedSystemBundle, cipher []byte) (WAFNativeLogReport, string, string, string) {
	t.Helper()
	base := privateFixtureDir(t)
	stage := filepath.Join(base, "stage")
	work := filepath.Join(base, "work")
	target := filepath.Join(base, "var/lib/panel-waf/recovered-history")
	for _, d := range []string{stage, work, target} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	root, e := os.OpenRoot(stage)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	anchor, e := os.Open(stage)
	if e != nil {
		t.Fatal(e)
	}
	defer anchor.Close()
	st := &recoverySetStage{root: root, anchor: anchor, dirs: map[string]bool{}}
	r, e := processNativeLogStream(context.Background(), bytes.NewReader(cipher), restoreTestPass, v, st)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.syncDirectories(); e != nil {
		t.Fatal(e)
	}
	r.CipherBytes = int64(len(cipher))
	r.CipherSHA256 = wafNativeBackupDigest(cipher)
	return r, stage, work, target
}

func nativeChainFileSnapshot(t *testing.T, paths ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range paths {
		if e := filepath.WalkDir(p, func(name string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() {
				return nil
			}
			st, e := d.Info()
			if e != nil {
				return e
			}
			data, e := os.ReadFile(name)
			if e != nil {
				return e
			}
			out[name] = fmt.Sprintf("%s:%v:%v:%d:%d:%d:%d", wafNativeBackupDigest(data), st.ModTime(), st.Mode(), st.Sys().(*syscall.Stat_t).Ino, st.Sys().(*syscall.Stat_t).Uid, st.Sys().(*syscall.Stat_t).Gid, st.Sys().(*syscall.Stat_t).Ctim.Nano())
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	return out
}

func TestNativeLogChainCarriesTwoGenerationsWithoutReplacingCurrent(t *testing.T) {
	s, v, m, files := nativeChainFixture(t)
	oldID := m.Recovered[0].ID
	for generation := 1; generation <= 2; generation++ {
		cipher := nativeChainCipher(t, s, v, m, files, "")
		r, stage, work, target := stageNativeChainFixture(t, v, cipher)
		current := New(Config{SystemRoot: filepath.Dir(work)}).systemPath(wafBodyLogPath)
		if e := os.WriteFile(current, []byte("independent target current\n"), 0600); e != nil {
			t.Fatal(e)
		}
		currentBefore, _ := os.Stat(current)
		result, e := publishNativeLogChain(context.Background(), v, r, stage, work, target, nil)
		if e != nil || !result.HistoryRestored || r.RecoveredGroups != generation {
			t.Fatal(result, e)
		}
		dst := New(Config{SystemRoot: filepath.Dir(work)})
		ancestors, e := dst.captureRecoveredNativeLogs(context.Background())
		if e != nil || len(ancestors) != generation+1 {
			t.Fatal(len(ancestors), e)
		}
		foundOld := false
		for _, a := range ancestors {
			if a.ID == oldID {
				foundOld = true
			}
			if a.Report.Format != wafNativeLogFormat || len(a.SourceManifest) > wafNativeLogManifestMax {
				t.Fatal("nested chain grew recursively")
			}
		}
		if !foundOld {
			t.Fatal("original recovered group was lost on later backup")
		}
		if e = verifyNativeLogChain(context.Background(), v, r, work, target); e != nil {
			t.Fatal(e)
		}
		before := nativeChainFileSnapshot(t, work, target, stage)
		replay, e := publishNativeLogChain(context.Background(), v, r, stage, work, target, nil)
		if e != nil || replay != result || !reflect.DeepEqual(before, nativeChainFileSnapshot(t, work, target, stage)) {
			t.Fatal("completed replay modified history/receipts", e)
		}
		after, _ := os.Stat(current)
		data, _ := os.ReadFile(current)
		if !os.SameFile(currentBefore, after) || !bytes.Equal(data, []byte("independent target current\n")) {
			t.Fatal("live log was replaced")
		}
		s = dst
		m.Recovered = ancestors
	}
}

func TestNativeLogChainValidatesAncestorMetadata(t *testing.T) {
	for _, kind := range []string{"duplicate", "id", "control", "policy", "manifest", "report", "applied", "nested", "empty", "count", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			_, v, m, _ := nativeChainFixture(t)
			switch kind {
			case "duplicate":
				m.Recovered = append(m.Recovered, m.Recovered[0])
			case "id":
				m.Recovered[0].ID = "../escape"
			case "control":
				m.Recovered[0].Report.ControlSHA256 = strings.Repeat("c", 64)
			case "policy":
				m.Recovered[0].SourcePolicy = []byte("{}")
			case "manifest":
				m.Recovered[0].SourceManifest = bytes.ReplaceAll(m.Recovered[0].SourceManifest, []byte("2026-10-14"), []byte("2026-10-15"))
			case "report":
				m.Recovered[0].Report.Archives++
			case "applied":
				m.Recovered[0].Report.WholeMachineRestored = true
			case "nested":
				m.Recovered[0].SourceManifest, _ = json.Marshal(m)
			case "empty":
				m.Recovered = nil
			case "count":
				m.Recovered = make([]wafNativeLogAncestor, wafRecoveredLogLimit)
			}
			raw, _ := json.Marshal(m)
			if kind == "unknown" {
				raw = append([]byte(`{"unknown":1,`), raw[1:]...)
			}
			if _, _, _, e := decodeNativeLogEnvelope(raw, v); e == nil {
				t.Fatal("invalid chain accepted")
			}
		})
	}
}

func TestNativeLogChainAuthenticatesAllAncestorBytes(t *testing.T) {
	for _, kind := range []string{"valid", "path", "mode", "link", "data", "extra", "truncated", "wrong-password"} {
		t.Run(kind, func(t *testing.T) {
			s, v, m, files := nativeChainFixture(t)
			cipher := nativeChainCipher(t, s, v, m, files, kind)
			password := restoreTestPass
			if kind == "truncated" {
				cipher = cipher[:len(cipher)-1]
			}
			if kind == "wrong-password" {
				password += "wrong"
			}
			r, e := processNativeLogStream(context.Background(), bytes.NewReader(cipher), password, v, nil)
			if kind == "valid" {
				if e != nil || r.RecoveredGroups != 1 || r.RecoveredSnapshots != 2 {
					t.Fatal(r, e)
				}
			} else if e == nil {
				t.Fatal("tampered ancestral material accepted")
			}
		})
	}
}

func TestNativeLogChainResumesAfterPublishedGroupAndRefusesDrift(t *testing.T) {
	for _, kind := range []string{"resume", "target-inode", "stage-inode", "unknown-stage", "existing-group", "changed-published"} {
		t.Run(kind, func(t *testing.T) {
			s, v, m, files := nativeChainFixture(t)
			cipher := nativeChainCipher(t, s, v, m, files, "")
			r, stage, work, target := stageNativeChainFixture(t, v, cipher)
			if kind == "existing-group" {
				if e := os.Mkdir(filepath.Join(target, m.Recovered[0].ID), 0700); e != nil {
					t.Fatal(e)
				}
			} else {
				calls := 0
				_, e := publishNativeLogChain(context.Background(), v, r, stage, work, target, func(string) error { calls++; return errors.New("owned interruption after first publication") })
				if e == nil || calls != 1 {
					t.Fatal("cut not reached", e)
				}
			}
			switch kind {
			case "target-inode":
				if e := os.Rename(target, target+"-saved"); e != nil {
					t.Fatal(e)
				}
				os.Mkdir(target, 0700)
			case "stage-inode":
				if e := os.Rename(stage, stage+"-saved"); e != nil {
					t.Fatal(e)
				}
				os.Mkdir(stage, 0700)
			case "unknown-stage":
				os.WriteFile(filepath.Join(stage, "unknown"), []byte("x"), 0600)
			case "changed-published":
				os.WriteFile(filepath.Join(target, r.CipherSHA256, "current.log"), []byte("changed"), 0600)
			}
			_, e := publishNativeLogChain(context.Background(), v, r, stage, work, target, nil)
			if kind == "resume" {
				if e != nil {
					t.Fatal(e)
				}
				if e = verifyNativeLogChain(context.Background(), v, r, work, target); e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("foreign/drifted history adopted")
			}
		})
	}
}

// Kill the process after the first group's durable publication, then resume the
// same top-level receipt and staged inode. No new import or matching-dir adoption.
func TestNativeLogChainActualKillBetweenGroups(t *testing.T) {
	type input struct {
		Digest                     string
		Policy                     []byte
		Report                     WAFNativeLogReport
		Stage, Work, Target, Ready string
	}
	if path := os.Getenv("PANEL_M295_CHAIN_KILL_INPUT"); path != "" {
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		var in input
		if e = json.Unmarshal(raw, &in); e != nil {
			t.Fatal(e)
		}
		v := verifiedSystemBundle{digest: in.Digest, files: map[string][]byte{"etc/panel/security-apps/nginx-waf.json": in.Policy}}
		_, e = publishNativeLogChain(context.Background(), v, in.Report, in.Stage, in.Work, in.Target, func(id string) error {
			if e := os.WriteFile(in.Ready, []byte(id), 0600); e != nil {
				return e
			}
			return syscall.Kill(os.Getpid(), syscall.SIGKILL)
		})
		t.Fatal("child survived expected SIGKILL", e)
	}
	s, v, m, files := nativeChainFixture(t)
	cipher := nativeChainCipher(t, s, v, m, files, "")
	r, stage, work, target := stageNativeChainFixture(t, v, cipher)
	in := input{Digest: v.digest, Policy: v.files["etc/panel/security-apps/nginx-waf.json"], Report: r, Stage: stage, Work: work, Target: target, Ready: filepath.Join(filepath.Dir(work), "ready")}
	path := filepath.Join(filepath.Dir(work), "child.json")
	raw, _ := json.Marshal(in)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(exe, "-test.run=^TestNativeLogChainActualKillBetweenGroups$", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), "PANEL_M295_CHAIN_KILL_INPUT="+path)
	output, e := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || !exit.ProcessState.Sys().(syscall.WaitStatus).Signaled() || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("child was not killed: %v %s", e, output)
	}
	if _, e = os.Stat(in.Ready); e != nil {
		t.Fatal("child did not publish first group", e)
	}
	if result, e := publishNativeLogChain(context.Background(), v, r, stage, work, target, nil); e != nil || !result.HistoryRestored {
		t.Fatal(result, e)
	}
	if e = verifyNativeLogChain(context.Background(), v, r, work, target); e != nil {
		t.Fatal(e)
	}
}
