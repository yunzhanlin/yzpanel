//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSSHLocalStagesPublishAllIdentitiesAndPreserveCentralSnapshot(t *testing.T) {
	s, _, in, _ := sshMutationFixture(t)
	r, err := s.prepareCoordinatedSSHChange(context.Background(), in.ID, in.Actor, in.Settings, in.SourceRevision, in.Firewall)
	if err != nil {
		t.Fatal(err)
	}
	central := map[string][]byte{}
	for i := range sshAllChangeFiles(r) {
		for _, final := range []bool{false, true} {
			n := filepath.Join("/etc/panel/ssh-config-staging", r.ID, sshStageName(i, final))
			central[n], err = os.ReadFile(s.systemPath(n))
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	after, err := s.applyPreparedSSHChange(context.Background(), r.ID)
	if err != nil || after.Format != 2 || after.Phase != "pending_login" || len(after.LocalStages) != 4 {
		t.Fatal(after.Phase, after.Format, len(after.LocalStages), err)
	}
	for n, b := range central {
		a, e := os.ReadFile(s.systemPath(n))
		if e != nil || !reflect.DeepEqual(a, b) {
			t.Fatal("central snapshot rewritten", n, e)
		}
	}
	for i, f := range sshAllChangeFiles(after) {
		path := sshLocalStagePath(filepath.Dir(f.Before.Name), after.ID)
		if path == "/etc" || !strings.Contains(path, "/.panel-ssh-staging/") {
			t.Fatal(path)
		}
		for _, final := range []bool{false, true} {
			info, e := os.Lstat(s.systemPath(filepath.Join(path, sshStageName(i, final))))
			if e != nil || !info.Mode().IsRegular() {
				t.Fatal(path, e)
			}
		}
	}
	if _, err = s.rollbackSSHChange(context.Background(), r.ID); err != nil {
		t.Fatal(err)
	}
	assertSSHOriginalFiles(t, s, r)
}

func TestSSHLocalStagesNeverAdoptForeignDirectoryOrMaterial(t *testing.T) {
	for _, kind := range []string{"existing-id", "base-link", "base-mode", "central-edited"} {
		t.Run(kind, func(t *testing.T) {
			s, _, original, revision := sshChangeFixture(t)
			r, e := s.prepareSSHChange(core.ID(), core.ID(), previewSettings(), original, revision)
			if e != nil {
				t.Fatal(e)
			}
			base := s.systemPath(filepath.Join(filepath.Dir(r.Files[0].Before.Name), sshLocalStageBase))
			idpath := filepath.Join(base, r.ID)
			switch kind {
			case "existing-id":
				if e = os.MkdirAll(idpath, 0700); e != nil {
					t.Fatal(e)
				}
				os.WriteFile(filepath.Join(idpath, "foreign"), []byte("preserve"), 0600)
			case "base-link":
				if e = os.Symlink(s.Config.StateDir, base); e != nil {
					t.Fatal(e)
				}
			case "base-mode":
				if e = os.Mkdir(base, 0755); e != nil {
					t.Fatal(e)
				}
			case "central-edited":
				if e = os.WriteFile(s.systemPath(filepath.Join("/etc/panel/ssh-config-staging", r.ID, sshStageName(0, false))), []byte("external"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			after, e := s.applyPreparedSSHChange(context.Background(), r.ID)
			if e == nil || after.Phase != "rolled_back" {
				t.Fatal(after.Phase, e)
			}
			assertSSHOriginalFiles(t, s, r)
			if kind == "existing-id" {
				b, e := os.ReadFile(filepath.Join(idpath, "foreign"))
				if e != nil || string(b) != "preserve" {
					t.Fatal("foreign material changed", e)
				}
			}
		})
	}
}

func TestSSHLocalStagesReplacementAndExtraFilesBlockExchange(t *testing.T) {
	for _, kind := range []string{"replacement-directory", "extra-file", "slot-link"} {
		t.Run(kind, func(t *testing.T) {
			s, _, original, revision := sshChangeFixture(t)
			r, e := s.prepareSSHChange(core.ID(), core.ID(), previewSettings(), original, revision)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.applyPreparedSSHChange(context.Background(), r.ID); e != nil {
				t.Fatal(e)
			}
			current := testSSHProof(t, s, r.ID)
			path := s.systemPath(sshLocalStagePath(filepath.Dir(current.Files[0].Before.Name), r.ID))
			switch kind {
			case "replacement-directory":
				if e = os.Rename(path, path+".original"); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
			case "extra-file":
				if e = os.WriteFile(filepath.Join(path, "foreign"), []byte("keep"), 0600); e != nil {
					t.Fatal(e)
				}
			case "slot-link":
				p := filepath.Join(path, sshStageName(0, true))
				if e = os.Rename(p, p+".held"); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(p+".held", p); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.commitSSHChange(context.Background(), r.ID, r.Actor); e == nil {
				t.Fatal("untrusted local stage committed")
			}
			after := readSSHChangeTest(t, s)
			if after.Phase == "committed" {
				t.Fatal("foreign stage reported committed")
			}
		})
	}
}

func TestSSHReloadAllowsTransientListenersButBoundsPersistentFailure(t *testing.T) {
	t.Run("actual_parser_with_one_transient_kernel_model", func(t *testing.T) {
		s, m, original, revision := sshChangeFixture(t)
		r, e := s.prepareSSHChange(core.ID(), core.ID(), previewSettings(), original, revision)
		if e != nil {
			t.Fatal(e)
		}
		m.wrongListenerOnce = true
		if _, e = s.applyPreparedSSHChange(context.Background(), r.ID); e != nil {
			t.Fatal("transient listen gap rejected", e)
		}
		if _, e = s.rollbackSSHChange(context.Background(), r.ID); e != nil {
			t.Fatal(e)
		}
		assertSSHOriginalFiles(t, s, r)
	})
	t.Run("cancelled_wait_cannot_become_healthy", func(t *testing.T) {
		s := New(Config{Run: func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "/usr/bin/ss" {
				return "", nil
			}
			return "inactive", errors.New("inactive")
		}})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		start := time.Now()
		if e := s.waitSSHListeners(ctx, []int{22}); e == nil || time.Since(start) > time.Second {
			t.Fatal("unbounded or falsely healthy", e)
		}
	})
}
