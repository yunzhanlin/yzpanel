//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"reflect"
	"testing"
	"time"
)

func setEntryGroupFixture(t *testing.T, path string) *fileOwner {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("Linux root needed to reproduce root-owned, non-root-group entry")
	}
	if err := os.Chown(path, 0, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	owner, err := existingFileOwner(path)
	if err != nil || owner == nil || owner.UID != 0 || owner.GID != 65534 {
		t.Fatal("original owner setup", owner, err)
	}
	return owner
}
func assertEntryGroupFixture(t *testing.T, path string, want *fileOwner) {
	t.Helper()
	got, err := existingFileOwner(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || got == nil || *got != *want || info.Mode().Perm() != 0640 {
		t.Fatal("entry owner/mode changed", got, want, err, statErr)
	}
}
func TestPanelAccessRendererPreservesOwnedGroup(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "syntax-failure-rollback"}[fail], func(t *testing.T) {
			s, store, v, _ := rendererFixture(t)
			path := s.systemPath(panelAccessConfig)
			old, _ := renderPanelAccessPreRelativeRedirect(v)
			if err := os.WriteFile(path, []byte(old), 0640); err != nil {
				t.Fatal(err)
			}
			want := setEntryGroupFixture(t, path)
			original := s.Config.RunWait
			var checked []fileOwner
			failed := false
			s.Config.RunWait = func(ctx context.Context, limit time.Duration, name string, args ...string) (string, error) {
				owner, err := existingFileOwner(path)
				if err != nil || owner == nil {
					t.Fatal("candidate owner unreadable", err)
				}
				checked = append(checked, *owner)
				if fail && !failed {
					failed = true
					return "", errors.New("owned private candidate syntax refusal")
				}
				return original(ctx, limit, name, args...)
			}
			err := s.normalizePanelAccessRenderer(context.Background())
			after, _ := store.PanelAccess()
			op, readErr := s.readPanelAccessOperation()
			got, _ := os.ReadFile(path)
			current, _ := renderPanelAccess(v)
			if readErr != nil || !reflect.DeepEqual(v, after) || op.PreviousSHA != core.Hash(old) || op.CandidateSHA != core.Hash(current) {
				t.Fatal("normalizer changed DB or receipt", err, readErr)
			}
			if fail {
				if err == nil || !failed || string(got) != old || op.State != "prepared" {
					t.Fatal("rollback did not retain old bytes and pending guard", err, op.State)
				}
			} else if err != nil || string(got) != current || op.State != "committed" {
				t.Fatal("normalization", err, op.State)
			}
			if len(checked) == 0 {
				t.Fatal("no candidate validation observed")
			}
			for _, owner := range checked {
				if owner != *want {
					t.Errorf("candidate/rollback validation observed lost owner: got=%+v want=%+v", owner, *want)
				}
			}
			assertEntryGroupFixture(t, path, want)
		})
	}
}
func TestFirstPanelAccessPreservesOwnedGroup(t *testing.T) {
	s, store, before := firstAccessFixture(t)
	path := s.systemPath(panelAccessConfig)
	want := setEntryGroupFixture(t, path)
	if err := s.initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	assertEntryGroupFixture(t, path, want)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	afterInfo, _ := os.Stat(path)
	after, _ := store.PanelAccess()
	if !os.SameFile(info, afterInfo) || !reflect.DeepEqual(before, after) {
		t.Fatal("initialization replay changed file/DB")
	}
	assertEntryGroupFixture(t, path, want)
}
func TestPanelAccessWriteRejectsLinkedOwner(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			s, store, in, calls := accessTransactionFixture(t)
			path := s.systemPath(panelAccessConfig)
			original := path + ".original"
			want := setEntryGroupFixture(t, path)
			old, _ := os.ReadFile(path)
			before, _ := store.PanelAccess()
			if err := os.Rename(path, original); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "symlink" {
				err = os.Symlink(original, path)
			} else {
				err = os.Link(original, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			info, _ := os.Lstat(path)
			_, err = s.writePanelAccess(context.Background(), in.Config)
			if err == nil {
				t.Fatal("linked original replaced instead of refusing", kind)
			}
			gotInfo, _ := os.Lstat(path)
			got, _ := os.ReadFile(original)
			after, _ := store.PanelAccess()
			if !os.SameFile(info, gotInfo) || string(got) != string(old) || !reflect.DeepEqual(before, after) || len(*calls) != 0 {
				t.Fatal("refusal changed original link/bytes/DB or ran command")
			}
			// A hardlink is intentionally rejected by existingFileOwner until the extra name is removed.
			if err = os.Remove(path); err != nil {
				t.Fatal(err)
			}
			assertEntryGroupFixture(t, original, want)
		})
	}
}
