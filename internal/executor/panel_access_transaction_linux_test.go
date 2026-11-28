//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/accesslock"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func accessTransactionFixture(t *testing.T) (*Service, *core.Store, core.PanelAccessApplyRequest, *[]string) {
	t.Helper()
	s, store, previous := firstAccessFixture(t)
	if err := os.MkdirAll(filepath.Dir(s.systemPath(accesslock.Path)), 0750); err != nil {
		t.Fatal(err)
	}
	content, _ := renderPanelAccess(previous)
	if err := os.WriteFile(s.systemPath(panelAccessConfig), []byte(content), 0640); err != nil {
		t.Fatal(err)
	}
	calls := []string{}
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	target := previous
	target.Port++
	target.Revision++
	return s, store, core.PanelAccessApplyRequest{OperationID: core.ID(), Config: target}, &calls
}

func TestPanelAccessRecoveryUsesDatabaseCommitWithoutSnapshotRestore(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-db-commit", true: "after-db-commit"}[committed], func(t *testing.T) {
			s, store, in, calls := accessTransactionFixture(t)
			previous, _ := store.PanelAccess()
			if err := s.preparePanelAccess(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			if len(*calls) != 1 || !strings.Contains((*calls)[0], "restart "+gatewayRecoveryTimer) {
				t.Fatal("recovery not armed before publication", calls)
			}
			if _, err := s.writePanelAccess(context.Background(), in.Config); err != nil {
				t.Fatal(err)
			}
			if committed {
				v := in.Config
				v.Revision--
				if _, err := store.CommitPanelAccess(v, "admin"); err != nil {
					t.Fatal(err)
				}
			}
			// An unrelated later write must survive both recovery branches.
			if _, err := store.DB.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('admin','qa.later.write','sentinel','success',?)`, core.Now()); err != nil {
				t.Fatal(err)
			}
			dbBefore, _ := store.PanelAccess()
			state, err := s.recoverPanelAccess(context.Background(), in.OperationID)
			want := "rolled_back"
			desired := previous
			if committed {
				want = "committed"
				desired = in.Config
			}
			if err != nil || state != want {
				t.Fatal(state, err)
			}
			b, _ := os.ReadFile(s.systemPath(panelAccessConfig))
			expected, _ := renderPanelAccess(desired)
			if string(b) != expected {
				t.Fatal("wrong actual config selected", string(b))
			}
			dbAfter, _ := store.PanelAccess()
			var count int
			if err = store.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='qa.later.write'`).Scan(&count); err != nil || count != 1 || !reflect.DeepEqual(dbBefore, dbAfter) {
				t.Fatal("recovery rewrote database", count, err)
			}
			op, err := s.readPanelAccessOperation()
			if err != nil || op.State != want {
				t.Fatal(op, err)
			}
			stat, _ := os.Stat(s.panelAccessOperationPath())
			if stat.Mode().Perm() != 0600 {
				t.Fatal("receipt exposed")
			}
			if err = s.sharedWebMutationGuard(); err != nil {
				t.Fatal("terminal receipt blocks ordinary writes", err)
			}
			n := len(*calls)
			if again, err := s.recoverPanelAccess(context.Background(), in.OperationID); err != nil || again != want || n != len(*calls) {
				t.Fatal("terminal replay mutated state", again, err)
			}
		})
	}
}

func TestPanelAccessPrepareRefusesWithoutPublishingOrWriting(t *testing.T) {
	for _, fault := range []string{"invalid-id", "stale-revision", "foreign-config", "hardlink", "symlink", "cancelled", "timer-failed"} {
		t.Run(fault, func(t *testing.T) {
			s, _, in, calls := accessTransactionFixture(t)
			ctx := context.Background()
			path := s.systemPath(panelAccessConfig)
			switch fault {
			case "invalid-id":
				in.OperationID = ""
			case "stale-revision":
				in.Config.Revision++
			case "foreign-config":
				os.WriteFile(path, []byte("operator changed"), 0640)
			case "hardlink":
				os.Link(path, path+".external")
			case "symlink":
				os.Rename(path, path+".external")
				os.Symlink(path+".external", path)
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "timer-failed":
				s.Config.Run = func(context.Context, string, ...string) (string, error) {
					return "", errors.New("injected timer failure")
				}
			}
			before, _ := os.ReadFile(path)
			if err := s.preparePanelAccess(ctx, in); err == nil {
				t.Fatal("unsafe preparation accepted", fault)
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) || len(*calls) != 0 {
				t.Fatal("refusal wrote config or ran command", fault)
			}
			if _, err := os.Lstat(s.panelAccessOperationPath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal published receipt", err)
			}
		})
	}
}

func TestPanelAccessReceiptRejectsCorruptionAndUnsafeFiles(t *testing.T) {
	for _, fault := range []string{"malformed", "unknown-field", "trailing-object", "wrong-digest", "wrong-state", "wrong-revision", "wrong-time", "mode", "hardlink", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			s, _, in, _ := accessTransactionFixture(t)
			if err := s.preparePanelAccess(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			path := s.panelAccessOperationPath()
			b, _ := os.ReadFile(path)
			var raw map[string]any
			json.Unmarshal(b, &raw)
			switch fault {
			case "malformed":
				b = []byte("{")
			case "unknown-field":
				raw["external_path"] = "/etc/passwd"
				b, _ = json.Marshal(raw)
			case "trailing-object":
				b = append(b, []byte(" {}")...)
			case "wrong-digest":
				raw["candidate_sha256"] = strings.Repeat("0", 64)
				b, _ = json.Marshal(raw)
			case "wrong-state":
				raw["state"] = "ready"
				b, _ = json.Marshal(raw)
			case "wrong-revision":
				raw["target"].(map[string]any)["revision"] = 99
				b, _ = json.Marshal(raw)
			case "wrong-time":
				raw["created_at"] = "invalid"
				b, _ = json.Marshal(raw)
			case "mode":
				os.Chmod(path, 0644)
			case "hardlink":
				os.Link(path, path+".external")
			case "symlink":
				os.Rename(path, path+".external")
				os.Symlink(path+".external", path)
			}
			if fault != "mode" && fault != "hardlink" && fault != "symlink" {
				os.WriteFile(path, b, 0600)
			}
			if err := s.panelAccessPendingGuard(); err == nil {
				t.Fatal("unsafe record admitted shared writer", fault)
			}
			if _, err := s.recoverPanelAccess(context.Background(), in.OperationID); err == nil {
				t.Fatal("unsafe record recovered", fault)
			}
		})
	}
}

func TestPanelAccessRecoveryPreservesUnknownDatabaseOrExternalConfig(t *testing.T) {
	for _, fault := range []string{"database", "config", "wrong-id", "other-nginx-pending", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			s, store, in, calls := accessTransactionFixture(t)
			if err := s.preparePanelAccess(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			path := s.systemPath(panelAccessConfig)
			ctx := context.Background()
			id := in.OperationID
			switch fault {
			case "database":
				store.DB.Exec(`UPDATE panel_access SET domain='operator.localhost',revision=revision+2 WHERE id=1`)
			case "config":
				os.WriteFile(path, []byte("operator changed"), 0640)
			case "wrong-id":
				id = core.ID()
			case "other-nginx-pending":
				dir := filepath.Join(s.Config.StateDir, "nginx-switches")
				os.MkdirAll(dir, 0700)
				os.WriteFile(filepath.Join(dir, core.ID()+".json"), []byte(`{"state":"pending"}`), 0600)
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			before, _ := os.ReadFile(path)
			*calls = nil
			if _, err := s.recoverPanelAccess(ctx, id); err == nil {
				t.Fatal("unknown state accepted", fault)
			}
			after, _ := os.ReadFile(path)
			op, err := s.readPanelAccessOperation()
			if string(before) != string(after) || err != nil || op.State != "prepared" {
				t.Fatal("refusal changed config or finalized receipt", fault, err)
			}
			for _, call := range *calls {
				if !strings.Contains(call, "restart "+gatewayRecoveryTimer) {
					t.Fatal("refusal invoked config mutation", call)
				}
			}
		})
	}
}

func TestPendingPanelAccessBlocksSharedWritersAndEmptyFinalize(t *testing.T) {
	s, _, in, calls := accessTransactionFixture(t)
	if err := s.preparePanelAccess(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	if _, err := s.applyPanelAccess(context.Background(), in.Config); err == nil {
		t.Fatal("direct entry writer bypassed pending record")
	}
	if _, err := s.lockWebMutationContext(context.Background(), true); err == nil {
		t.Fatal("shared admission bypassed pending record")
	}
	if _, err := s.lockSiteWebMutation(context.Background()); err == nil {
		t.Fatal("site admission bypassed pending record")
	}
	m := http.NewServeMux()
	s.panelAccessRoutes(m)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("POST", "/v1/panel-access/finalize", strings.NewReader(`{}`)))
	if w.Code != 409 || len(*calls) != 0 {
		t.Fatal("empty HTTP finalize used reserved boot recovery", w.Code, calls)
	}
}

func TestPanelAccessRecoveryWaitsForCoreCommitLock(t *testing.T) {
	s, store, in, _ := accessTransactionFixture(t)
	if err := s.preparePanelAccess(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	lock, err := s.lockPanelAccessCommit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	result := make(chan error, 1)
	go func() {
		state, err := s.recoverPanelAccess(context.Background(), in.OperationID)
		if err == nil && state != "committed" {
			err = errors.New("recovery selected old database before Core released commit lock")
		}
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatal("recovery bypassed Core lock", err)
	case <-time.After(75 * time.Millisecond):
	}
	v := in.Config
	v.Revision--
	if _, err := store.CommitPanelAccess(v, "admin"); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("recovery did not resume after Core commit")
	}
}
