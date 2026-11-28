//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"local/panel/internal/core"
)

// Exercise both production HTTP entry points with disposable files, without
// database clients or existing installation data. Interrupted requests must
// only remove verified remaining members, then support the same request again.
func TestMariaDBBackupDeletionBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	for _, route := range []string{"manual", "scheduled"} {
		t.Run(route, func(t *testing.T) {
			for _, kind := range []string{"normal", "changed_sql", "linked_sql", "public_sql", "pending_missing_sql", "pending_missing_metadata", "pending_missing_both", "pending_changed_sql", "pending_linked_sql", "pending_changed_metadata", "linked_receipt", "completed_linked_instance", "completed_reappeared_sql", "completed_reappeared_metadata", "linked_ancestor", "busy_instance", "canceled"} {
				t.Run(kind, func(t *testing.T) {
					parent := t.TempDir()
					base := filepath.Join(parent, "private")
					if err := os.Mkdir(base, 0700); err != nil {
						t.Fatal(err)
					}
					old := mariadbBackupsRoot
					mariadbBackupsRoot = base
					t.Cleanup(func() { mariadbBackupsRoot = old })
					payload := []byte("SELECT 'original disposable SQL';\n")
					sum := sha256.Sum256(payload)
					b := core.MariaDBBackup{ID: core.ID(), InstanceID: core.ID(), DatabaseID: core.ID(), DatabaseName: "retention_probe", Version: "11.4.13", Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]), CreatedAt: core.Now()}
					dir := filepath.Join(base, b.InstanceID)
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
					dataName, metaName := filepath.Join(dir, b.ID+".sql"), filepath.Join(dir, b.ID+".json")
					receiptName := filepath.Join(dir, ".deleted-"+b.ID+".json")
					write := func(name string, body []byte) {
						t.Helper()
						if err := os.WriteFile(name, body, 0600); err != nil {
							t.Fatal(err)
						}
					}
					remove := func(name string) {
						t.Helper()
						if err := os.Remove(name); err != nil {
							t.Fatal(err)
						}
					}
					link := func(name string) {
						t.Helper()
						if err := os.Rename(name, name+".original"); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(filepath.Base(name)+".original", name); err != nil {
							t.Fatal(err)
						}
					}
					raw, _ := json.Marshal(b)
					write(dataName, payload)
					write(metaName, raw)
					if kind != "normal" && kind != "changed_sql" && kind != "linked_sql" && kind != "public_sql" && kind != "busy_instance" && kind != "canceled" {
						state := "pending"
						if kind == "completed_linked_instance" || kind == "completed_reappeared_sql" || kind == "completed_reappeared_metadata" {
							state = "deleted"
						}
						r, _ := json.Marshal(map[string]any{"backup": b, "state": state})
						write(receiptName, r)
					}
					switch kind {
					case "pending_missing_sql", "pending_changed_metadata", "completed_reappeared_metadata":
						remove(dataName)
					case "pending_missing_metadata", "pending_changed_sql", "pending_linked_sql", "completed_reappeared_sql":
						remove(metaName)
					case "pending_missing_both":
						remove(dataName)
						remove(metaName)
					}
					switch kind {
					case "changed_sql", "pending_changed_sql":
						changed := append([]byte(nil), payload...)
						changed[0] ^= 1
						write(dataName, changed)
					case "linked_sql", "pending_linked_sql":
						link(dataName)
					case "public_sql":
						if err := os.Chmod(dataName, 0644); err != nil {
							t.Fatal(err)
						}
					case "pending_changed_metadata":
						wrong := b
						wrong.DatabaseID = core.ID()
						r, _ := json.Marshal(wrong)
						write(metaName, r)
					case "linked_receipt":
						link(receiptName)
					case "completed_linked_instance":
						if err := os.Rename(dir, dir+".original"); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(b.InstanceID+".original", dir); err != nil {
							t.Fatal(err)
						}
					case "linked_ancestor":
						if err := os.Symlink("private", filepath.Join(parent, "alias")); err != nil {
							t.Fatal(err)
						}
						mariadbBackupsRoot = filepath.Join(parent, "alias")
					}
					if kind == "busy_instance" {
						_, unlock, err := lockMariaDBBackupOperations(context.Background(), b.InstanceID)
						if err != nil {
							t.Fatal(err)
						}
						defer unlock()
					}
					tracked := map[string]os.FileInfo{}
					contents := map[string][]byte{}
					for _, name := range []string{dataName, metaName, receiptName, dataName + ".original", receiptName + ".original"} {
						st, err := os.Lstat(name)
						if errors.Is(err, os.ErrNotExist) {
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
						tracked[name] = st
						if st.Mode().IsRegular() {
							body, err := os.ReadFile(name)
							if err != nil {
								t.Fatal(err)
							}
							contents[name] = body
						}
					}
					mux := http.NewServeMux()
					(&Service{}).mariadbRoutes(mux)
					request := func() *httptest.ResponseRecorder {
						path := "/v1/mariadb/backups/" + b.ID
						body, _ := json.Marshal(map[string]string{"confirm_name": b.DatabaseName})
						if route == "scheduled" {
							q := url.Values{"database_id": {b.DatabaseID}, "instance_id": {b.InstanceID}, "bytes": {strconv.FormatInt(b.Bytes, 10)}, "sha256": {b.SHA256}}
							path += "/scheduled?" + q.Encode()
							body = nil
						}
						r := httptest.NewRequest(http.MethodDelete, path, bytes.NewReader(body))
						if kind == "canceled" {
							ctx, cancel := context.WithCancel(r.Context())
							cancel()
							r = r.WithContext(ctx)
						}
						w := httptest.NewRecorder()
						mux.ServeHTTP(w, r)
						return w
					}
					w := request()
					valid := kind == "normal" || kind == "pending_missing_sql" || kind == "pending_missing_metadata" || kind == "pending_missing_both"
					if valid {
						if w.Code != 200 {
							t.Fatalf("valid deletion rejected: HTTP%d %s", w.Code, w.Body.String())
						}
						for _, name := range []string{dataName, metaName} {
							if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
								t.Fatal("verified member remains", err)
							}
						}
						var actual struct {
							Backup core.MariaDBBackup `json:"backup"`
							State  string             `json:"state"`
						}
						body, err := os.ReadFile(receiptName)
						if err != nil || json.Unmarshal(body, &actual) != nil || actual.Backup != b || actual.State != "deleted" {
							t.Fatal("durable completed receipt missing or mismatched", err)
						}
						// A retained deletion receipt must not break the production
						// backup inventory or be exposed as an available SQL archive.
						listed, err := listMariaDBBackups()
						if err != nil || len(listed) != 0 {
							t.Fatal("completed receipt broke backup inventory", err, listed)
						}
						if again := request(); again.Code != 200 {
							t.Fatalf("completed replay rejected: HTTP%d %s", again.Code, again.Body.String())
						}
						return
					}
					if w.Code != 409 {
						t.Errorf("invalid deletion accepted: HTTP%d %s", w.Code, w.Body.String())
					}
					for name, before := range tracked {
						after, err := os.Lstat(name)
						if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
							t.Errorf("rejected deletion changed member identity/mode: %s (%v)", filepath.Base(name), err)
							continue
						}
						if body, ok := contents[name]; ok {
							afterBody, err := os.ReadFile(name)
							if err != nil || !bytes.Equal(body, afterBody) {
								t.Errorf("rejected deletion changed bytes: %s (%v)", filepath.Base(name), err)
							}
						}
					}
				})
			}
		})
	}
}
