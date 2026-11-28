//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real retained archives, two sequential private instances per version. This
// verifies the shared image algorithm across instances, not an installed normal
// restore or a production target. All original business roots stay read-only.
func TestMySQLRestoreActualSharedImageAcrossPrivateInstances(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_RESTORE_IMAGE_QA") != "m403-owned-v1" {
		t.Skip("explicit dual-version private image regression required")
	}
	host, _ := os.Hostname()
	const q = "/var/lib/panel-m333-qa"
	const root = q + "/m403-shared-images-v1"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original producer exists; do not replay")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 800*time.Second)
	defer cancel()
	report := map[string]any{"started_at": core.Now(), "source_only": true, "installed_normal_restore_tested": false, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(root+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	for _, release := range []string{"mysql-8.0.46", "mysql-8.4.11"} {
		if !t.Run(release, func(t *testing.T) {
			var prior struct {
				Request mysqlRehearsalRequest `json:"request"`
				Passed  bool                  `json:"positive_check_passed"`
			}
			raw, e := os.ReadFile(q + "/m400-object-positive-v1/" + release + "-result.json")
			if e != nil || json.Unmarshal(raw, &prior) != nil || !prior.Passed {
				t.Fatal("original archive proof missing", e)
			}
			folder := root + "/" + release
			if e = os.Mkdir(folder, 0700); e != nil {
				t.Fatal(e)
			}
			item := map[string]any{"release": release, "sessions": []map[string]any{}}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			var reference mysqlRehearsalValidation
			for _, role := range []string{"first", "second"} {
				if !t.Run(role, func(t *testing.T) {
					in := prior.Request
					in.JobID, in.AttemptID = core.ID(), core.ID()
					in.Database.Revision = 2
					in.Database.LastJobID = in.JobID
					in.Database.Username = "db_" + in.Database.ID[:20]
					base := folder + "/" + role
					session := map[string]any{"request": in}
					item["sessions"] = append(item["sessions"].([]map[string]any), session)
					persist()
					rec, e := importMySQLRehearsalAt(ctx, base, q+"/m400-object-positive-v1/"+release+"/backups", in)
					session["phase"], session["error"], session["validation"] = rec.Phase, fmt.Sprint(e), rec.Validation
					persist()
					if rec.StateIdentity != nil {
						defer func() {
							clean, cancel := context.WithTimeout(context.Background(), 70*time.Second)
							defer cancel()
							if e := stopMySQLRehearsalAt(clean, base, in); e != nil {
								t.Error(e)
								return
							}
							c, e := cleanupMySQLRehearsalAt(clean, base, in, nil)
							session["cleanup_phase"], session["cleanup_error"] = c.Phase, fmt.Sprint(e)
							persist()
							if e != nil {
								t.Error(e)
							}
						}()
					}
					if e != nil || rec.Phase != "validated" || rec.Validation == nil {
						t.Fatal("shared image import failed", e)
					}
					p, _ := planMySQLRehearsal(in)
					dir := filepath.Join(base, in.AttemptID)
					query := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
					command := func(tool string, args []string, input io.Reader, output io.Writer) error {
						return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, input, output)
					}
					image, e := inspectMySQLRestoreImage(in, query, command)
					if e != nil || image != *rec.Validation {
						t.Fatal("shared path differs from private verification", e)
					}
					if role == "first" {
						reference = image
						item["reference_image"] = image
						persist()
						return
					}
					if image != reference {
						t.Fatal("separate instance image differs", image, reference)
					}
					session["separate_instance_image_matches"] = true
					if _, e = query("UPDATE `" + in.Database.Name + "`.base SET label='m403-private-drift' WHERE id=1;\n"); e != nil {
						t.Fatal(e)
					}
					changed, e := inspectMySQLRestoreImage(in, query, command)
					if e != nil || changed == reference {
						t.Fatal("actual changed rows did not change comparison", e)
					}
					if _, e = importMySQLRehearsalAt(ctx, base, q+"/m400-object-positive-v1/"+release+"/backups", in); e == nil {
						t.Fatal("changed private data was silently re-imported")
					}
					if value, e := query("SELECT label FROM `" + in.Database.Name + "`.base WHERE id=1;\n"); e != nil || value != "m403-private-drift" {
						t.Fatal("denied reimport changed data", e)
					}
					session["changed_rows_detected_without_replay"] = true
					session["changed_image"] = changed
					persist()
				}) {
					return
				}
			}
		}) {
			return
		}
	}
}
