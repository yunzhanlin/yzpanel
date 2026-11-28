//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"local/panel/internal/core"

	"golang.org/x/sys/unix"
)

// This explicit live test reconstructs only the separately created, empty QA
// instance. The authenticated complete set remains intact; no other database
// instance is adopted, and this does not claim complete-set recovery.
func TestRecoveryMariaDBActualTLSStageCloneAcceptance(t *testing.T) {
	stage, pass, id, report := os.Getenv("PANEL_TLS_CLONE_STAGE"), os.Getenv("PANEL_TLS_CLONE_PASS_FILE"), os.Getenv("PANEL_TLS_CLONE_INSTANCE"), os.Getenv("PANEL_TLS_CLONE_REPORT")
	if stage == "" && pass == "" && id == "" && report == "" {
		t.Skip("explicit live authenticated TLS clone")
	}
	if os.Geteuid() != 0 || !core.ValidID(id) || !filepath.IsAbs(report) {
		t.Fatal("invalid explicit clone identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	v, m, _, err := loadRecoveryMySQLInputs(ctx, stage, pass)
	if err != nil {
		t.Fatal(err)
	}
	p, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil {
		t.Fatal(err)
	}
	var instance core.MariaDBInstance
	for _, i := range p.Instances {
		if i.ID == id {
			instance = i
		}
	}
	if instance.ID != id || p.TLSIdentities[id] == nil {
		t.Fatal("authenticated original TLS instance missing")
	}
	for _, d := range p.Databases {
		if d.Database.InstanceID == id {
			t.Fatal("live TLS-only fixture must have no business database")
		}
	}
	if err = requirePristineRecoveryMySQL(ctx); err != nil {
		t.Fatal(err)
	}
	if resume := os.Getenv("PANEL_TLS_CLONE_RESUME_RECORD"); resume != "" {
		raw, e := readPrivateSystemRestoreFile(resume, 1024*1024)
		if e != nil {
			t.Fatal(e)
		}
		var record struct {
			ID       string   `json:"selected_empty_QA_instance_id"`
			ExitCode int      `json:"exit_code"`
			PID      int      `json:"pid"`
			Reserved []uint64 `json:"reserved_cfg_identity"`
		}
		if json.Unmarshal(raw, &record) != nil || record.ID != id || record.ExitCode != 1 || record.PID < 1 || len(record.Reserved) != 2 {
			t.Fatal("invalid original failed QA reservation")
		}
		if _, e = os.Lstat(filepath.Join("/proc", strconv.Itoa(record.PID))); !os.IsNotExist(e) {
			t.Fatal("original QA invocation still present")
		}
		var st unix.Stat_t
		if e = unix.Lstat(mariadbConfig(id), &st); e != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 || uint64(st.Dev) != record.Reserved[0] || st.Ino != record.Reserved[1] {
			t.Fatal("original reserved QA directory identity changed")
		}
		owned, e := readMariaDB(id)
		if e != nil || !reflect.DeepEqual(owned, instance) {
			t.Fatal("original selected QA instance metadata changed")
		}
		u, e := user.Lookup("panel-mariadb")
		if e != nil {
			t.Fatal(e)
		}
		gid, e := strconv.Atoi(u.Gid)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = mariaDBTLSArgsAtIdentity(mariadbConfig(id), id, gid, false, p.TLSIdentities[id]); e != nil {
			t.Fatal(e)
		}
	} else {
		if _, err = os.Lstat(mariadbData(id)); !os.IsNotExist(err) {
			t.Fatal("refusing existing data")
		}
		if _, err = os.Lstat(filepath.Join(mariadbConfig(id), "instance.json")); !os.IsNotExist(err) {
			t.Fatal("refusing existing instance metadata")
		}
	}
	if err = prepareRecoveryMariaDB(ctx, instance, p.TLSIdentities[id]); err != nil {
		t.Fatal(err)
	}
	u, err := user.Lookup("panel-mariadb")
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mariaDBTLSArgsAtIdentity(mariadbConfig(id), id, gid, false, p.TLSIdentities[id]); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err = unix.Lstat(filepath.Join(mariadbConfig(id), mariaDBTLSFile), &st); err != nil || st.Uid != 0 || st.Gid != uint32(gid) || st.Mode&07777 != 0640 {
		t.Fatal("target service group mapping wrong", err)
	}
	sum := sha256.Sum256(p.TLSIdentities[id])
	if err = writeJSON(report, map[string]any{"set_id": m.ID, "source_snapshot_sha256": m.Snapshot.SHA256, "selected_empty_QA_instance_id": id, "source_TLS_sha256": hex.EncodeToString(sum[:]), "authenticated_source_TLS_identity_preserved": true, "target_service_gid": gid, "actual_service_version_verified": true, "other_source_instances_restored": false, "control_metadata_applied": false, "whole_machine_restored": false}); err != nil {
		t.Fatal(err)
	}
	t.Logf("original authenticated TLS identity preserved for selected empty QA instance %s; actual daemon and group mapping verified; whole restore false", id)
}
