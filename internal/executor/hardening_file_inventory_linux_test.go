//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestHardeningFileInventoryReportsActualMetadata(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native root-owned fixture")
	}
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := os.Mkdir(etc, 0755); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"passwd": 0644, "shadow": 0644, "sudoers": 0440} {
		path := filepath.Join(etc, name)
		if err := os.WriteFile(path, []byte("fixture content is not part of the report"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("shadow", filepath.Join(etc, "gshadow")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(etc, "passwd"), filepath.Join(etc, "group")); err != nil {
		t.Fatal(err)
	}
	out := taskInventory{View: "critical-files"}
	if err := New(Config{SystemRoot: root}).hardeningFileInventory(&out); err != nil {
		t.Fatal(err)
	}
	rows := map[string]map[string]string{}
	for _, row := range out.Rows {
		rows[row["path"]] = row
	}
	if rows["/etc/shadow"]["repair_token"] == "" || rows["/etc/gshadow"]["repair_token"] != "" ||
		rows["/etc/group"]["repair_token"] != "" || rows["/etc/sudoers"]["repair_token"] != "" {
		t.Fatal("repair authority did not match the safe surplus permission")
	}
	if out.Partial || len(rows) != len(core.HardeningFileRules())+len(core.HardeningFixedProtectionTargets()) || rows["/etc/sudoers"]["state"] != "权限符合" ||
		rows["/etc/shadow"]["mode"] != "0644" || rows["/etc/shadow"]["state"] != "权限需核对" ||
		rows["/etc/gshadow"]["state"] != "符号链接" || rows["/etc/gshadow"]["mode"] != "—" ||
		rows["/etc/group"]["state"] != "文件类型异常" || rows["/etc/crontab"]["state"] != "未发现" ||
		rows["/etc/ssh/sshd_config"]["state"] != "未发现" || rows["/etc/cron.d"]["target_kind"] != "directory" ||
		rows["/var/spool/cron/crontabs"]["target_kind"] != "directory" || rows["/var/spool/cron/crontabs"]["state"] != "未发现" {
		t.Fatalf("wrong critical-file metadata: %+v", rows)
	}
	path := filepath.Join(etc, "shadow")
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	token := rows["/etc/shadow"]["repair_token"]
	if _, err := repairHardeningFileModeAt(etc, "gshadow", token); err == nil {
		t.Fatal("symbolic link accepted for mode repair")
	}
	if _, err := repairHardeningFileModeAt(etc, "shadow", strings.Repeat("0", 64)); err == nil {
		t.Fatal("different original observation accepted")
	}
	fixed, err := repairHardeningFileModeAt(etc, "shadow", token)
	if err != nil || !fixed.ValidFor("shadow") || fixed.Before != 0644 || fixed.After != 0640 {
		t.Fatalf("failed to verify actual restrictive permission update: %#v %v", fixed, err)
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(original, current) || current.Mode().Perm() != 0640 {
		t.Fatal("repair changed identity or reported unobserved permissions", err)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "fixture content is not part of the report" {
		t.Fatal("repair modified file contents", err)
	}
	if _, err := repairHardeningFileModeAt(etc, "shadow", token); err == nil {
		t.Fatal("stale observation could change file again")
	}

}
