//go:build linux

package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeSQLPromotionActualOriginalMySQL80Stage(t *testing.T) {
	if os.Getenv("PANEL_SQL_PROMOTION_QA") != "m410-original80" {
		t.Skip("requires the original failed MySQL8.0 installation on the owned M410 VM")
	}
	host, _ := os.Hostname()
	if os.Geteuid() != 0 || host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("not the owned M410 host")
	}
	const base = "/var/cache/panel-build/b2041098f54e9dc1a964f7efc253e33f/attempts/7151a6e60b9d675fcc101e35709b8670"
	const q = "/var/lib/panel-m410-qa"
	const oldRecord = "/var/lib/panel-executor/installs/b2041098f54e9dc1a964f7efc253e33f.json"
	const oldSHA = "e8ee54f5bdf82cdb1384323bc03b0223b95e7b6fadb684ad90cbd24cc2eecdae"
	fileSHA := func(path string) string {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h := sha256.New()
		if _, err = io.Copy(h, f); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	if fileSHA(oldRecord) != oldSHA || fileSHA(base+"/source.archive") != "0fcdb2e88b5bb151118420745070a34621463dd85a50e1eacd7c3aa1b9d1f4a2" {
		t.Fatal("original failed record or official archive changed")
	}
	var old InstallStatus
	raw, err := os.ReadFile(oldRecord)
	if err != nil || json.Unmarshal(raw, &old) != nil || old.State != "failed" || old.AttemptID != "7151a6e60b9d675fcc101e35709b8670" || old.Error != "构建输出文件超过复制限制" {
		t.Fatal("original terminal failure not retained", err)
	}
	source := base + "/work/stage"
	info, err := os.Stat(source + "/bin/mysqld")
	if err != nil || info.Size() != 496606536 || fileSHA(source+"/bin/mysqld") != "2c3420d4307fb65e537a1458abcb8d66ea4e5a173a264cb4332797a3df7ca719" {
		t.Fatal("not the original large official server binary", err)
	}
	root := q + "/m410-sql-promotion-native"
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal("original QA namespace exists; inspect it, do not replay", err)
	}
	if err := copyBuildTree(source, root+"/generic-rejected"); err == nil {
		t.Fatal("generic 256MiB publication unexpectedly succeeded")
	}
	r, _ := runtimecatalog.Find("mysql-8.0.46")
	dst := root + "/SQL-bounded"
	if err := copyRuntimeBuildTree(r, source, dst); err != nil {
		t.Fatal("fixed SQL promotion did not copy the original official stage", err)
	}
	hashes := map[string]string{}
	err = filepath.WalkDir(source, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(source, path)
		if err != nil || !d.Type().IsRegular() {
			t.Fatal("unexpected original stage type", rel, err)
		}
		want := fileSHA(path)
		if fileSHA(filepath.Join(dst, rel)) != want {
			t.Fatal("complete copied file differs", rel)
		}
		hashes[rel] = want
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for _, binary := range []string{"mysql", "mysqld", "mysqldump"} {
		cmd := exec.Command(dst+"/bin/"+binary, "--no-defaults", "--version")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=/nonexistent", "LD_LIBRARY_PATH=" + dst + "/lib/private:" + dst + "/lib"}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "8.0.46") {
			t.Fatal("copied actual program failed", binary, string(out), err)
		}
		versions[binary] = strings.TrimSpace(string(out))
	}
	if fileSHA(oldRecord) != oldSHA {
		t.Fatal("original failure overwritten")
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal("owned QA copy cleanup failed", err)
	}
	receipt := map[string]any{"passed": true, "scope": "source native copy of original failed official MySQL8.0 stage; not normal install", "original_job": old.JobID, "original_attempt": old.AttemptID, "original_failed_record_SHA256": oldSHA, "large_mysqld_bytes": info.Size(), "copied_files_SHA256": hashes, "actual_versions": versions, "generic_256MiB_still_rejected": true, "SQL_file_bound_bytes": int64(1 << 30), "owned_QA_copies_removed": true, "normal_install_tested": false, "full_P0_passed": false}
	raw, err = json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(q+"/m410-sql-promotion-native-result.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}
