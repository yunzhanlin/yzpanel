//go:build linux

package executor

import (
	"bytes"
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryEvidenceClassifiesOnlyInertHistory(t *testing.T) {
	v := recoveryTestSnapshot(t, "")
	inactive := strings.Repeat("a", 32) + "-php-8.4.25"
	active := strings.Repeat("b", 32) + "-php-8.4.25"
	v.manifest.ServiceState = &systemServiceCapture{Services: []systemServiceState{{systemServiceSpec: systemServiceSpec{Kind: "php", ResourceID: inactive}, ActiveState: "inactive", SubState: "dead", Startup: "disabled"}, {systemServiceSpec: systemServiceSpec{Kind: "php", ResourceID: active}, ActiveState: "active", SubState: "running", Startup: "enabled"}}}
	paths := []string{"etc/panel/.first-login.lock", "etc/panel/security-apps/waf-backups/" + strings.Repeat("c", 32) + "/manifest.json", "etc/panel/apache/.archive-transactions/" + strings.Repeat("d", 32) + "/exchange.conf", "etc/panel/sites-archive/22222222222222222222222222222222.conf", "etc/panel/php-sites/bindings/22222222222222222222222222222222.json", "etc/panel/php-sites/restore-bindings/" + strings.Repeat("e", 32) + ".json", "etc/panel/php-sites/" + inactive + "/fpm.conf"}
	paths = append(paths, "etc/panel/security-apps/waf-backups/"+strings.Repeat("c", 32)+"/index.json", "etc/panel/php-sites/bindings/"+strings.Repeat("f", 32)+".json")
	for _, p := range paths {
		v.files[p] = []byte("source history")
	}
	v.files[paths[len(paths)-1]] = []byte(`{"foreign":true}`)
	for _, p := range []string{"etc/panel/security-apps/nginx-waf.json", "etc/panel/php-sites/" + active + "/fpm.conf", "etc/panel/php-sites/bindings/11111111111111111111111111111111.json", "etc/panel/panel-access.conf", "etc/panel/certificates/" + core.ID() + "/key.pem"} {
		v.files[p] = []byte("live metadata")
	}
	files, m, err := buildRecoveryEvidencePlan(context.Background(), v)
	if err != nil || len(files) != len(paths) || len(m.Entries) != len(paths) {
		t.Fatal("inert classification", len(files), err)
	}
	for _, p := range paths {
		if !bytes.Equal(files[p], v.files[p]) {
			t.Fatal("history lost or changed")
		}
	}
	v.files["etc/panel/sites-archive/11111111111111111111111111111111.conf"] = []byte("active site must not be labeled archived")
	if _, _, err = buildRecoveryEvidencePlan(context.Background(), v); err == nil {
		t.Fatal("live site mislabeled history")
	}
}

func TestRecoveryEvidencePrivatePublicationAndReadOnlyReplay(t *testing.T) {
	base, _ := backupRecoveryDirectory(t)
	name := "etc/panel/php-sites/restore-bindings/" + core.ID() + ".json"
	files := map[string][]byte{name: []byte("old source process identity is evidence only")}
	m := recoveryEvidenceManifest{Format: "panel-recovery-evidence-v1", Scope: "inert-source-machine-history-not-executable-recovery", SnapshotSHA256: strings.Repeat("a", 64)}
	if err := publishRecoveryEvidence(context.Background(), base, files, m); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(base, name)
	before, err := os.Stat(p)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatal("history not private")
	}
	if err = publishRecoveryEvidence(context.Background(), base, files, m); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(p)
	if !os.SameFile(before, after) {
		t.Fatal("readonly replay changed inode")
	}
	if err = os.WriteFile(p, []byte("user changed evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = publishRecoveryEvidence(context.Background(), base, files, m); err == nil {
		t.Fatal("foreign evidence overwritten")
	}
}

func TestRecoveryEvidenceRejectsLinkedOrEscapingTargets(t *testing.T) {
	for _, kind := range []string{"path", "parent_link", "leaf_link", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			base, _ := backupRecoveryDirectory(t)
			name := "etc/panel/history.conf"
			data := []byte("authentic")
			switch kind {
			case "path":
				name = "../outside"
			case "parent_link":
				if err := os.Symlink(t.TempDir(), filepath.Join(base, "etc")); err != nil {
					t.Fatal(err)
				}
			case "leaf_link", "hardlink":
				dir := filepath.Join(base, "etc/panel")
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if kind == "leaf_link" {
					if err := os.Symlink("outside", filepath.Join(base, name)); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(filepath.Join(base, name), data, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Link(filepath.Join(base, name), filepath.Join(base, "second")); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := publishRecoveryEvidence(context.Background(), base, map[string][]byte{name: data}, recoveryEvidenceManifest{}); err == nil {
				t.Fatal("unsafe evidence path accepted")
			}
		})
	}
}
