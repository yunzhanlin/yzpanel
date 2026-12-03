//go:build linux

package executor

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

type recoveryWebZIPTestEntry struct {
	Name string
	Body string
	Mode os.FileMode
}

func recoveryWebTestZIP(t *testing.T, entries []recoveryWebZIPTestEntry) (*os.File, core.SiteBackup) {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	var total int64
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.Name, Method: zip.Store}
		h.SetMode(e.Mode)
		out, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = out.Write([]byte(e.Body)); err != nil {
			t.Fatal(err)
		}
		if !e.Mode.IsDir() {
			total += int64(len(e.Body))
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "site.zip")
	if err := os.WriteFile(p, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, core.SiteBackup{Files: len(entries), SourceBytes: total}
}

func TestRecoveryWebZIPRejectsInvalidArchivesBeforeWriting(t *testing.T) {
	for _, kind := range []string{"valid", "outside_public", "traversal", "duplicate", "file_directory", "symlink", "directory_data", "entry_count", "source_length"} {
		t.Run(kind, func(t *testing.T) {
			entries := []recoveryWebZIPTestEntry{{"public/index.php", "original application", 0644}, {"public/assets/", "", os.ModeDir | 0750}, {"public/assets/theme.css", "original style", 0644}}
			switch kind {
			case "outside_public":
				entries[0].Name = "private/key"
			case "traversal":
				entries[0].Name = "public/../outside"
			case "duplicate":
				entries = append(entries, entries[0])
			case "file_directory":
				entries[0].Name = "public/assets"
			case "symlink":
				entries[0].Mode = os.ModeSymlink | 0777
			}
			f, b := recoveryWebTestZIP(t, entries)
			if kind == "directory_data" {
				// Go's ZIP writer refuses directory payloads. Corrupt the directory's
				// central size field to exercise validation of hostile ZIP metadata.
				raw, e := os.ReadFile(f.Name())
				if e != nil {
					t.Fatal(e)
				}
				found := false
				for offset := bytes.Index(raw, []byte("PK\x01\x02")); offset >= 0 && offset+46 <= len(raw); {
					n := int(binary.LittleEndian.Uint16(raw[offset+28:]))
					if offset+46+n > len(raw) {
						t.Fatal("invalid fixture central directory")
					}
					if string(raw[offset+46:offset+46+n]) == "public/assets/" {
						binary.LittleEndian.PutUint32(raw[offset+24:], 1)
						found = true
						break
					}
					offset += 46 + n + int(binary.LittleEndian.Uint16(raw[offset+30:])) + int(binary.LittleEndian.Uint16(raw[offset+32:]))
				}
				if !found {
					t.Fatal("fixture directory header missing")
				}
				if e = os.WriteFile(f.Name(), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "entry_count" {
				b.Files++
			}
			if kind == "source_length" {
				b.SourceBytes++
			}
			_, err := planRecoveryWebZIP(f, b)
			if (kind == "valid") != (err == nil) {
				t.Fatalf("archive result: %v", err)
			}
		})
	}
}

func TestRecoveryWebExtractionOwnsDataAndRefusesChangedReplay(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned anonymous file publication")
	}
	f, b := recoveryWebTestZIP(t, []recoveryWebZIPTestEntry{{"public/index.php", "<?php echo 'original';", 0644}, {"public/assets/deep/theme.css", "original stylesheet", 0644}})
	p, err := planRecoveryWebZIP(f, b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	anchor, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	if err = extractRecoveryWebZIP(context.Background(), p, anchor, 65533, 65532); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	want, err := recoveryWebTreeDigest(context.Background(), root, 65533, 65532)
	if err != nil {
		t.Fatal(err)
	}
	if err = extractRecoveryWebZIP(context.Background(), p, anchor, 65533, 65532); err != nil {
		t.Fatal(err)
	}
	got, err := recoveryWebTreeDigest(context.Background(), root, 65533, 65532)
	if err != nil || got != want {
		t.Fatal("verified replay changed data")
	}
	index := filepath.Join(dir, "index.php")
	if err = os.WriteFile(index, []byte("external changed data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err = extractRecoveryWebZIP(context.Background(), p, anchor, 65533, 65532); err == nil {
		t.Fatal("changed application overwritten")
	}
	raw, err := os.ReadFile(index)
	if err != nil || string(raw) != "external changed data" {
		t.Fatal("external data not retained")
	}
}

func TestRecoveryWebExtractionProcessHelper(t *testing.T) {
	if os.Getenv("PANEL_WEB_EXTRACTION_HELPER") != "1" {
		return
	}
	f, err := os.Open(os.Getenv("PANEL_WEB_EXTRACTION_ZIP"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var backup core.SiteBackup
	if err = json.Unmarshal([]byte(os.Getenv("PANEL_WEB_EXTRACTION_BACKUP")), &backup); err != nil {
		t.Fatal(err)
	}
	p, err := planRecoveryWebZIP(f, backup)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := os.Open(os.Getenv("PANEL_WEB_EXTRACTION_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	err = extractRecoveryWebZIPCheckpoint(context.Background(), p, anchor, 65533, 65532, func(phase string) error {
		if phase == os.Getenv("PANEL_WEB_EXTRACTION_KILL_AT") {
			return syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal("interruption point not reached")
}

func TestRecoveryWebExtractionSurvivesSIGKILL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned anonymous file publication")
	}
	for _, phase := range []string{"before-file-publication", "after-file-publication", "before-directory-publication"} {
		t.Run(phase, func(t *testing.T) {
			f, b := recoveryWebTestZIP(t, []recoveryWebZIPTestEntry{{"public/index.php", "keep application", 0644}, {"public/assets/theme.css", "keep style", 0644}})
			dir := t.TempDir()
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestRecoveryWebExtractionProcessHelper$", "-test.timeout=20s")
			child.Env = append(os.Environ(), "PANEL_WEB_EXTRACTION_HELPER=1", "PANEL_WEB_EXTRACTION_ZIP="+f.Name(), "PANEL_WEB_EXTRACTION_DIR="+dir, "PANEL_WEB_EXTRACTION_BACKUP="+string(raw), "PANEL_WEB_EXTRACTION_KILL_AT="+phase)
			output, err := child.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || !exit.ProcessState.Sys().(syscall.WaitStatus).Signaled() || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("not SIGKILL: %v %s", err, output)
			}
			p, err := planRecoveryWebZIP(f, b)
			if err != nil {
				t.Fatal(err)
			}
			anchor, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer anchor.Close()
			if err = extractRecoveryWebZIP(context.Background(), p, anchor, 65533, 65532); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Fatal("partial temporary names survived", err)
			}
			body, err := os.ReadFile(filepath.Join(dir, "index.php"))
			if err != nil || string(body) != "keep application" {
				t.Fatal("resumed application differs")
			}
		})
	}
}

func TestRecoveryWebExtractionCancellationAndForeignEntries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned anonymous file publication")
	}
	for _, kind := range []string{"cancel", "foreign", "symlink", "wrong_owner", "wrong_mode"} {
		t.Run(kind, func(t *testing.T) {
			f, b := recoveryWebTestZIP(t, []recoveryWebZIPTestEntry{{"public/index.php", "application", 0644}})
			p, err := planRecoveryWebZIP(f, b)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			anchor, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer anchor.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "cancel":
				cancel()
			case "foreign":
				os.WriteFile(filepath.Join(dir, "external"), []byte("retain"), 0600)
			case "symlink":
				os.Symlink(filepath.Join(t.TempDir(), "outside"), filepath.Join(dir, "index.php"))
			case "wrong_owner":
				os.WriteFile(filepath.Join(dir, "index.php"), []byte("application"), 0644)
			case "wrong_mode":
				os.WriteFile(filepath.Join(dir, "index.php"), []byte("application"), 0600)
				os.Chown(filepath.Join(dir, "index.php"), 65533, 65532)
			}
			if err = extractRecoveryWebZIP(ctx, p, anchor, 65533, 65532); err == nil {
				t.Fatal("unsafe stage accepted")
			}
		})
	}
}

func TestRecoveryWebConfigurationRefusesOverwriteAndLinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned configuration publication")
	}
	for _, kind := range []string{"valid", "public_chain_replay", "changed", "link", "foreign_owner", "outside"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			name := "etc/panel/nginx/active.json"
			mode := os.FileMode(0600)
			body := []byte(`{"id":"nginx-system"}`)
			if kind == "outside" {
				name = "etc/panel/certificates/../shadow"
				if err := recoveryWebNewConfigAt(dir, name, body, mode); err == nil {
					t.Fatal("outside path accepted")
				}
				return
			}
			if kind == "public_chain_replay" {
				name = "etc/panel/certificates/" + strings.Repeat("a", 32) + "/chain.pem"
				mode = 0644
			}
			if err := recoveryWebNewConfigAt(dir, name, body, mode); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, strings.TrimPrefix(name, "etc/panel/"))
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "changed":
				os.WriteFile(path, []byte("retain changed config"), mode)
			case "link":
				os.Rename(path, path+"-saved")
				os.Symlink(path+"-saved", path)
			case "foreign_owner":
				os.Chown(path, 65533, 65532)
			}
			err = recoveryWebNewConfigAt(dir, name, body, mode)
			if (kind == "valid" || kind == "public_chain_replay") != (err == nil) {
				t.Fatal("configuration result", err)
			}
			if kind == "valid" || kind == "public_chain_replay" {
				after, e := os.Stat(path)
				if e != nil || !os.SameFile(before, after) {
					t.Fatal("configuration replay replaced file")
				}
			}
		})
	}
}

func recoveryWebSnapshotFixture(t *testing.T) (verifiedSystemBundle, recoverySetManifest) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE sites(id TEXT,name TEXT,domain TEXT,slug TEXT,status TEXT,created_at TEXT,updated_at TEXT,runtime_instance_id TEXT,php_version_id TEXT,settings_json TEXT,settings_revision INTEGER); CREATE TABLE site_archives(site_id TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("1", 32)
	_, err = db.Exec("INSERT INTO sites VALUES(?,?,?,?,?,?,?,?,?,?,?)", id, "recovered", "recovered.localhost", "recovered", "running", core.Now(), core.Now(), "", "php-8.4.25", "{}", 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("INSERT INTO sites VALUES(?,?,?,?,?,?,?,?,?,?,?)", strings.Repeat("2", 32), "archived", "archive.localhost", "archive", "archived", core.Now(), core.Now(), "", "", "{}", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v := verifiedSystemBundle{manifest: systemBackupManifest{Arch: runtime.GOARCH}, files: map[string][]byte{"var/lib/panel/panel.db": raw}}
	m := recoverySetManifest{Members: []recoverySetMember{{Kind: "site", Path: "backups/sites/" + id + "/" + strings.Repeat("3", 32) + ".zip", Site: &core.SiteBackup{SiteID: id, ID: strings.Repeat("3", 32)}}}}
	return v, m
}

func TestRecoveryWebPlanRetainsSourceIdentityAndExcludesArchives(t *testing.T) {
	v, m := recoveryWebSnapshotFixture(t)
	p, err := buildRecoveryWebPlan(context.Background(), v, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sites) != 1 || p.Sites[0].ID != strings.Repeat("1", 32) || p.Sites[0].PHPVersionID != "php-8.4.25" || p.NginxID != "nginx-system" || !reflect.DeepEqual(p.Backups[p.Sites[0].ID], m.Members[0]) {
		t.Fatal("source website identity lost")
	}
}

func TestRecoveryWebPlanRefusesMissingAndUnboundMembers(t *testing.T) {
	for _, kind := range []string{"missing", "wrong_site", "wrong_path", "duplicate", "wrong_arch", "wrong_nginx"} {
		t.Run(kind, func(t *testing.T) {
			v, m := recoveryWebSnapshotFixture(t)
			switch kind {
			case "missing":
				m.Members = nil
			case "wrong_site":
				m.Members[0].Site.SiteID = strings.Repeat("4", 32)
			case "wrong_path":
				m.Members[0].Path = "backups/sites/foreign.zip"
			case "duplicate":
				m.Members = append(m.Members, m.Members[0])
			case "wrong_arch":
				v.manifest.Arch = "arm64"
				if runtime.GOARCH == "arm64" {
					v.manifest.Arch = "amd64"
				}
			case "wrong_nginx":
				v.files["etc/panel/nginx/active.json"] = []byte(`{"id":"php-8.4.25"}`)
			}
			if _, err := buildRecoveryWebPlan(context.Background(), v, m); err == nil {
				t.Fatal("unbound website plan accepted")
			}
		})
	}
}

func TestRecoveryWebApplyDoesNotGenerateWelcomePage(t *testing.T) {
	s := testService(t, func(_ context.Context, name string, _ ...string) (string, error) {
		if name == "/usr/bin/systemctl" {
			return "inactive", errors.New("inactive")
		}
		return "", errors.New("expected syntax check failure")
	})
	site := core.Site{ID: core.ID(), Name: "original app", Domain: "original.localhost", Slug: "original", Status: "running"}
	dir := filepath.Join(s.Config.SitesDir, site.ID)
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	marker, _ := json.Marshal(map[string]string{"id": site.ID, "domain": site.Domain})
	os.WriteFile(filepath.Join(dir, ".panel-site.json"), marker, 0600)
	os.Mkdir(filepath.Join(dir, "public"), 0755)
	os.WriteFile(filepath.Join(dir, "public", "app.txt"), []byte("original data"), 0644)
	_, err := s.applySite(context.Background(), core.ApplyRequest{Site: site, JobID: core.ID(), Enabled: true}, true)
	if err == nil {
		t.Fatal("expected service fixture failure")
	}
	if _, err = os.Lstat(filepath.Join(dir, "public", "index.html")); !os.IsNotExist(err) {
		t.Fatal("recovery inserted a welcome page")
	}
	got, err := os.ReadFile(filepath.Join(dir, "public", "app.txt"))
	if err != nil || string(got) != "original data" {
		t.Fatal("application altered")
	}
}
