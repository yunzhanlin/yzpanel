//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func TestCompletedRecoveryPhaseReadOnlyLockAndReceipt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root completed phase reader")
	}
	work := t.TempDir()
	// testing.TempDir creates its child with 0777 before umask. The real
	// recovery workspace contract is 0700, regardless of the test runner's umask.
	if err := os.Chmod(work, 0700); err != nil {
		t.Fatal(err)
	}
	var out recoveryWebJournal
	if release, err := lockCompletedRecoveryPhase(work, "web-recovery.lock", "web-reconstruction.json", &out); err == nil {
		release()
		t.Fatal("missing completion material accepted")
	}
	entries, _ := os.ReadDir(work)
	if len(entries) != 0 {
		t.Fatal("read-only verifier created files")
	}
	lock := filepath.Join(work, "web-recovery.lock")
	journal := filepath.Join(work, "web-reconstruction.json")
	os.WriteFile(lock, nil, 0600)
	raw, _ := json.Marshal(recoveryWebJournal{Report: RecoveryWebReport{Phase: "websites_complete"}, Sites: map[string]recoveryWebSiteState{}})
	os.WriteFile(journal, raw, 0600)
	before, _ := os.Stat(journal)
	f, err := os.OpenFile(lock, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if release, err := lockCompletedRecoveryPhase(work, "web-recovery.lock", "web-reconstruction.json", &out); err == nil {
		release()
		t.Fatal("active component bypassed")
	}
	f.Close()
	release, err := lockCompletedRecoveryPhase(work, "web-recovery.lock", "web-reconstruction.json", &out)
	if err != nil {
		t.Fatal(err)
	}
	release()
	after, _ := os.Stat(journal)
	data, _ := os.ReadFile(journal)
	if !os.SameFile(before, after) || before.ModTime() != after.ModTime() || string(data) != string(raw) {
		t.Fatal("completed read rewrote original journal")
	}
	if err = os.Link(journal, filepath.Join(t.TempDir(), "foreign-link")); err != nil {
		t.Fatal(err)
	}
	if release, err = lockCompletedRecoveryPhase(work, "web-recovery.lock", "web-reconstruction.json", &out); err == nil {
		release()
		t.Fatal("linked completion journal accepted")
	}
}

func completedWebFixture(t *testing.T) (verifiedSystemBundle, recoverySetManifest, recoveryWebPlan, recoveryWebJournal, string, map[string]string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root completed website verification")
	}
	root := t.TempDir()
	id := strings.Repeat("3", 32)
	home := filepath.Join(root, id)
	public := filepath.Join(home, "public")
	if err := os.MkdirAll(public, 0755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(home, 0755)
	f, backup := recoveryWebTestZIP(t, []recoveryWebZIPTestEntry{{"public/index.php", "<?php echo 'restored';", 0644}})
	plan, err := planRecoveryWebZIP(f, backup)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := os.Open(public)
	if err != nil {
		t.Fatal(err)
	}
	if err = extractRecoveryWebZIP(context.Background(), plan, anchor, 65533, 65532); err != nil {
		t.Fatal(err)
	}
	anchor.Close()
	base, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	h, err := base.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	hi, err := nativeLogDirectoryIdentity(h)
	h.Close()
	if err != nil {
		t.Fatal(err)
	}
	pr, err := os.OpenRoot(public)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := recoveryWebTreeDigest(context.Background(), pr, 65533, 65532)
	pr.Close()
	if err != nil {
		t.Fatal(err)
	}
	pf, _ := os.Open(public)
	pi, err := nativeLogDirectoryIdentity(pf)
	pf.Close()
	if err != nil {
		t.Fatal(err)
	}
	name := "/etc/panel/sites-enabled/" + id + ".conf"
	configs := map[string]string{name: core.Hash("generated original block")}
	state := recoveryWebSiteState{Phase: "complete", HomeDevice: hi.Device, HomeInode: hi.Inode, PublicDevice: pi.Device, PublicInode: pi.Inode, UID: 65533, GID: 65532, TreeSHA256: digest, Configs: map[string]string{name: configs[name]}}
	v := verifiedSystemBundle{files: map[string][]byte{strings.TrimPrefix(name, "/"): []byte("authenticated source with WAF block")}}
	m := recoverySetManifest{}
	p := recoveryWebPlan{Sites: []core.Site{{ID: id}}}
	j := recoveryWebJournal{Report: RecoveryWebReport{Sites: 1, Phase: "websites_complete", WebsitesReconstructed: true}, Sites: map[string]recoveryWebSiteState{id: state}}
	return v, m, p, j, root, configs
}

func TestCompletedRecoveryWebAcceptsAuthenticatedLaterWAFAndRejectsOtherChange(t *testing.T) {
	v, m, p, j, root, configs := completedWebFixture(t)
	digest := func(name string) (string, error) { return configs[name], nil }
	if err := verifyCompletedRecoveryWebAt(context.Background(), v, m, p, j, root, digest); err != nil {
		t.Fatal(err)
	}
	name := "/etc/panel/sites-enabled/" + p.Sites[0].ID + ".conf"
	configs[name] = core.Hash(string(v.files[strings.TrimPrefix(name, "/")]))
	if err := verifyCompletedRecoveryWebAt(context.Background(), v, m, p, j, root, digest); err != nil {
		t.Fatal("authenticated later WAF stage refused", err)
	}
	configs[name] = core.Hash("external unrelated modification")
	if err := verifyCompletedRecoveryWebAt(context.Background(), v, m, p, j, root, digest); err == nil {
		t.Fatal("external config accepted")
	}
	configs[name] = j.Sites[p.Sites[0].ID].Configs[name]
	os.WriteFile(filepath.Join(root, p.Sites[0].ID, "public/index.php"), []byte("external public data"), 0644)
	if err := verifyCompletedRecoveryWebAt(context.Background(), v, m, p, j, root, digest); err == nil {
		t.Fatal("changed public data accepted")
	}
}

func TestCompletedRecoveryWebRequiresFullConfigurationCoverage(t *testing.T) {
	v, m, p, j, root, configs := completedWebFixture(t)
	delete(j.Sites[p.Sites[0].ID].Configs, "/etc/panel/sites-enabled/"+p.Sites[0].ID+".conf")
	if err := verifyCompletedRecoveryWebAt(context.Background(), v, m, p, j, root, func(name string) (string, error) { return configs[name], nil }); err == nil {
		t.Fatal("empty config map accepted as completed website")
	}
}
