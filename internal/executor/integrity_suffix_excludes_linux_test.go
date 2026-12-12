//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"local/panel/internal/core"
)

func TestIntegritySuffixExcludesSignExactExistingFiles(t *testing.T) {
	svc, siteID, _ := appReliabilityFixture(t)
	ctx := context.Background()
	const app = core.IntegrityKernelEnterpriseApplication
	fixtureWrite(t, svc, siteID, "index.php", "<?php echo 'site';")
	fixtureWrite(t, svc, siteID, "events.LOG", "before")
	fixtureWrite(t, svc, siteID, "keep.tmp", "temporary")
	fixtureWrite(t, svc, siteID, "literal.txt", "explicit exclusion")
	input := core.AppModuleInput{SiteID: siteID, Excludes: []string{"literal.txt"}, ExcludeSuffixes: []string{"log", "tmp"}}
	if _, err := svc.moduleIntegrity(ctx, app, "baseline", input); err != nil {
		t.Fatal(err)
	}
	before, err := svc.readIntegrityBaseline(app, siteID)
	if err != nil || len(before.Files) != 1 || before.Files["index.php"].SHA == "" ||
		!slices.Equal(before.Excludes, []string{"events.LOG", "keep.tmp", "literal.txt"}) {
		t.Fatalf("wrong signed baseline after expanding suffixes: %+v %v", before, err)
	}
	public := filepath.Join(svc.Config.SitesDir, siteID, "public")
	if err := os.Symlink("index.php", filepath.Join(public, "linked.tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.moduleIntegrity(ctx, app, "baseline", input); err == nil {
		t.Fatal("suffix matching accepted a symbolic link")
	}
	after, err := svc.readIntegrityBaseline(app, siteID)
	if err != nil || after.Signature != before.Signature {
		t.Fatal("failed suffix matching replaced the prior signed baseline", err)
	}
	if err := os.Remove(filepath.Join(public, "linked.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(public, "index.php"), filepath.Join(public, "linked.tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.moduleIntegrity(ctx, app, "baseline", input); err == nil {
		t.Fatal("suffix matching accepted a hard link")
	}
	if err := os.Remove(filepath.Join(public, "linked.tmp")); err != nil {
		t.Fatal(err)
	}

	site, err := svc.openFiles(siteID)
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	_, receipts, err := expandIntegritySuffixExcludes(ctx, site, input.Excludes, input.ExcludeSuffixes)
	if err != nil || len(receipts) != 2 {
		t.Fatal("expected independently pinned suffix matches", err)
	}
	if err := os.Rename(filepath.Join(public, "events.LOG"), filepath.Join(public, "previous.LOG")); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, svc, siteID, "events.LOG", "replacement inode")
	if err := verifyIntegritySuffixExcludes(site, receipts); err == nil {
		t.Fatal("recheck silently accepted a replacement inode")
	}
}
