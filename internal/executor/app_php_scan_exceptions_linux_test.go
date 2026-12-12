//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestPHPScanExceptionAppliesOnlyToAnExactFileFingerprintAndRule(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires the native executor account")
	}
	_, site := fileFixture(t)
	source := filepath.Join(site, "public", "approved.php")
	other := filepath.Join(site, "public", "unchanged.php")
	data := []byte("<?php /* example fwrite( */ echo 'hello';")
	for _, name := range []string{source, other} {
		if err := os.WriteFile(name, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	security := t.TempDir()
	if err := os.MkdirAll(filepath.Join(security, "modules", phpQuarantineModule), 0700); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SitesDir: filepath.Dir(site), SecurityDir: security})
	id := filepath.Base(site)
	ctx := context.Background()
	in := core.AppModuleInput{SiteID: id, Path: "approved.php", ExpectedSHA: phpSHA(data), PHPScanRule: "untrusted-file-write"}
	current, err := s.phpScanExceptions(ctx, "scan-exceptions", in)
	if err != nil || current.Revision != 0 || len(current.Entries) != 0 {
		t.Fatal(current, err)
	}
	current, err = s.phpScanExceptions(ctx, "save-scan-exception", in)
	if err != nil || current.Revision != 1 || len(current.Entries) != 1 {
		t.Fatal(current, err)
	}
	if _, err := s.phpScanExceptions(ctx, "remove-scan-exception", in); err == nil {
		t.Fatal("accepted stale policy revision")
	}
	scan := func(reviewed, findings int) {
		t.Helper()
		out, err := s.modulePHPScan(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		rows := out.(map[string]any)
		if rows["reviewed_hits"] != reviewed || rows["findings_count"] != findings {
			t.Fatalf("unexpected scope of the scanner exception: %+v", rows)
		}
	}
	scan(1, 1)
	changed := append(append([]byte(nil), data...), '\n')
	if err := os.WriteFile(source, changed, 0644); err != nil {
		t.Fatal(err)
	}
	scan(0, 2)
	in.ExpectedRevision = current.Revision
	current, err = s.phpScanExceptions(ctx, "remove-scan-exception", in)
	if err != nil || current.Revision != 2 || len(current.Entries) != 0 {
		t.Fatal(current, err)
	}
	in.ExpectedRevision = current.Revision
	if _, err := s.phpScanExceptions(ctx, "save-scan-exception", in); err == nil {
		t.Fatal("accepted a stale content fingerprint for a new exception")
	}
	scan(0, 2)
	confirmed, err := os.ReadFile(source)
	if err != nil || phpSHA(confirmed) != phpSHA(changed) {
		t.Fatal("scanner exception workflow changed a website file", err)
	}
}
