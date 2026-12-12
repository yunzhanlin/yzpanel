//go:build linux

package executor

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSummarizeSiteTrafficUsesOnlyManagedSiteLogs(t *testing.T) {
	base := t.TempDir()
	now := time.Now().In(trafficZone).Truncate(time.Second)
	id := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	today := now.Format(time.RFC3339)
	yesterday := now.AddDate(0, 0, -1).Format(time.RFC3339)
	oldestDay := now.AddDate(0, 0, -6).Format(time.RFC3339)
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(base, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("panel-"+id+".access.log", `{"time":"`+today+`","bytes":120}`+"\n"+`{"time":"`+today+`","bytes":30}`+"\n"+`{"time":"`+oldestDay+`","bytes":12}`+"\n")
	write("panel-other.access.log", `{"time":"`+today+`","bytes":9000}`+"\n")
	archive, err := os.Create(filepath.Join(base, "panel-"+id+".access.log.20260922-100000.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(archive)
	if _, err := gz.Write([]byte(`{"time":"` + yesterday + `","bytes":75}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := summarizeSiteTraffic(base, []string{id}, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Partial || len(result.Days) != 7 || len(result.Sites) != 1 || result.Sites[0].TodayBytes != 150 || result.Sites[0].TodayRequests != 2 || !result.Sites[0].LogAvailable {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Days[0].Bytes != 12 || result.Days[0].Requests != 1 || result.Days[5].Bytes != 75 || result.Days[6].Bytes != 150 || result.Days[6].Requests != 2 {
		t.Fatalf("unexpected days: %+v", result.Days)
	}
	if len(result.Sites[0].Days) != 7 || result.Sites[0].Days[5] != result.Days[5] {
		t.Fatal("missing rotated site data")
	}
	second := strings.Repeat("b", 32)
	write("panel-"+second+".access.log", `{"time":"`+today+`","bytes":42}`+"\n")
	split, e := summarizeSiteTraffic(base, []string{id, second}, now)
	if e != nil || split.Sites[0].Days[6].Bytes != 150 || split.Sites[1].Days[6].Bytes != 42 || split.Sites[1].Days[5].Bytes != 0 || split.Days[6].Bytes != 192 {
		t.Fatal("cross-site traffic", e)
	}
	missing := "11223344556677889900112233445566"
	withMissing, err := summarizeSiteTraffic(base, []string{id, missing}, now)
	if err != nil || !withMissing.Partial || len(withMissing.Sites) != 2 || withMissing.Sites[1].LogAvailable || withMissing.Days[0].Bytes != 12 {
		t.Fatalf("missing site did not preserve observed totals: %+v, %v", withMissing, err)
	}
	if _, err = summarizeSiteTraffic(base, []string{"../etc/passwd"}, now); err == nil {
		t.Fatal("invalid site ID accepted")
	}
}

func TestSummarizeSiteTrafficEmptyLogDirectory(t *testing.T) {
	id := strings.Repeat("a", 32)
	result, err := summarizeSiteTraffic(t.TempDir(), []string{id}, time.Now())
	if err != nil || !result.Partial || len(result.Sites) != 1 || result.Sites[0].LogAvailable {
		t.Fatalf("empty directory: %+v, %v", result, err)
	}
}

func TestSummarizeSiteTrafficRejectsSymlinkLog(t *testing.T) {
	base := t.TempDir()
	id := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
	target := filepath.Join(base, "safe.txt")
	if err := os.WriteFile(target, []byte(strings.Repeat("x", 12)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(base, "panel-"+id+".access.log")); err != nil {
		t.Fatal(err)
	}
	if _, err := summarizeSiteTraffic(base, []string{id}, time.Now()); err == nil {
		t.Fatal("symlink log accepted")
	}
}
