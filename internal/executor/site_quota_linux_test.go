package executor

import (
	"local/panel/internal/core"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

func TestSiteQuotaLive(t *testing.T) {
	dir := os.Getenv("YZ_QUOTA_TEST_DIR")
	if dir == "" {
		t.Skip("requires separate ext4 test filesystem")
	}
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s := Service{Config: Config{SitesDir: dir, StateDir: dir}}
	read := func() core.SiteQuota {
		q, e := s.siteQuota(id, nil)
		if e != nil {
			t.Fatal(e)
		}
		return q
	}
	q := read()
	if q.Project != 3848 || q.Limit != 0 {
		t.Fatal(q)
	}
	apply := func(expected, limit uint64) error {
		_, e := s.siteQuota(id, &core.SiteQuotaChange{Project: 3848, Expected: &expected, Limit: &limit})
		return e
	}
	write := func() (string, error) {
		cmd := exec.Command("dd", "if=/dev/zero", "of="+dir+"/"+id+"/public/actual", "bs=1M", "count=5", "conv=fsync", "status=none")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		cmd.Env = []string{"LC_ALL=C"}
		out, e := cmd.CombinedOutput()
		return string(out), e
	}
	if e := apply(0, 4); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := apply(4096, 0); e != nil {
			t.Error(e)
		} else if msg, err := write(); err != nil || read().Limit != 0 {
			t.Error("write after restore", err, msg)
		} else {
			t.Log("PASS unprivileged 5 MiB write after removal")
		}
	}()
	if read().Limit != 4096 || apply(0, 8) == nil {
		t.Fatal("stale change")
	}
	if err := os.WriteFile(dir+"/"+id+"/public/used", make([]byte, 2<<20), 0600); err != nil {
		t.Fatal(err)
	}
	if read().Used < 2<<20 || apply(4096, 1) == nil {
		t.Fatal("usage check")
	}
	if e := os.WriteFile(dir+"/site-projects.json", []byte(`{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":3848,"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":3848}`), 0600); e != nil {
		t.Fatal(e)
	}
	if apply(4096, 7) == nil {
		t.Fatal("shared project accepted")
	}
	if e := os.WriteFile(dir+"/site-projects.json", []byte(`{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":3848}`), 0600); e != nil {
		t.Fatal(e)
	}
	if msg, err := write(); err == nil || !strings.Contains(msg, "Disk quota exceeded") {
		t.Fatal("expected EDQUOT", err, msg)
	}
	t.Log("PASS unprivileged EDQUOT")
	t.Log("PASS usage, hard limit, stale, shared project and below-usage rejection")
}
