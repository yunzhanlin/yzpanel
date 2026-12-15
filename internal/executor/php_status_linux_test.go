package executor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestFPMStatusFields(t *testing.T) {
	const body = "{\"pool\":\"site\",\"start time\":123,\"idle processes\":0,\"active processes\":2,\"total processes\":2,\"max active processes\":3,\"max children reached\":1,\"accepted conn\":71,\"slow requests\":0}"
	r := parseFPMStatus(body)
	if r == nil || r.Idle != 0 || r.Active != 2 || r.Total != 2 || r.PeakActive != 3 || r.MaxChildrenReached != 1 || r.Accepted != 71 || r.Slow != 0 || r.StartedAt != 123 {
		t.Fatal(r)
	}
	if r.PeakQueue != nil {
		t.Fatal("missing queue peak reported as zero")
	}
	queue := func(value string) string { return strings.TrimSuffix(body, "}") + `,"max listen queue":` + value + "}" }
	if sample := parseFPMStatus(queue("0")); sample == nil || sample.PeakQueue == nil || *sample.PeakQueue != 0 {
		t.Fatal("zero queue peak rejected")
	}
	for _, bad := range []string{queue("-1"), queue("null"), queue("4294967296"), "{}", strings.Replace(body, "site", "site_status", 1), strings.Replace(body, "71", "null", 1), strings.Replace(body, "71", "-1", 1), strings.Replace(body, "71", "9007199254740992", 1), strings.Replace(body, "idle processes", "other", 1), strings.Replace(body, "total processes\":2", "total processes\":1", 1)} {
		if parseFPMStatus(bad) != nil {
			t.Fatal(bad)
		}
	}
}

func TestFPMStatusLive(t *testing.T) {
	binary := os.Getenv("PANEL_TEST_FPM_BINARY")
	if binary == "" {
		t.Skip("requires an isolated Linux PHP-FPM fixture")
	}
	dir, err := os.MkdirTemp("/run", "panel-fpm-observe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	private := dir + "/metrics"
	if err = prepareFPMStatus(private); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(private, dir+"/linked"); err != nil {
		t.Fatal(err)
	}
	if prepareFPMStatus(dir+"/linked") == nil {
		t.Fatal("linked directory accepted")
	}
	if err = os.Mkdir(dir+"/public", 0755); err != nil {
		t.Fatal(err)
	}
	settings := core.DefaultPHPSettings()
	settings.ProcessManager = "dynamic"
	settings.MaxChildren = 1
	settings.SlowLogSeconds = 1
	settings.FPMStatus = true
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.2.36"}
	site.Settings.PHP = &settings
	sock := dir + "/main.sock"
	conf := strings.NewReplacer(phpSlowLogRoot, dir, poolSocket(site), sock, fpmStatusDir(poolID(site)), private, "user = "+siteUser(site.ID), "user = www-data", "group = "+siteUser(site.ID), "group = www-data", "error_log = syslog", "error_log = "+dir+"/test.log").Replace(phpPoolConfiguration(site, dir))
	if err = os.WriteFile(dir+"/fpm.conf", []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "public", "request.php")
	if err = os.WriteFile(script, []byte("<?php usleep(2100000); echo 'processed';"), 0644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-n", "-F", "-y", dir+"/fpm.conf")
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() }()
	master := strconv.Itoa(cmd.Process.Pid)
	check := func(idle, active, accepted, slow uint64) {
		t.Helper()
		var last *core.FPMStatus
		for j := 0; j < 40; j++ {
			last = readFPMStatus(ctx, private, master)
			if last != nil && last.Idle == idle && last.Active == active && last.Total == 1 && last.Accepted == accepted && last.Slow == slow {
				if last.PeakQueue != nil {
					t.Logf("peak queue=%d", *last.PeakQueue)
				}
				t.Logf("idle=%d active=%d total=1 accepted=%d slow=%d peak=%d", idle, active, accepted, slow, last.PeakActive)
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("unexpected FPM status %+v", last)
	}
	check(1, 0, 0, 0)
	if readFPMStatus(ctx, private, "2") != nil {
		t.Fatal("accepted another master")
	}
	done := make(chan error, 1)
	go func() { done <- fastCGIOnce(ctx, sock, script, "processed") }()
	check(0, 1, 1, 0)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	check(1, 0, 1, 1)
	check(1, 0, 1, 1)
}
