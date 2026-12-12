//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestPHPSlowLogNativePoolAndRotation(t *testing.T) {
	if os.Getenv("PANEL_QA_PHP_SLOW_LOG") != "1" {
		t.Skip("requires the existing isolated AMD64 PHP fixture")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-php84existingx" || os.Geteuid() != 0 {
		t.Fatal("expected owned AMD64 PHP guest")
	}
	release, ok := runtimecatalog.Find("php-8.4.25")
	if _, err := LoadRuntime(release.ID); !ok || err != nil {
		t.Fatal("exact PHP fixture unavailable", err)
	}
	dir, err := os.MkdirTemp("/run", "panel-php-slow-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(dir, "slow")
	settings := core.DefaultPHPSettings()
	site := core.Site{ID: core.ID(), PHPVersionID: release.ID}
	site.Settings.PHP = &settings
	oldPool := poolID(site)
	settings.SlowLogSeconds = 1
	settings.ProcessManager = "dynamic"
	if poolID(site) == oldPool {
		t.Fatal("configured slowlog reused the prior pool identity")
	}
	if err := preparePHPSlowLog(logDir, site.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(site.ID+".log", filepath.Join(logDir, strings.Repeat("9", 32)+".log")); err != nil {
		t.Fatal(err)
	}
	if err := preparePHPSlowLog(logDir, strings.Repeat("9", 32)); err == nil {
		t.Fatal("existing symlink became an eligible PHP slow log")
	}
	socket := filepath.Join(dir, "php.sock")
	config := phpPoolConfiguration(site, dir)
	config = strings.NewReplacer(
		phpSlowLogRoot, logDir,
		poolSocket(site), socket,
		"user = "+siteUser(site.ID), "user = www-data",
		"group = "+siteUser(site.ID), "group = www-data",
	).Replace(config)
	cfg := filepath.Join(dir, "fpm.conf")
	if err := os.WriteFile(cfg, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "public", "slow-request.php")
	if err := writePHPSessionNativeScript(script, []byte("<?php function nativeSlowFixture() { usleep(2100000); } nativeSlowFixture(); echo 'request processed';")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	if out, err := RunCommand(ctx, release.FPM(), "-n", "-t", "--fpm-config", cfg); err != nil {
		t.Fatal("FPM rejects rendered config", out, err)
	}
	unit := "panel-qa-php-slow-" + site.ID[:12] + ".service"
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer stopCancel()
		if out, err := RunCommand(stopCtx, "/usr/bin/systemctl", "stop", unit); err != nil {
			t.Error("temporary service did not stop", out, err)
		}
	})
	if out, err := RunCommand(ctx, "/usr/bin/systemd-run", "--unit="+unit, "--collect", "--property=ProtectSystem=strict", "--property=ReadWritePaths="+dir,
		"--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes", "--property=UMask=0027",
		release.FPM(), "-n", "--nodaemonize", "--fpm-config", cfg); err != nil {
		t.Fatal("temporary service failed", out, err)
	}
	if err := fastCGIProbe(ctx, socket, script, "request processed"); err != nil {
		t.Fatal("application request failed", err)
	}
	log, state, truncated := samplePHPSlowLog(logDir, site.ID, true)
	if state != "ready" || truncated || !strings.Contains(log, "nativeSlowFixture()") || !strings.Contains(log, "slow-request.php") {
		nativeJournal, _ := RunCommand(ctx, "/usr/bin/journalctl", "--unit="+unit, "--lines=20", "--no-pager")
		t.Fatal("FPM did not produce an actual stack trace", state, log, nativeJournal)
	}
	active := filepath.Join(logDir, site.ID+".log")
	file, err := os.OpenFile(active, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(strings.Repeat("rotation padding\n", phpSlowLogRotateSize/16+1)); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	root, err := openPrivateBackupRoot(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := rotatePHPSlowLog(root, site.ID); err != nil {
		t.Fatal(err)
	}
	archive, err := os.ReadFile(filepath.Join(logDir, site.ID+".previous"))
	if err != nil || !strings.Contains(string(archive), "nativeSlowFixture()") {
		t.Fatal("prior native trace was lost on rotation", err)
	}
	if err := fastCGIProbe(ctx, socket, script, "request processed"); err != nil {
		t.Fatal("application request failed after rotation", err)
	}
	log, state, truncated = samplePHPSlowLog(logDir, site.ID, false)
	if state != "disabled" || !truncated || !strings.Contains(log, "nativeSlowFixture()") {
		t.Fatal("next trace was lost or exceeded the read limit", state, truncated)
	}
	if info, err := os.Stat(active); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("rotated active log lost its private mode", err)
	}
	t.Log("native FPM captured actual PHP stacks before and after rotation; original traces retained; links rejected; reads capped")
}
