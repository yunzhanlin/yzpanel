//go:build linux

package executor

import (
	"os"
	"slices"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestPHPRuntimeINISettingsAreIsolatedAndRevisionChecked(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native access to root-private PHP settings")
	}
	release, ok := runtimecatalog.Find("php-8.5.13")
	peer, peerOK := runtimecatalog.Find("php-8.4.28")
	if !ok || !peerOK {
		t.Fatal("expected signed runtime descriptors")
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	base, err := readPHPRuntimeINISettings(dir, release)
	if err != nil || base != core.InheritedPHPRuntimeINISettings(release) || len(base.Options.IniArgs()) != 0 {
		t.Fatal("existing releases must inherit base configuration", base, err)
	}
	bad := core.PHPRuntimeINIChange{ExpectedRevision: base.Revision,
		Options: &core.PHPINIOptions{Timezone: "Asia/Shanghai\nerror_log=/tmp/file", DisplayErrors: "off"}}
	if _, err := savePHPRuntimeINISettings(dir, release, bad); err == nil {
		t.Fatal("accepted an invalid timezone")
	}
	change := core.PHPRuntimeINIChange{ExpectedRevision: base.Revision,
		Options: &core.PHPINIOptions{Timezone: "Asia/Shanghai", DisplayErrors: "off"}}
	got, err := savePHPRuntimeINISettings(dir, release, change)
	if err != nil || got.Revision == base.Revision || !slices.Equal(got.Options.IniArgs(),
		[]string{"-d", "date.timezone=Asia/Shanghai", "-d", "display_errors=0"}) {
		t.Fatal("wrong PHP startup options", got, err)
	}
	if _, err = savePHPRuntimeINISettings(dir, release, change); err == nil {
		t.Fatal("accepted stale revision")
	}
	unchanged, err := readPHPRuntimeINISettings(dir, peer)
	if err != nil || unchanged != core.InheritedPHPRuntimeINISettings(peer) {
		t.Fatal("a peer runtime was modified", unchanged, err)
	}
	change.ExpectedRevision, change.Options = got.Revision, &base.Options
	reset, err := savePHPRuntimeINISettings(dir, release, change)
	if err != nil || reset.Revision == got.Revision || len(reset.Options.IniArgs()) != 0 {
		t.Fatal("could not restore inheritance", reset, err)
	}
}

func TestPHPRuntimeINISettingsPreserveNewDirectivesAcrossEarlierUpdates(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native access to root-private PHP settings")
	}
	release, ok := runtimecatalog.Find("php-8.5.13")
	if !ok {
		t.Fatal("expected signed runtime descriptor")
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	base, err := readPHPRuntimeINISettings(dir, release)
	if err != nil {
		t.Fatal(err)
	}
	first, err := savePHPRuntimeINISettings(dir, release, core.PHPRuntimeINIChange{
		ExpectedRevision: base.Revision,
		Options:          &core.PHPINIOptions{DisplayErrors: "inherit", ShortOpenTag: "on", ExposePHP: "off"},
	})
	if err != nil || !slices.Equal(first.Options.IniArgs(), []string{"-d", "short_open_tag=1", "-d", "expose_php=0"}) {
		t.Fatal("new startup directives were not retained", first, err)
	}
	legacy := core.PHPINIOptions{DisplayErrors: "inherit", Timezone: "Asia/Shanghai"}
	second, err := savePHPRuntimeINISettings(dir, release, core.PHPRuntimeINIChange{ExpectedRevision: first.Revision, Options: &legacy})
	if err != nil || second.Options.Timezone != "Asia/Shanghai" || second.Options.ShortOpenTag != "on" || second.Options.ExposePHP != "off" {
		t.Fatal("an earlier client discarded new startup directives", second, err)
	}
	reset := core.PHPINIOptions{DisplayErrors: "inherit", ShortOpenTag: "inherit", ExposePHP: "inherit"}
	final, err := savePHPRuntimeINISettings(dir, release, core.PHPRuntimeINIChange{ExpectedRevision: second.Revision, Options: &reset})
	if err != nil || len(final.Options.IniArgs()) != 0 {
		t.Fatal("reset did not restore original global INI behavior", final, err)
	}
}
