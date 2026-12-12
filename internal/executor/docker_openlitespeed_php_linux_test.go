//go:build linux

package executor

import (
	"reflect"
	"testing"

	"local/panel/internal/core"
)

func TestOpenLiteSpeedPHPReportChecksNativeSAPIAndDeduplicatesZend(t *testing.T) {
	id := core.ID()
	version := "PHP 8.3.37 (litespeed) (built: Nov 19 2026 18:36:42)\n"
	modules := "[PHP Modules]\nCore\nPDO\nZend OPcache\n\n[Zend Modules]\nZend OPcache\n"
	info, err := parseOpenLiteSpeedPHPInfo(id, version, modules)
	if err != nil || info.ProjectID != id || info.Version != "8.3.37" ||
		!reflect.DeepEqual(info.Extensions, []string{"Core", "PDO", "Zend OPcache"}) {
		t.Fatalf("could not verify native LSAPI PHP details: %+v, %v", info, err)
	}
	for _, input := range []struct{ version, modules string }{
		{"PHP 8.3.37 (cli)\n", modules},
		{version, "unverified\n" + modules},
		{version, "[PHP Modules]\ntrace=/path\n"},
		{version, "[PHP Modules]\n"},
	} {
		if _, err := parseOpenLiteSpeedPHPInfo(id, input.version, input.modules); err == nil {
			t.Fatal("invalid runtime information accepted")
		}
	}
}
