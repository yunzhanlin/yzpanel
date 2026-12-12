//go:build linux

package executor

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestPHPNamedFunctionsWithInstalledRuntime(t *testing.T) {
	id := os.Getenv("PANEL_QA_NATIVE_PHP_FUNCTIONS")
	if id == "" {
		t.Skip("requires an explicitly selected managed PHP runtime on isolated Linux")
	}
	release, ok := runtimecatalog.Find(id)
	if !ok || release.Family != "php" {
		t.Fatal("invalid test runtime")
	}
	if _, err := LoadRuntime(id); err != nil {
		t.Fatal(err)
	}

	check := func(options core.PHPSettings) string {
		t.Helper()
		args := []string{"-n"}
		for _, pair := range core.PHPIniValues(&options) {
			args = append(args, "-d", pair[0]+"="+pair[1])
		}
		args = append(args, "-r", "echo json_encode([function_exists('phpinfo'),function_exists('exec'),function_exists('strlen')]);")
		cmd := exec.CommandContext(t.Context(), release.CLI(), args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("managed PHP failed: %v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	defaults := core.DefaultPHPSettings()
	if out := check(defaults); out != "[true,true,true]" {
		t.Fatal("baseline runtime was already restricted", out)
	}
	defaults.DisabledFunctions = []string{"phpinfo"}
	defaults.BlockProcessFunctions = true
	if out := check(defaults); out != "[false,false,true]" {
		t.Fatal("managed runtime did not enforce both function restrictions", out)
	}
}
