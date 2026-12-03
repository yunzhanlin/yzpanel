//go:build linux

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestFTPServiceActualCLIRefusesAliasesAndMixedOperations(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{{"-serve-ftp"}, {"--serve-ftp=false"}, {"--recover-ftp=true"}, {"--serve-ftp", "--recover-ftp"}, {"--serve-ftp", "--build-ftp-runtime"}, {"--serve-ftp", "--socket=/tmp/other"}, {"--recover-ftp", "--install-app-dependencies", "pure-ftpd"}, {"--serve-ftp", "--serve-ftp"}} {
		encoded, _ := json.Marshal(argv)
		command := exec.Command(self, "-test.run=^TestExecutorCLIArgumentHelperProcess$")
		command.Env = append(os.Environ(), "PANEL_TEST_EXECUTOR_CLI_ARGUMENTS=1", "PANEL_TEST_EXECUTOR_CLI_ARGV="+string(encoded))
		output, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "FTP service requires one exact fixed serve or recovery entry") {
			t.Fatal("real production entry reached an unrelated handler", argv, err, string(output))
		}
	}
}
