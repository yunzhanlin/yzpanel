//go:build linux

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestNFSServiceActualCLIRefusesAliasesAndMixedOperations(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{{"-serve-nfs-server"}, {"--serve-nfs-server=false"}, {"--recover-nfs-server=true"}, {"--serve-nfs-server", "--recover-nfs-server"}, {"--serve-nfs-server", "--build-ftp-runtime"}, {"--serve-nfs-server", "--serve-ftp"}, {"--recover-nfs-server", "--recover-ftp"}, {"--serve-nfs-server", "--socket=/tmp/other"}, {"--recover-nfs-server", "--install-app-dependencies", "pure-ftpd"}, {"--serve-nfs-server", "--serve-nfs-server"}} {
		encoded, _ := json.Marshal(argv)
		command := exec.Command(self, "-test.run=^TestExecutorCLIArgumentHelperProcess$")
		command.Env = append(os.Environ(), "PANEL_TEST_EXECUTOR_CLI_ARGUMENTS=1", "PANEL_TEST_EXECUTOR_CLI_ARGV="+string(encoded))
		output, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "NFS service requires one exact fixed serve or recovery entry") {
			t.Fatal("real production entry reached an unrelated handler", argv, err, string(output))
		}
	}
}
