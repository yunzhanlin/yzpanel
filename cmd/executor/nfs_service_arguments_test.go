package main

import "testing"

func TestNFSServiceEntryAcceptsOnlyExactDaemonAndRecovery(t *testing.T) {
	for _, mode := range []struct {
		args     []string
		recovery bool
	}{{[]string{"--serve-nfs-server"}, false}, {[]string{"--recover-nfs-server"}, true}} {
		got, err := validateNFSServiceArguments(mode.args)
		if err != nil || got != mode.recovery {
			t.Fatal(mode.args, got, err)
		}
	}
	for _, args := range [][]string{nil, {"-serve-nfs-server"}, {"--serve-nfs-server=true"}, {"--serve-nfs-server=false"}, {"--recover-nfs-server=false"}, {"--serve-nfs-server", "--serve-nfs-server"}, {"--recover-nfs-server", "--serve-nfs-server"}, {"--serve-nfs-server", "--build-ftp-runtime"}, {"--serve-nfs-server", "--serve-ftp"}, {"--recover-nfs-server", "--recover-ftp"}, {"--serve-nfs-server", "--socket=/tmp/other"}, {"--recover-nfs-server", "--site-cli", "other"}, {"--serve-nfs-server", "/tmp/daemon"}, {"--recover-nfs-server", "--", "extra"}} {
		if _, err := validateNFSServiceArguments(args); err == nil {
			t.Fatal("ambiguous NFS service entry accepted", args)
		}
	}
}
