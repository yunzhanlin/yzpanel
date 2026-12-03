package main

import "testing"

func TestFTPServiceEntryAcceptsOnlyExactDaemonAndRecovery(t *testing.T) {
	for _, mode := range []struct {
		args     []string
		recovery bool
	}{{[]string{"--serve-ftp"}, false}, {[]string{"--recover-ftp"}, true}} {
		got, err := validateFTPServiceArguments(mode.args)
		if err != nil || got != mode.recovery {
			t.Fatal(mode.args, got, err)
		}
	}
	for _, args := range [][]string{nil, {"-serve-ftp"}, {"--serve-ftp=true"}, {"--serve-ftp=false"}, {"--recover-ftp=false"}, {"--serve-ftp", "--serve-ftp"}, {"--recover-ftp", "--serve-ftp"}, {"--serve-ftp", "--build-ftp-runtime"}, {"--serve-ftp", "--socket=/tmp/other"}, {"--recover-ftp", "--site-cli", "other"}, {"--serve-ftp", "/tmp/daemon"}, {"--recover-ftp", "--", "extra"}} {
		if _, err := validateFTPServiceArguments(args); err == nil {
			t.Fatal("ambiguous FTP service entry accepted", args)
		}
	}
}
