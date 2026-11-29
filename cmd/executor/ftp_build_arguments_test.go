package main

import "testing"

func TestFTPRuntimeBuildEntryAcceptsOnlyFixedServiceCommand(t *testing.T) {
	if err := validateFTPRuntimeBuildArguments([]string{"--build-ftp-runtime"}); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{nil, {"-build-ftp-runtime"}, {"--build-ftp-runtime=true"}, {"--build-ftp-runtime=false"}, {"--build-ftp-runtime", "--build-ftp-runtime"}, {"--build-ftp-runtime", "--socket=/tmp/other"}, {"--install-app-dependencies", "pure-ftpd", "--build-ftp-runtime"}, {"--build-ftp-runtime", "--", "extra"}, {"--build-ftp-runtime", "/tmp/source"}} {
		if validateFTPRuntimeBuildArguments(argv) == nil {
			t.Fatal("ambiguous or caller-selected FTP build admitted", argv)
		}
	}
}
