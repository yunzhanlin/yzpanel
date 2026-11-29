package executor

import "testing"

func TestFTPRuntimeCompilerAcceptsOnlyItsExactDirectSystemService(t *testing.T) {
	want := "/system.slice/panel-ftp-runtime-build.service"
	if got, err := decodeRuntimeCompilerCgroup("0::" + want + "\n"); err != nil || got != want {
		t.Fatal(got, err)
	}
	for _, value := range []string{
		"0::/system.slice/panel-app-dependencies@pure-ftpd.service\n",
		"0::/system.slice/panel-ftp-runtime-build@other.service\n",
		"0::/system.slice/panel-ftp-runtime-build.service/child\n",
		"0::/system.slice/other.slice/panel-ftp-runtime-build.service\n",
		`0::/system.slice/system-panel\x2dinstall.slice/panel-ftp-runtime-build.service` + "\n",
		"0::/user.slice/panel-ftp-runtime-build.service\n",
		"0::" + want, "0::" + want + "\r\n",
	} {
		if got, err := decodeRuntimeCompilerCgroup(value); err == nil || got != "" {
			t.Fatal("foreign FTP build boundary accepted", value, got, err)
		}
	}
}
