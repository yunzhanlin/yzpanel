//go:build linux

package executor

import (
	"strings"
	"testing"
)

func TestMySQLRehearsalRunOnlyOwnSocketNamespace(t *testing.T) {
	own := "/run/panel-mysql-rehearsal-0123456789abcdef0123456789abcdef"
	good := "10 1 0:5 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=1024k\n11 10 0:6 " + own + " " + own + " rw,nosuid,nodev - tmpfs tmpfs rw\n12 10 0:7 / /run/user ro - tmpfs tmpfs ro\n"
	good += "13 10 0:6 /systemd/propagate/" + strings.TrimPrefix(own, "/run/") + ".service /run/systemd/incoming ro,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
	if e := validateMySQLRehearsalRunMounts(good, own); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{strings.Replace(good, "/systemd/propagate/"+strings.TrimPrefix(own, "/run/"), "/systemd/propagate/other", 1), strings.Replace(good, "/run/systemd/incoming ro,", "/run/systemd/incoming rw,", 1), strings.Replace(good, "/run ro,", "/run rw,", 1), strings.Replace(good, "- tmpfs tmpfs rw,size=1024k", "- ext4 /dev/disk rw", 1), good + "13 10 0:9 / /run/panel-mysql-source rw - tmpfs tmpfs rw\n", strings.Replace(good, "/run/user ro", "/run/user rw", 1), strings.Split(good, "\n")[0] + "\n", good + strings.Split(good, "\n")[0] + "\n", ""} {
		if validateMySQLRehearsalRunMounts(bad, own) == nil {
			t.Fatal("shared/missing/ambiguous run namespace accepted")
		}
	}
}
