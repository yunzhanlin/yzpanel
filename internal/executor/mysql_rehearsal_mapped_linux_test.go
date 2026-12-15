//go:build linux

package executor

import (
	"strings"
	"testing"
)

func TestRehearsalMappedDirectoryRequiresBothIdentities(t *testing.T) {
	path := "/var/lib/private/panel-mysql-rehearsal-" + strings.Repeat("a", 32)
	line := "12 10 254:1 " + path + " " + path + " rw,nodev,idmapped - ext4 /dev/vda1 rw"
	host := mysqlRehearsalNode{UID: 65534, GID: 65534, Device: 65025, Inode: 123, Mode: 040700}
	view := host
	view.UID = 62000
	view.GID = 62000
	if !rehearsalMountMatches(line, path, host, view, 62000) {
		t.Fatal("valid mapped view rejected")
	}
	for _, s := range []string{"", line + "\n" + line, strings.Replace(line, "idmapped", "noidmapped", 1), strings.Replace(line, path, "/other", 1)} {
		if rehearsalMountMatches(s, path, host, view, 62000) {
			t.Fatal("accepted unrelated or ambiguous mount")
		}
	}
	for _, field := range []string{"uid", "gid", "inode", "device", "mode"} {
		other := view
		switch field {
		case "uid":
			other.UID++
		case "gid":
			other.GID++
		case "inode":
			other.Inode++
		case "device":
			other.Device++
		case "mode":
			other.Mode++
		}
		if rehearsalMountMatches(line, path, host, other, 62000) {
			t.Fatal(field)
		}
	}
}
