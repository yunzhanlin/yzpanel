//go:build linux

package executor

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"local/panel/internal/diskusage"
)

func TestMySQLStorageUsesMostSpecificBoundLocalMount(t *testing.T) {
	const root = "37 1 8:1 / / rw - ext4 /dev/root rw\n"
	const data = "41 37 8:2 / /srv/panel/mysql rw - xfs /dev/data rw\n"
	const path = "/srv/panel/mysql/instance/data"
	for _, item := range []struct {
		input     string
		mountID   string
		supported bool
	}{
		{root, "37", true},
		{root + data, "41", true},
		{root + strings.ReplaceAll(data, "/srv/panel/mysql", "/srv/panel/mysql2"), "37", true},
		{root + strings.ReplaceAll(data, "xfs", "nfs4"), "41", false},
		{root + data + "45 41 8:3 / /srv/panel/mysql rw - xfs /dev/stacked rw\n", "", false},
	} {
		inventory, err := diskusage.ParseMountInfo(strings.NewReader(item.input))
		if err != nil {
			t.Fatal(err)
		}
		got, supported := mysqlStorageMount(inventory, path)
		if supported != item.supported || supported && got.ID != item.mountID {
			t.Fatalf("unexpected mount choice %q (supported %v) for %q", got.ID, supported, item.input)
		}
	}
}

func TestMySQLStorageCapacityReadsBoundDirectory(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	total, available, err := mysqlStorageCapacity(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := strconv.FormatUint(fs.Blocks*uint64(fs.Frsize), 10)
	free, err := strconv.ParseUint(available, 10, 64)
	if err != nil || total != want || free > fs.Blocks*uint64(fs.Frsize) {
		t.Fatal("capacity did not match the file descriptor", total, available)
	}
}
