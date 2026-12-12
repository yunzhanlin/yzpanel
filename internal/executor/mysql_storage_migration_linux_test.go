//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/diskusage"
)

func TestMySQLMigrationMeasuresOwnedTreeWithoutFollowingChildLinks(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "large.bin")
	if err := os.WriteFile(outside, make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(dir, "db.ibd")
	if err := os.WriteFile(leaf, []byte("owned data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var expected uint64
	for _, path := range []string{dir, leaf, link} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		expected += uint64(info.Size())
	}
	if actual, err := mysqlMigrationDataBytes(context.Background(), f); err != nil || actual != expected {
		t.Fatalf("native apparent size = %d, expected %d: %v", actual, expected, err)
	}
}

func TestMySQLMigrationOnlyAcceptsOrdinaryIndependentPersistentMounts(t *testing.T) {
	source := diskusage.Mount{ID: "1", Major: 8, Minor: 1}
	target := diskusage.Mount{ID: "2", Major: 8, Minor: 2, Root: "/", Point: "/mnt/mysql-volume", Filesystem: "ext4",
		Class: "local", Actionable: true}
	if !suitableMySQLMigrationMount(target, source) {
		t.Fatal("ordinary distinct target not eligible")
	}
	for _, change := range []func(*diskusage.Mount){
		func(m *diskusage.Mount) { m.Minor = source.Minor },
		func(m *diskusage.Mount) { m.ReadOnly = true },
		func(m *diskusage.Mount) { m.Stacked = true },
		func(m *diskusage.Mount) { m.Root = "/subdirectory" },
		func(m *diskusage.Mount) { m.Class = "remote" },
		func(m *diskusage.Mount) { m.Point = "/mnt/mysql/../foreign" },
		func(m *diskusage.Mount) { m.Filesystem = "tmpfs" },
	} {
		bad := target
		change(&bad)
		if suitableMySQLMigrationMount(bad, source) {
			t.Fatalf("unexpected migration target: %+v", bad)
		}
	}
}

func TestMySQLStorageCopyIndependentlyVerifiesDataAndMetadata(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native copy test needs Root ownership changes")
	}
	const uid, gid = 28765, 28765
	sourcePath := t.TempDir()
	stagePath, err := os.MkdirTemp("/dev/shm", "panel-mysql-copy-")
	if err != nil {
		t.Skipf("independent test filesystem unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stagePath) })
	source, err := os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	stage, err := os.Open(stagePath)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	from, _ := coldStorageStat(source)
	to, _ := coldStorageStat(stage)
	if from.Dev == to.Dev {
		t.Skip("test directories must use different devices")
	}

	database := filepath.Join(sourcePath, "mysqldata")
	if err := os.Mkdir(database, 0750); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(database, "ledger.ibd")
	data := []byte("test pages with binary values \x00\xfe")
	if err := os.WriteFile(file, data, 0640); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{sourcePath, database, file} {
		if err := os.Chown(path, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	before, err := inspectColdStorage(t.Context(), source, nil, mysqlColdStoragePolicy(uid, gid))
	if err != nil {
		t.Fatal(err)
	}
	copied, err := copyStoppedMySQLStorage(t.Context(), source, stage, uid, gid)
	if err != nil || copied != before || copied.Files != 1 || copied.Directories != 2 || copied.Bytes != int64(len(data)) {
		t.Fatalf("copy receipt differs from original: %#v %#v %v", before, copied, err)
	}
	output := filepath.Join(stagePath, "mysqldata", "ledger.ibd")
	got, err := os.ReadFile(output)
	if err != nil || string(got) != string(data) {
		t.Fatalf("binary copy differs: %v", err)
	}
	if err := os.WriteFile(output, []byte("changed copy"), 0640); err != nil {
		t.Fatal(err)
	}
	after, err := inspectColdStorage(t.Context(), source, nil, mysqlColdStoragePolicy(uid, gid))
	if err != nil || after != before {
		t.Fatalf("original no longer matches before copy: %#v %v", after, err)
	}
	changed, err := inspectColdStorage(t.Context(), stage, nil, mysqlColdStoragePolicy(uid, gid))
	if err != nil || changed.SHA256 == before.SHA256 {
		t.Fatalf("modified staged data passed verification: %#v %v", changed, err)
	}
	if _, err := copyStoppedMySQLStorage(t.Context(), source, stage, uid, gid); err == nil {
		t.Fatal("an existing staged tree must never be overwritten")
	}
}
