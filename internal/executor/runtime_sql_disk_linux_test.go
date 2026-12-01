//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSQLPromotionSpaceCountsIndependentCopies(t *testing.T) {
	stage := t.TempDir()
	// Reproduce the observed disk usage without allocating a gigabyte of test
	// data. The file sizes model an extracted file and its hard-linked alias.
	const unit = 4096
	const binarySize = 449170912
	binary := filepath.Join(stage, "mysqld")
	f, err := os.Create(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(binarySize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(binary, filepath.Join(stage, "mysqld-alias")); err != nil {
		t.Fatal(err)
	}
	blocks, err := sqlPromotionBlocks(stage, unit)
	want := uint64(2 + 2*((binarySize+unit-1)/unit))
	if err != nil || blocks != want {
		t.Fatalf("promotion blocks = %d, want %d: %v", blocks, want, err)
	}

	// The former path reached about 206 MiB free after final publication.
	// Including the recorded full write must now stop before copying begins.
	const recordedPromotionBytes = 1009639424
	const recordedFreeAfterPromotion = 215887872
	disk := unix.Statfs_t{Frsize: unit, Bavail: (recordedPromotionBytes + recordedFreeAfterPromotion) / unit}
	required := uint64(recordedPromotionBytes / unit)
	err = checkSQLInstallBlocks("/opt/panel/runtimes/mysql", "复制数据库正式安装文件", disk, required)
	if err == nil || !strings.Contains(err.Error(), "需额外保留 1 GiB") {
		t.Fatalf("published despite only %d bytes remaining: %v", recordedFreeAfterPromotion, err)
	}
	disk.Bavail = required + sqlInstallDiskReserve/unit
	if err := checkSQLInstallBlocks("/opt/panel/runtimes/mysql", "复制数据库正式安装文件", disk, required); err != nil {
		t.Fatalf("rejected the write with the full reserve available: %v", err)
	}
}
