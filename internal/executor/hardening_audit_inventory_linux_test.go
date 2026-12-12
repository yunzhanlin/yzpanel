//go:build linux

package executor

import (
	"encoding/binary"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHardeningAuditStatusValidatesKernelReply(t *testing.T) {
	msg := make([]byte, unix.NLMSG_HDRLEN+44)
	endian := binary.NativeEndian
	endian.PutUint32(msg, uint32(len(msg)))
	endian.PutUint16(msg[4:], hardeningAuditGet)
	endian.PutUint32(msg[8:], 1)
	for index, value := range []uint32{0, 2, 1, 184, 0, 8192, 40, 7} {
		endian.PutUint32(msg[16+index*4:], value)
	}
	report, err := parseHardeningAuditStatus(msg, 1, 77)
	if err != nil || report.enabled != 2 || report.pid != 184 || report.lost != 40 || report.backlog != 7 || report.backlogLimit != 8192 {
		t.Fatalf("wrong kernel status %+v %v", report, err)
	}
	for _, sample := range [][]byte{nil, msg[:len(msg)-4]} {
		if _, err := parseHardeningAuditStatus(sample, 1, 77); err == nil {
			t.Fatal("incomplete response was accepted")
		}
	}
	endian.PutUint32(msg[12:], 77)
	if _, err := parseHardeningAuditStatus(msg, 1, 77); err == nil {
		t.Fatal("nonkernel audit status was accepted")
	}
}

func TestHardeningAuditInventoryReadsNativeKernel(t *testing.T) {
	if os.Getenv("PANEL_QA_HARDENING_AUDIT") != "1" {
		t.Skip("explicit isolated Linux guest required")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa903docker-u22amd" || os.Geteuid() != 0 {
		t.Fatal("unexpected native audit test target")
	}
	report := taskInventory{View: "kernel-audit"}
	if err := hardeningAuditInventory(t.Context(), &report); err != nil || len(report.Rows) != 6 ||
		report.Rows[0]["metric"] != "内核审计" || report.Rows[5]["metric"] != "内核报告丢失" {
		t.Fatalf("native Linux audit observation failed: %+v %v", report.Rows, err)
	}
	t.Logf("observed actual audit status: %s; rows: %d", report.Rows[0]["value"], len(report.Rows))
}
