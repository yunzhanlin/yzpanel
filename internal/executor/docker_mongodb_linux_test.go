//go:build linux

package executor

import (
	"strings"
	"testing"
)

func TestMongoDBInventoryPreservesNativeSizeAndRejectsIncompleteReports(t *testing.T) {
	const customer = `{"name":"租户数据","size_on_disk_bytes":"9007199254740993","empty":false}`
	const system = `{"name":"admin","size_on_disk_bytes":"0","empty":true}`
	rows, err := parseMongoDBDatabases([]byte("[" + customer + "," + system + "]\n"))
	if err != nil || len(rows) != 2 || rows[0].Name != "admin" || !*rows[0].Empty ||
		rows[1].Name != "租户数据" || rows[1].SizeOnDiskBytes != "9007199254740993" || *rows[1].Empty {
		t.Fatalf("unexpected database report: %v, %v", rows, err)
	}
	empty, err := parseMongoDBDatabases([]byte("[]"))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty inventory was not distinguished from an error: %v, %v", empty, err)
	}
	for _, raw := range []string{
		"null", "[" + customer + "," + customer + "]", "[" + strings.Replace(system, `"empty":true`, `"empty":null`, 1) + "]",
		"[" + strings.Replace(system, `"0"`, `"-1"`, 1) + "]", "[" + strings.Replace(system, `"0"`, `"18446744073709551616"`, 1) + "]",
		"[" + strings.Replace(system, `"name":"admin"`, `"name":"admin","Name":"other"`, 1) + "]",
	} {
		if _, err := parseMongoDBDatabases([]byte(raw)); err == nil {
			t.Fatalf("accepted damaged report %s", raw)
		}
	}
}
