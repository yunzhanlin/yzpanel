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

func TestMongoDBInventoryAcceptsOnlySingleTaggedResult(t *testing.T) {
	const notice = "Warning: Could not access file: EACCES\n"
	const document = `[{"name":"qa","size_on_disk_bytes":"123","empty":false}]`
	got, err := parseMongoDBInventoryOutput([]byte(notice + mongoDBInventoryPrefix + document + "\n"))
	if err != nil || len(got) != 1 || got[0].Name != "qa" {
		t.Fatalf("fixed payload could not be separated from a CLI warning: %+v %v", got, err)
	}
	for _, rejected := range []string{
		notice + document,
		mongoDBInventoryPrefix + "null",
		mongoDBInventoryPrefix + document + "\n" + mongoDBInventoryPrefix + "[]",
		mongoDBInventoryPrefix + document + " trailing text",
	} {
		if _, err := parseMongoDBInventoryOutput([]byte(rejected)); err == nil {
			t.Fatalf("accepted no complete, unique inventory frame: %q", rejected)
		}
	}
}

func TestMongoDBCollectionOutputAllowsOnlyVerifiedCollectionKinds(t *testing.T) {
	const warning = "Warning: digest-verified test image emitted a startup notice\n"
	complete := warning + mongoDBInventoryPrefix + `[{"name":"日志","type":"timeseries"},{"name":"events","type":"collection"},{"name":"view","type":"view"}]`
	rows, err := parseMongoDBCollectionOutput([]byte(complete))
	if err != nil || len(rows) != 3 || rows[0].Name != "events" || rows[1].Type != "view" || rows[2].Type != "timeseries" {
		t.Fatalf("native collection result: %+v %v", rows, err)
	}
	for _, malformed := range []string{`null`, `[{"name":"qa","type":"document"}]`, `[{"name":"qa","type":"view"},{"name":"qa","type":"collection"}]`} {
		if _, err := parseMongoDBCollectionOutput([]byte(mongoDBInventoryPrefix + malformed)); err == nil {
			t.Fatalf("accepted malformed metadata %s", malformed)
		}
	}
}
