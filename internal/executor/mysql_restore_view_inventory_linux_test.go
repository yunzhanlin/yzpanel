//go:build linux

package executor

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMySQLRestoreCandidateViewColumnsComplete(t *testing.T) {
	raw := "[\"local_view\",1,\"id\"]\n[\"local_view\",2,\"label\"]\n[\"另一个视图\",1,\"a`b\"]"
	got, e := readMySQLRestoreViewColumns("m451_target80", 2, func(q string) (string, error) {
		if !strings.Contains(q, "BINARY V.TABLE_SCHEMA=BINARY ") || !strings.HasSuffix(q, "ORDER BY BINARY V.TABLE_NAME,C.ORDINAL_POSITION;\n") {
			t.Fatal("schema selection or byte/ordinal ordering missing")
		}
		return raw, nil
	})
	want := []mysqlRestoreViewColumns{{Name: "local_view", Columns: []string{"id", "label"}}, {Name: "另一个视图", Columns: []string{"a`b"}}}
	if e != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("complete view columns: %#v %v", got, e)
	}
	got, e = readMySQLRestoreViewColumns("m451_target80", 0, func(string) (string, error) { return "", nil })
	if e != nil || got == nil || len(got) != 0 {
		t.Fatal("empty views must remain a complete nonnil inventory")
	}
}

func TestMySQLRestoreCandidateViewColumnsRejectIncomplete(t *testing.T) {
	cases := map[string]string{
		"missing": "", "missing ordinal": `["v",2,"a"]`, "ordinal gap": "[\"v\",1,\"a\"]\n[\"v\",3,\"b\"]",
		"duplicate column": "[\"v\",1,\"a\"]\n[\"v\",2,\"a\"]", "repeated view": "[\"a\",1,\"x\"]\n[\"b\",1,\"y\"]\n[\"a\",2,\"z\"]",
		"extra field": `["v",1,"a",0]`, "ordinal string": `["v","1","a"]`, "ordinal exponent": `["v",1e0,"a"]`, "ordinal fractional": `["v",1.0,"a"]`,
		"ordinal zero": `["v",0,"a"]`, "ordinal negative": `["v",-1,"a"]`, "null alias": `["v",1,null]`, "empty name": `["",1,"a"]`, "nul alias": `["v",1,"a\u0000b"]`,
		"unknown count": "[\"a\",1,\"x\"]\n[\"b\",1,\"y\"]", "trailing row": "[\"v\",1,\"a\"]\n", "oversized": strings.Repeat(" ", mysqlRestoreViewMetadataBytes+1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := readMySQLRestoreViewColumns("m451_target80", 1, func(string) (string, error) { return raw, nil }); e == nil {
				t.Fatal("unknown/incomplete metadata accepted")
			}
		})
	}
	if _, e := readMySQLRestoreViewColumns("m451_target80", 0, func(string) (string, error) { return "", errors.New("source offline") }); e == nil {
		t.Fatal("query failure treated as empty inventory")
	}
}

func TestMySQLRestorePlaceholderColumnsActualM459Definition(t *testing.T) {
	for _, definition := range []string{"select 1 AS `id`,1 AS `label`", " SELECT\n1 as `id`,\t1 AS `label` "} {
		got, e := mysqlRestorePlaceholderColumns(definition)
		if e != nil || !reflect.DeepEqual(got, []string{"id", "label"}) {
			t.Fatalf("actual M459 placeholder not recognized: %#v %v", got, e)
		}
	}
	got, e := mysqlRestorePlaceholderColumns("select 1 AS `a``b`,1 AS \"列\"\"名\"")
	if e != nil || !reflect.DeepEqual(got, []string{"a`b", "列\"名"}) {
		t.Fatalf("quoted identifier identity lost: %#v %v", got, e)
	}
}

func TestMySQLRestorePlaceholderColumnsRejectSQLAndAmbiguity(t *testing.T) {
	bad := []string{"", "select1 AS `a`", "select 10 AS `a`", "select 1.0 AS `a`", "select +1 AS `a`", "select (1) AS `a`", "select 1 AS a", "select 1 AS `a`;", "select 1 AS `a` from `business`", "select 1 AS `a` union select 1", "select 1 AS `a` /* comment */", "select sleep(1) AS `a`", "select 1 AS `a`,", "select 1 AS `a`,1 AS `a`", "select 1 AS ``", "select 1 AS `unterminated", "select 1 AS `nul\x00alias`", "select 1 AS `" + strings.Repeat("x", 65) + "`", string([]byte{'s', 'e', 'l', 'e', 'c', 't', ' ', 0xff})}
	for _, definition := range bad {
		if _, e := mysqlRestorePlaceholderColumns(definition); e == nil {
			t.Errorf("not a constant stand-in: %q", definition)
		}
	}
}
