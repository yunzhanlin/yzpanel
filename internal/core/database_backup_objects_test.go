package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDatabaseBackupStoredObjectsCanonicalBindingAndLegacy(t *testing.T) {
	if v, e := ParseDatabaseBackupStoredObjects(""); e != nil || v != nil {
		t.Fatal("legacy identity invented")
	}
	v := DatabaseBackupStoredObjects{Format: 1, Views: 2, Routines: 2, Triggers: 1, Events: 1, Definers: []DatabaseBackupDefiner{{User: "user@quote'`\\", Host: "localhost"}, {User: "", Host: "127.0.0.1"}}}
	raw, e := EncodeDatabaseBackupStoredObjects(v)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := ParseDatabaseBackupStoredObjects(raw)
	if e != nil || len(parsed.Definers) != 2 {
		t.Fatal(e)
	}
	b := provenanceTestBackup()
	b.Provenance.StoredObjectsJSON = raw
	encoded, e := DatabaseBackupProvenanceJSON(b)
	if e != nil {
		t.Fatal(e)
	}
	copy := b
	copy.Provenance, e = ParseDatabaseBackupProvenance(encoded, b.Version)
	if e != nil || !SameDatabaseBackup(b, copy) {
		t.Fatal("independent decode lost object binding", e)
	}
	before, _ := DatabaseBackupProvenanceDigest(b)
	copy.Provenance.StoredObjectsJSON = ""
	after, _ := DatabaseBackupProvenanceDigest(copy)
	if before == after || SameDatabaseBackup(b, copy) {
		t.Fatal("object requirements silently stripped")
	}
	zero, e := EncodeDatabaseBackupStoredObjects(DatabaseBackupStoredObjects{Format: 1})
	if e != nil || !strings.Contains(zero, `"definers":[]`) {
		t.Fatal("known empty became unknown", e)
	}
}

func TestDatabaseBackupStoredObjectsRejectsCorruptInventories(t *testing.T) {
	valid, _ := EncodeDatabaseBackupStoredObjects(DatabaseBackupStoredObjects{Format: 1, Views: 1, Definers: []DatabaseBackupDefiner{{User: "owner", Host: "localhost"}}})
	for name, raw := range map[string]string{"null": "null", "unknown": "{}", "oversize": strings.Repeat(" ", 4097), "second": valid + valid, "unknown field": strings.TrimSuffix(valid, "}") + `,"grant_global":true}`, "noncanonical": " " + valid, "duplicate": `{"format":1,"views":2,"routines":0,"triggers":0,"events":0,"definers":[{"user":"a","host":"h"},{"user":"a","host":"h"}]}`, "no identity": `{"format":1,"views":1,"routines":0,"triggers":0,"events":0,"definers":[]}`, "impossible count": strings.Replace(valid, `"views":1`, `"views":-1`, 1), "control": strings.Replace(valid, "owner", `owner\nother`, 1)} {
		t.Run(name, func(t *testing.T) {
			if _, e := ParseDatabaseBackupStoredObjects(raw); e == nil {
				t.Fatal("invalid inventory accepted")
			}
		})
	}
	var v DatabaseBackupStoredObjects
	json.Unmarshal([]byte(valid), &v)
	v.Definers[0].Host = ""
	if _, e := EncodeDatabaseBackupStoredObjects(v); e == nil {
		t.Fatal("empty host accepted")
	}
}
