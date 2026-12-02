package runtimecatalog

import (
	"reflect"
	"testing"
)

func TestReviewedMySQLMigrationTargets(t *testing.T) {
	want := map[string][]string{
		"mysql-8.0.46": {"mysql-8.4.13.1", "mysql-8.4.13", "mysql-8.4.11"},
		"mysql-8.4.11": {"mysql-8.4.13.1"},
		"mysql-8.4.13": {"mysql-8.4.13.1"},
	}
	got := MySQLMigrationTargets()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reviewed MySQL migration targets = %v, want %v", got, want)
	}
	for _, pair := range [][2]string{
		{"mysql-8.4.11", "mysql-8.4.11"},
		{"mysql-8.4.13.1", "mysql-8.4.11"},
		{"mysql-8.4.13", "mysql-8.0.46"},
		{"mysql-8.0.45", "mysql-8.4.13.1"},
		{"mysql-8.4.11", "mariadb-11.8"},
	} {
		if SupportsMySQLMigration(pair[0], pair[1]) {
			t.Fatalf("unreviewed MySQL migration accepted: %v", pair)
		}
	}
}
