package core

import "testing"

func TestLegacyExtensionChange(t *testing.T) {
	in := LegacyExtensionChange{Name: "qa-php", Expected: Hash("test"), Modules: []string{}}
	if !in.Valid() {
		t.Fatal("disable all rejected")
	}
	for _, bad := range [][]string{nil, {"unknown"}, {"shmop", "shmop"}, {"sysvsem", "calendar"}, {"calendar/gettext"}} {
		in.Modules = bad
		if in.Valid() {
			t.Fatal("invalid extension accepted")
		}
	}
	for _, id := range []string{"php-legacy-74-bullseye-compat3", "php-legacy-80", "php-legacy-81-bookworm", "other"} {
		if len(LegacyExtensionOptions(id)) != 0 {
			t.Fatal("template not eligible", id)
		}
	}
}
