//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func recoveryAccessFixture() core.PanelAccess {
	return core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "127.0.0.1", HTTPPort: 27727, HTTPEntry: "AbCdEf1234", Revision: 24, AllowedCIDRs: []string{}}
}

func TestRecoveryAccessComparesCompleteSourceSettings(t *testing.T) {
	for _, field := range []string{"same", "entry", "revision", "IP", "port", "CIDR", "HTTPS", "time"} {
		t.Run(field, func(t *testing.T) {
			a, b := recoveryAccessFixture(), recoveryAccessFixture()
			switch field {
			case "entry":
				b.HTTPEntry = "AbCdEf5678"
			case "revision":
				b.Revision++
			case "IP":
				b.HTTPIP = "192.0.2.10"
			case "port":
				b.HTTPPort++
			case "CIDR":
				b.AllowedCIDRs = []string{"192.0.2.0/24"}
			case "HTTPS":
				b.HTTPSEnabled = true
			case "time":
				b.UpdatedAt = "changed"
			}
			if sameRecoveryAccess(a, b) != (field == "same") {
				t.Fatal("changed source settings accepted")
			}
		})
	}
}

func TestRecoveryAccessRefusesForeignRendererWithoutMutation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root renderer ownership")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "etc/panel")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "panel-access.conf")
	before := []byte("# externally edited access config\n")
	if err := os.WriteFile(p, before, 0640); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root, Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("foreign renderer must refuse before commands")
		return "", nil
	}})
	a, b := recoveryAccessFixture(), recoveryAccessFixture()
	b.HTTPEntry = "AbCdEf5678"
	expected, err := renderPanelAccess(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.applyRecoveredAccessRenderer(context.Background(), a, b, expected); err == nil {
		t.Fatal("foreign renderer accepted")
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(before) {
		t.Fatal("foreign renderer overwritten")
	}
	after, err := os.Stat(p)
	if err != nil || !os.SameFile(st, after) {
		t.Fatal("foreign renderer inode replaced")
	}
}
