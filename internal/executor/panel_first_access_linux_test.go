//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func firstAccessFixture(t *testing.T) (*Service, *core.Store, core.PanelAccess) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("Root path checks require Linux root")
	}
	s, _ := gatewayStateFixture(t)
	data := s.systemPath("/var/lib/panel")
	if err := os.MkdirAll(data, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := core.OpenStore(filepath.Join(data, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DB.Close() })
	v, err := store.PanelAccess()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(s.systemPath(panelAccessConfig), nil, 0640); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"entry": v.HTTPEntry})
	if err = os.WriteFile(s.systemPath("/etc/panel/first-login.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return s, store, v
}

func TestFirstPanelAccessEmptyDefaultAndReplay(t *testing.T) {
	s, store, v := firstAccessFixture(t)
	if err := s.initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	want, _ := renderPanelAccess(v)
	b, err := os.ReadFile(s.systemPath(panelAccessConfig))
	if err != nil || string(b) != want {
		t.Fatal("initial entry is not the exact disabled database configuration", err)
	}
	info, _ := os.Stat(s.systemPath(panelAccessConfig))
	if err = s.initializePanelAccess(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(s.systemPath(panelAccessConfig))
	got, _ := store.PanelAccess()
	if !os.SameFile(info, after) || got.Revision != 1 || got.HTTPEnabled || got.HTTPSEnabled {
		t.Fatal("replay changed entry, database revision or exposure")
	}
}

func TestFirstPanelAccessRejectsConfiguredOrForeignState(t *testing.T) {
	for _, fault := range []string{"nonempty", "enabled", "revision", "mode", "main"} {
		t.Run(fault, func(t *testing.T) {
			s, store, _ := firstAccessFixture(t)
			path := s.systemPath(panelAccessConfig)
			switch fault {
			case "nonempty":
				_ = os.WriteFile(path, []byte("operator changed"), 0640)
			case "enabled":
				_, _ = store.DB.Exec("UPDATE panel_access SET http_enabled=1 WHERE id=1")
			case "revision":
				_, _ = store.DB.Exec("UPDATE panel_access SET revision=2 WHERE id=1")
			case "mode":
				_ = os.WriteFile(s.systemPath(gatewayModePath), []byte(`{"format":1,"mode":"independent"}`), 0600)
			case "main":
				_ = os.WriteFile(s.Config.NginxConf, []byte("operator main"), 0644)
			}
			before, _ := os.ReadFile(path)
			if err := s.initializePanelAccess(); err == nil {
				t.Fatal("unexpected initialization", fault)
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) {
				t.Fatal("refusal replaced entry", fault)
			}
		})
	}
}

func TestFirstPanelAccessRejectsUnsafeCredentials(t *testing.T) {
	for _, fault := range []string{"readable", "hardlink", "symlink", "entry"} {
		t.Run(fault, func(t *testing.T) {
			s, _, _ := firstAccessFixture(t)
			path := s.systemPath("/etc/panel/first-login.json")
			switch fault {
			case "readable":
				_ = os.Chmod(path, 0644)
			case "hardlink":
				_ = os.Link(path, path+".foreign")
			case "symlink":
				_ = os.Rename(path, path+".saved")
				_ = os.Symlink(path+".saved", path)
			case "entry":
				_ = os.WriteFile(path, []byte(`{"entry":"Wrong12345"}`), 0600)
			}
			if err := s.initializePanelAccess(); err == nil {
				t.Fatal("unsafe credentials accepted", fault)
			}
			b, _ := os.ReadFile(s.systemPath(panelAccessConfig))
			if len(b) != 0 {
				t.Fatal("unsafe credentials changed entry", fault)
			}
		})
	}
}
