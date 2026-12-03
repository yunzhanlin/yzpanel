package core

import "testing"

func TestLocalSoftwareCatalogDescribesActualWorkspacesWithoutChangingRouting(t *testing.T) {
	definitions := AppModules()
	catalog := moduleSoftwareCatalog()
	if len(catalog) != len(definitions) {
		t.Fatal("local module catalog lost a handler")
	}
	for i, app := range catalog {
		d := definitions[i]
		if app.ID != d.ID || app.Family != "module" || app.Name != d.Name {
			t.Fatalf("management routing changed for %s", d.ID)
		}
		if app.Description == "" || app.Description == app.Name || app.Source != "面板本机固定处理器" {
			t.Fatalf("missing truthful local description for %s", app.ID)
		}
		sections := ModuleWorkspace(app.ID)
		if len(app.Capabilities) == 0 || len(app.Capabilities) != len(sections) {
			t.Fatalf("missing workspace labels for %s", app.ID)
		}
		for i, label := range app.Capabilities {
			if label != sections[i].Label || label == "" {
				t.Fatalf("unbound capability label for %s", app.ID)
			}
			for _, action := range d.Actions {
				if label == action {
					t.Fatalf("internal action ID exposed as a capability: %s", action)
				}
			}
		}
	}
}
