package executor

import (
	"local/panel/internal/core"
	"strings"
	"testing"
)

func TestApacheTuningPreservation(t *testing.T) {
	base := "# managed by panel\nTypesConfig /etc/mime.types\nDirectoryIndex index.html\n"
	p := core.ApacheTuning{Timeout: 75, Idle: 4, Requests: 125, Workers: 150, KeepAlive: true}
	text, e := insertApacheTuning(base, &p)
	if e != nil {
		t.Fatal(e)
	}
	got, ok, original, e := apacheTuningRead(text)
	if e != nil || !ok || got != p || original != base {
		t.Fatal(got, ok, e)
	}
	next, n, e := preserveApacheTuning(text, base+"# site\n", 1)
	if n != 1 || e != nil || next != text+"# site\n" {
		t.Fatal(next, n, e)
	}
	for _, bad := range []string{text + apacheTuneBlock(p), strings.Replace(text, "75", "0", 1), strings.Replace(text, "KeepAlive On", "KeepAlive On\nFoo Bar", 1)} {
		if _, _, _, e := apacheTuningRead(bad); e == nil {
			t.Fatal("accepted damaged block")
		}
	}
	if _, e := insertApacheTuning(base+"TimeOut 5\n", &p); e == nil {
		t.Fatal("duplicate directive")
	}
}
