//go:build linux

package executor

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestOpenLiteSpeedRewritePreservesOtherDirectives(t *testing.T) {
	raw := "# keep this comment\r\ncontext / {\r\n  rewrite {\r\n    enable 0\r\n  }\r\n}\r\nrewrite {\r\n  Enable  0  # keep this too\r\n  rules <<<END_rules\r\nRewriteRule ^alpha$ beta.html [L]\r\nEND_rules\r\n}\r\n"
	expected := "# keep this comment\r\ncontext / {\r\n  rewrite {\r\n    enable 0\r\n  }\r\n}\r\nrewrite {\r\n  Enable  1  # keep this too\r\n  rules <<<END_rules\r\nRewriteRule ^alpha$ beta.html [L]\r\nEND_rules\r\n  autoLoadHtaccess 1\r\n}\r\n"
	on := true
	req := core.OpenLiteSpeedRewriteRequest{Enabled: &on, AutoLoadHtaccess: &on}
	got, before, after, err := renderOpenLiteSpeedRewrite(raw, req)
	if err != nil || got != expected {
		t.Fatalf("unexpected edited config: %q (%v)", got, err)
	}
	if before.Enabled == nil || *before.Enabled || before.AutoLoadHtaccess != nil ||
		after.Enabled == nil || !*after.Enabled || after.AutoLoadHtaccess == nil || !*after.AutoLoadHtaccess {
		t.Fatalf("incorrect preview: %+v -> %+v", before, after)
	}
}

func TestOpenLiteSpeedRewriteRefusesAmbiguousConfig(t *testing.T) {
	on := true
	for _, raw := range []string{
		"include conf/rewrite.conf\n",
		"rewrite unexpected arguments {\n  enable 0\n}\n",
		"rewrite {\n  enable 0\n  enable 1\n}\n",
		"rewrite {\n  enable 0\n}\nrewrite {\n}\n",
	} {
		if got, _, _, err := renderOpenLiteSpeedRewrite(raw, core.OpenLiteSpeedRewriteRequest{Enabled: &on}); err == nil || got != "" {
			t.Errorf("accepted ambiguous configuration %q", raw)
		}
	}
}

func TestOpenLiteSpeedRewriteExchangeChecksExpectedBytesAndSymlinks(t *testing.T) {
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	st, err := coldStorageStat(dir)
	if err != nil {
		t.Fatal(err)
	}
	name := "vhconf.conf"
	file := filepath.Join(path, name)
	volume := openLiteSpeedRewriteVolume{dir: dir, st: st, name: name, hostDir: path}
	if err := os.WriteFile(file, []byte("original"), 0640); err != nil {
		t.Fatal(err)
	}
	// Set the intended baseline even when the test runner uses umask 077.
	if err := os.Chmod(file, 0640); err != nil {
		t.Fatal(err)
	}
	if err := volume.replace([]byte("expired"), []byte("candidate")); err == nil {
		t.Fatal("expired data allowed an exchange")
	}
	if err := volume.replace([]byte("original"), []byte("candidate")); err != nil {
		t.Fatal(err)
	}
	got, info, err := volume.read(name)
	if err != nil || string(got) != "candidate" || info.Mode&0777 != 0640 || info.Uid != st.Uid || info.Gid != st.Gid {
		t.Fatalf("wrong replacement or metadata: %q, %+v, %v", got, info, err)
	}
	if err := os.Symlink(name, filepath.Join(path, "alias.conf")); err != nil {
		t.Fatal(err)
	}
	volume.name = "alias.conf"
	if err := volume.replace([]byte("candidate"), []byte("unexpected")); err == nil {
		t.Fatal("symbolic link allowed an exchange")
	}
	got, err = os.ReadFile(file)
	if err != nil || string(got) != "candidate" {
		t.Fatalf("linked original changed: %q, %v", got, err)
	}
}

func TestOpenLiteSpeedRewriteResolvesTemplateMemberPaths(t *testing.T) {
	server := "vhTemplate docker {\n  templateFile conf/templates/docker.conf\n  member localhost {\n    vhDomain localhost, *\n  }\n}\n"
	const path = "/usr/local/lsws/conf/vhosts/Example/vhconf.conf"
	for _, c := range []struct {
		name, main, template string
		safe                 bool
	}{
		{"native template", server, "configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf\n", true},
		{"shared template file", server, "configFile $SERVER_ROOT/conf/vhosts/Example/vhconf.conf\n", false},
		{"included template", server, "include conf/private.conf\nconfigFile conf/vhosts/other/vhconf.conf\n", false},
		{"included server", server + "include conf/private.conf\n", "", false},
		{"member matches selected", "vhTemplate docker {\n  templateFile conf/templates/docker.conf\n  member example {\n  }\n}\n", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := verifyOpenLiteSpeedTemplateIsolation(c.main, "Example", path, func(name string) (string, error) {
				if name != "/usr/local/lsws/conf/templates/docker.conf" {
					t.Fatalf("unexpected template path %q", name)
				}
				return c.template, nil
			})
			if (err == nil) != c.safe {
				t.Fatalf("template isolation mismatch: %v", err)
			}
		})
	}
}

func TestOpenLiteSpeedRewriteKeepsExplicitContextRewriteFile(t *testing.T) {
	raw := "context / {\n  rewrite {\n    RewriteFile .htaccess\n  }\n}\nrewrite {\n  enable 0\n}\n"
	on := true
	next, before, after, err := renderOpenLiteSpeedRewrite(raw, core.OpenLiteSpeedRewriteRequest{AutoLoadHtaccess: &on})
	if err != nil || before.ContextRewriteFiles != 1 || after.ContextRewriteFiles != 1 ||
		next != "context / {\n  rewrite {\n    RewriteFile .htaccess\n  }\n}\nrewrite {\n  enable 0\n  autoLoadHtaccess 1\n}\n" {
		t.Fatalf("explicit context was not preserved: %q (%v)", next, err)
	}
}

func TestOpenLiteSpeedRewriteWorkerLimitsWriteScope(t *testing.T) {
	const id = "49809910be230ff35c5784b32be45ae9"
	const volumeDir = "/var/lib/docker/volumes/panel_49809910be23_server-conf/_data/vhosts/Example"
	args, err := openLiteSpeedRewriteWorkerArgs(id, id, volumeDir)
	if err != nil {
		t.Fatal(err)
	}
	paths := "--property=ReadWritePaths=/etc/panel/compose/" + id + " " + volumeDir +
		" /var/lib/panel-executor/docker-jobs /var/lib/panel-executor/runtime-lifecycle.lock"
	if !slices.Contains(args, paths) || !slices.Contains(args, "--property=ProtectSystem=strict") ||
		args[len(args)-2] != "/opt/panel/current/bin/panel-executor" || args[len(args)-1] != "--openlitespeed-rewrite-worker" {
		t.Fatalf("worker lacks isolated write scope: %q", args)
	}
	for _, invalid := range []string{
		"/var/lib/docker",
		"/var/lib/docker/volumes/panel_bad_server-conf/_data/vhosts/Example",
		"/var/lib/docker/volumes/panel_49809910be23_server-conf/_data/vhosts/Example /etc",
		"/var/lib/docker/volumes/panel_49809910be23_server-conf/_data/vhosts/../Example",
	} {
		if _, err := openLiteSpeedRewriteWorkerArgs(id, id, invalid); err == nil {
			t.Errorf("approved unbound sandbox path %s", invalid)
		}
	}
}

func TestOpenLiteSpeedRewriteWorkerBlocksUpgradeWhileActive(t *testing.T) {
	const unit = "panel-openlitespeed-rewrite-49809910be230ff35c5784b32be45ae9.service"
	if !programQueueCriticalUnit(unit) || !programQueueValidUnit(unit) {
		t.Fatal("rewrite worker is omitted from the upgrade inventory")
	}
	if err := decodeProgramQueueUnitsWithRuntimeProof(unit+" loaded active running OpenLiteSpeed\n", nil, nil, nil); err == nil {
		t.Fatal("running rewrite worker should prevent an upgrade")
	}
	if err := decodeProgramQueueUnitsWithRuntimeProof(unit+" loaded inactive dead OpenLiteSpeed\n", nil, nil, nil); err != nil {
		t.Fatalf("finished rewrite worker prevents the upgrade: %v", err)
	}
}

func TestOpenLiteSpeedRewriteRouteValidatesBeforeWorkerAdmission(t *testing.T) {
	const project = "49809910be230ff35c5784b32be45ae9"
	mux := http.NewServeMux()
	New(Config{}).dockerRoutes(mux)
	for _, action := range []string{"preview", "apply", "recover"} {
		t.Run(action, func(t *testing.T) {
			path := "/v1/docker/projects/" + project + "/openlitespeed-rewrite/" + action
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"invalid":true}`))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "OpenLiteSpeed 重写请求无效") {
				t.Fatalf("expected rewrite validation before opening the mutation lease, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}
