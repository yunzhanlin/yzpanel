//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func archivePreviewRuntimeFixture(t *testing.T, s *Service, id string) {
	t.Helper()
	r, ok := runtimecatalog.Find(id)
	if !ok {
		t.Fatal(id)
	}
	prefix := filepath.Join(s.Config.SystemRoot, r.Prefix())
	if e := os.MkdirAll(prefix, 0755); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(RuntimeManifest{Release: r, Architecture: runtime.GOARCH})
	if e := os.WriteFile(filepath.Join(prefix, ".panel-runtime.json"), b, 0644); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{r.CLI(), r.FPM()} {
		path = filepath.Join(s.Config.SystemRoot, path)
		if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, []byte("test binary fixture, never executed"), 0755); e != nil {
			t.Fatal(e)
		}
	}
}

func archiveRootPreviewCheck(plan core.SiteArchiveRestorePlan, key string) core.ArchiveRestoreCheck {
	for _, c := range plan.Checks {
		if c.Key == key {
			return c
		}
	}
	return core.ArchiveRestoreCheck{}
}

func TestArchiveRestorePlanPreservesArchivedFilesAndNeverStartsPHP(t *testing.T) {
	for _, source := range []string{"manifest", "legacy_transaction"} {
		t.Run(source, func(t *testing.T) {
			s, in, model := archivePHPFixture(t)
			archivePreviewRuntimeFixture(t, s, in.Site.PHPVersionID)
			if _, e := archiveSubmit(s, in); e != nil {
				t.Fatal(e)
			}
			if source == "legacy_transaction" {
				if e := os.Remove(filepath.Join(s.siteArchiveManifestDir(), in.Site.ID+".json")); e != nil {
					t.Fatal(e)
				}
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			commands := len(model.commands)
			mux := http.NewServeMux()
			s.siteArchiveRoutes(mux)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/sites/"+in.Site.ID+"/archive-restore-plan", nil))
			var plan core.SiteArchiveRestorePlan
			if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil || w.Code != 200 || plan.Site.ID != in.Site.ID || plan.Evidence.Source != source || !plan.Evidence.Checked || !plan.PoolActive || !plan.PoolEnabled {
				t.Fatal(w.Code, w.Body.String(), e)
			}
			for _, c := range plan.Checks {
				if c.State != "pass" {
					t.Fatal(plan)
				}
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) || model.states[model.old] != (phpPoolIntent{}) {
				t.Fatal("preview promoted source or reopened PHP")
			}
			for _, cmd := range model.commands[commands:] {
				if !strings.Contains(cmd, "is-active") && !strings.Contains(cmd, "is-enabled") && !strings.Contains(cmd, "show ") {
					t.Fatal("preview performed a mutation", cmd)
				}
			}
			for _, key := range []string{`"config":`, `"binding":`, `"marker":`, `"config_identity":`, `"directory_identity":`} {
				if strings.Contains(w.Body.String(), key) {
					t.Fatal("private snapshot contents leaked", key)
				}
			}
		})
	}
}

func TestArchiveRestorePlanReportsChangedSourcesAndRuntimeFilesWithoutRepair(t *testing.T) {
	for _, scenario := range []string{"config", "directory_replacement", "live_pool", "runtime_missing", "runtime_manifest", "binary_symlink", "binary_permissions", "managed_domain", "shared_job"} {
		t.Run(scenario, func(t *testing.T) {
			s, in, model := archivePHPFixture(t)
			archivePreviewRuntimeFixture(t, s, in.Site.PHPVersionID)
			if _, e := archiveSubmit(s, in); e != nil {
				t.Fatal(e)
			}
			tr, e := s.siteArchiveTransaction(in)
			if e != nil {
				t.Fatal(e)
			}
			key := "archive_files"
			r, _ := runtimecatalog.Find(in.Site.PHPVersionID)
			switch scenario {
			case "config":
				e = os.WriteFile(tr.archivedConfig(), []byte("external"), 0644)
			case "directory_replacement":
				e = os.Rename(tr.archivedDirectory(), tr.archivedDirectory()+"-original")
				if e == nil {
					e = os.Mkdir(tr.archivedDirectory(), 0755)
				}
			case "live_pool":
				model.states[model.old] = phpPoolIntent{active: true}
				key = "archive_pool"
			case "runtime_missing":
				e = os.Remove(filepath.Join(s.Config.SystemRoot, r.Prefix(), ".panel-runtime.json"))
				key = "runtime_files"
			case "runtime_manifest":
				e = os.WriteFile(filepath.Join(s.Config.SystemRoot, r.Prefix(), ".panel-runtime.json"), []byte("{}"), 0644)
				key = "runtime_files"
			case "binary_symlink":
				p := filepath.Join(s.Config.SystemRoot, r.CLI())
				e = os.Remove(p)
				if e == nil {
					e = os.Symlink("/bin/true", p)
				}
				key = "runtime_files"
			case "binary_permissions":
				e = os.Chmod(filepath.Join(s.Config.SystemRoot, r.CLI()), 0644)
				key = "runtime_files"
			case "managed_domain":
				e = os.WriteFile(filepath.Join(s.Config.ConfDir, core.ID()+".conf"), []byte("server { server_name \""+in.Site.Domain+"\"; }"), 0644)
				key = "managed_domains"
			case "shared_job":
				if e = os.MkdirAll(s.siteApplyDir(), 0700); e == nil {
					e = os.WriteFile(filepath.Join(s.siteApplyDir(), core.ID()+".json"), []byte("{}"), 0600)
				}
				key = "shared_operations"
			}
			if e != nil {
				t.Fatal(e)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			intent := model.states[model.old]
			plan, e := s.siteArchiveRestorePlan(context.Background(), in.Site.ID)
			if e != nil || archiveRootPreviewCheck(plan, key).State != "blocked" {
				t.Fatal(plan, e)
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) || model.states[model.old] != intent {
				t.Fatal("preview repaired an external change")
			}
		})
	}
}

func TestArchiveRestorePlanCertificateChecksDoNotInstallOrExposePrivateKeys(t *testing.T) {
	for _, scenario := range []string{"valid", "missing", "tampered", "uncovered"} {
		t.Run(scenario, func(t *testing.T) {
			s, site := archiveFixture(t, func(_ context.Context, bin string, args ...string) (string, error) {
				call := strings.Join(args, " ")
				if bin == "/usr/sbin/nginx" && call == "-t" || bin == "/usr/bin/systemctl" && call == "reload nginx" {
					return "", nil
				}
				t.Fatal("certificate preview fixture attempted an unexpected host command", bin, args)
				return "", nil
			})
			s.Config.SystemRoot = t.TempDir()
			site.Domain = "tls.localhost"
			site.Status = "running"
			material := executorCertificate(t)
			site.Settings.TLS = &core.SiteTLS{CertificateID: material.ID, Redirect: true}
			marker, _ := json.Marshal(map[string]string{"id": site.ID, "domain": site.Domain})
			if e := os.WriteFile(filepath.Join(s.Config.SitesDir, site.ID, ".panel-site.json"), marker, 0600); e != nil {
				t.Fatal(e)
			}
			certFS := certificateFS{root: filepath.Join(s.Config.SystemRoot, certificateRoot)}
			cert, e := certFS.install(material)
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "uncovered" {
				site.Settings.Domains = []string{"uncovered.localhost"}
			}
			in := core.SiteArchiveRequest{Site: site, JobID: core.ID(), AttemptID: core.ID()}
			if _, e = s.ArchiveSite(context.Background(), in); e != nil {
				t.Fatal(e)
			}
			if scenario == "missing" {
				e = os.Remove(filepath.Join(certFS.root, material.ID, "key.pem"))
			}
			if scenario == "tampered" {
				e = os.WriteFile(filepath.Join(certFS.root, material.ID, "chain.pem"), []byte("external"), 0644)
			}
			if e != nil {
				t.Fatal(e)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			plan, e := s.siteArchiveRestorePlan(context.Background(), site.ID)
			if e != nil || (archiveRootPreviewCheck(plan, "certificate_files").State == "pass") != (scenario == "valid") {
				t.Fatal(plan, e)
			}
			if scenario == "valid" && (plan.CertificateID != cert.ID || plan.CertificateSHA != cert.ChainSHA) {
				t.Fatal(plan)
			}
			b, _ := json.Marshal(plan)
			if strings.Contains(string(b), "PRIVATE KEY") || strings.Contains(string(b), "BEGIN CERTIFICATE") {
				t.Fatal("certificate material leaked")
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("preview installed or repaired certificate")
			}
		})
	}
}

func TestArchiveRestoreManagedDomainsParsesInlineQuotedMultilineAndWildcardNames(t *testing.T) {
	for _, scenario := range []struct {
		text    string
		blocked bool
	}{
		{`server { server_name "archive.example.test"; }`, true},
		{"server {\n server_name\n other.localhost archive.example.test;\n}", true},
		{`server { server_name *.example.test; }`, true},
		{`server { server_name .example.test; }`, true},
		{`server { server_name archive.*; }`, true},
		{`server { server_name ~^archive\.example\.test$; }`, true},
		{`server { server_name $dynamic; }`, true},
		{"# server_name archive.example.test;\nserver { server_name other.localhost; }", false},
		{`server { set $value "server_name archive.example.test;"; server_name other.localhost; }`, false},
		{`server { server_name "unfinished; }`, true},
		{`server { server_name archive.example.test }`, true},
	} {
		t.Run(core.Hash(scenario.text)[:8], func(t *testing.T) {
			s, site := archiveFixture(t, nil)
			if e := os.Remove(filepath.Join(s.Config.ConfDir, site.ID+".conf")); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(s.Config.ConfDir, core.ID()+".conf"), []byte(scenario.text), 0644); e != nil {
				t.Fatal(e)
			}
			if e := s.archiveRestoreManagedDomains(site); (e != nil) != scenario.blocked {
				t.Fatal(scenario.text, e)
			}
		})
	}
}

func TestArchiveRestorePlanInspectsExtensionManifestsDigestAndELFWithoutExecuting(t *testing.T) {
	for _, scenario := range []string{"valid_files", "missing_manifest", "wrong_release", "wrong_digest", "wrong_elf"} {
		t.Run(scenario, func(t *testing.T) {
			s, in, model := archivePHPFixture(t)
			settings := core.DefaultPHPSettings()
			settings.Extensions = []string{"redis-6.3.0"}
			in.Site.Settings.PHP = &settings
			model.old = poolUnit(in.Site)
			model.states = map[string]phpPoolIntent{model.old: {true, true}}
			b, _ := json.Marshal(in.Site)
			if e := os.WriteFile(filepath.Join(s.Config.SystemRoot, phpConfigRoot, "bindings", in.Site.ID+".json"), b, 0600); e != nil {
				t.Fatal(e)
			}
			archivePreviewRuntimeFixture(t, s, in.Site.PHPVersionID)
			r, _ := runtimecatalog.Find(in.Site.PHPVersionID)
			ext, _ := runtimecatalog.FindExtension("redis-6.3.0")
			prefix := filepath.Join(s.Config.SystemRoot, ext.Prefix(r))
			if e := os.MkdirAll(prefix, 0755); e != nil {
				t.Fatal(e)
			}
			module, e := os.ReadFile("/usr/bin/true")
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "wrong_elf" {
				module = []byte("not an ELF module")
			}
			manifest := ExtensionManifest{PHPRelease: r, Extension: ext, ABI: PHPABI{Version: r.Version, Architecture: runtime.GOARCH}, ModuleSHA: core.Hash(string(module))}
			if scenario == "wrong_release" {
				manifest.PHPRelease.ID = "php-8.3.33"
			}
			if scenario == "wrong_digest" {
				manifest.ModuleSHA = core.Hash("other module")
			}
			b, _ = json.Marshal(manifest)
			if scenario != "missing_manifest" {
				if e = os.WriteFile(filepath.Join(prefix, ".panel-extension.json"), b, 0644); e != nil {
					t.Fatal(e)
				}
			}
			if e = os.WriteFile(filepath.Join(prefix, ext.Name+".so"), module, 0644); e != nil {
				t.Fatal(e)
			}
			if _, e = archiveSubmit(s, in); e != nil {
				t.Fatal(e)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			commands := len(model.commands)
			plan, e := s.siteArchiveRestorePlan(context.Background(), in.Site.ID)
			if e != nil || (archiveRootPreviewCheck(plan, "runtime_files").State == "pass") != (scenario == "valid_files") {
				t.Fatal(plan, e)
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("extension inspection mutated files")
			}
			for _, cmd := range model.commands[commands:] {
				if !strings.Contains(cmd, "is-active") && !strings.Contains(cmd, "is-enabled") && !strings.Contains(cmd, "show ") {
					t.Fatal("preview ran PHP or modified service", cmd)
				}
			}
		})
	}
}

func TestArchiveRestorePlanRejectsInvalidOrMissingIdentityBeforeAnyMutation(t *testing.T) {
	s, in, model := archivePHPFixture(t)
	mux := http.NewServeMux()
	s.siteArchiveRoutes(mux)
	for _, path := range []string{"/v1/sites/bad/archive-restore-plan", "/v1/sites/" + in.Site.ID + "/archive-restore-plan?force=1", "/v1/sites/" + in.Site.ID + "/archive-restore-plan"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 400 && w.Code != 409 || len(model.commands) != 0 {
			t.Fatal(w.Code, model.commands)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := s.siteArchiveRestorePlan(ctx, in.Site.ID); e != context.Canceled || len(model.commands) != 0 {
		t.Fatal(e, model.commands)
	}
}
