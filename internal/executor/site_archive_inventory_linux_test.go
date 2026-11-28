//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io/fs"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func archiveInventoryTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	e := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		st, e := os.Lstat(path)
		if e != nil {
			return e
		}
		value := st.Mode().String()
		if st.Mode().IsRegular() {
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			value += core.Hash(string(b))
		}
		out[path] = value
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func TestSiteArchiveInventoryReadsPermanentAndLegacyRecordsWithoutMutating(t *testing.T) {
	for _, source := range []string{"manifest", "legacy_transaction"} {
		t.Run(source, func(t *testing.T) {
			s, in, model := archivePHPFixture(t)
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
			mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/sites/archives?ids="+in.Site.ID+","+core.ID(), nil))
			var items []core.ArchiveEvidence
			if e := json.Unmarshal(w.Body.Bytes(), &items); e != nil || w.Code != 200 || len(items) != 1 || !items[0].Checked || items[0].Source != source || items[0].Domain != in.Site.Domain || items[0].PHPVersionID != in.Site.PHPVersionID {
				t.Fatal(w.Code, w.Body.String(), e)
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("listing promoted records or changed archived files")
			}
			for _, cmd := range model.commands[commands:] {
				if !strings.Contains(cmd, "is-active") && !strings.Contains(cmd, "is-enabled") && !strings.Contains(cmd, "show ") {
					t.Fatal("inventory mutated a service", cmd)
				}
			}
			if model.states[model.old] != (phpPoolIntent{}) {
				t.Fatal("listing started or enabled an archived pool")
			}
			if strings.Contains(w.Body.String(), `"config"`) || strings.Contains(w.Body.String(), `"binding"`) || strings.Contains(w.Body.String(), `"marker"`) {
				t.Fatal("private restoration contents leaked", w.Body.String())
			}
		})
	}
}

func TestSiteArchiveInventoryReportsChangedFilesAndLivePools(t *testing.T) {
	for _, scenario := range []string{"config", "marker", "live_pool", "enabled_pool"} {
		t.Run(scenario, func(t *testing.T) {
			s, in, model := archivePHPFixture(t)
			if _, e := archiveSubmit(s, in); e != nil {
				t.Fatal(e)
			}
			tr, e := s.siteArchiveTransaction(in)
			if e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "config":
				e = os.WriteFile(tr.archivedConfig(), []byte("external change"), 0644)
			case "marker":
				e = os.WriteFile(filepath.Join(tr.archivedDirectory(), ".panel-site.json"), []byte("external change"), 0600)
			case "live_pool":
				model.states[model.old] = phpPoolIntent{active: true}
			case "enabled_pool":
				model.states[model.old] = phpPoolIntent{enabled: true}
			}
			if e != nil {
				t.Fatal(e)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			intent := model.states[model.old]
			items, e := s.siteArchiveInventory(context.Background(), []string{in.Site.ID})
			if e != nil || len(items) != 1 || items[0].Checked || items[0].Detail == "" {
				t.Fatal(items, e)
			}
			if model.states[model.old] != intent || !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("read-only inspection repaired an external change")
			}
		})
	}
}

func TestSiteArchiveInventoryRejectsCorruptOrConflictingSourcesBeforeServiceCommands(t *testing.T) {
	for _, scenario := range []string{"unknown", "corrupt", "conflicting"} {
		t.Run(scenario, func(t *testing.T) {
			s, in, model := archivePHPFixture(t)
			if _, e := archiveSubmit(s, in); e != nil {
				t.Fatal(e)
			}
			var e error
			switch scenario {
			case "unknown":
				e = os.WriteFile(filepath.Join(s.siteArchiveManifestDir(), "unknown.json"), []byte("bad"), 0600)
			case "corrupt":
				e = os.WriteFile(filepath.Join(s.siteArchiveManifestDir(), in.Site.ID+".json"), []byte("bad"), 0600)
			case "conflicting":
				tr, err := s.siteArchiveTransaction(in)
				if err != nil {
					t.Fatal(err)
				}
				v := tr.record
				v.Request.AttemptID = core.ID()
				v.Request.JobID = core.ID()
				v.SHA = archiveSnapshotHash(v)
				b, _ := json.Marshal(v)
				e = os.WriteFile(filepath.Join(s.siteArchiveTransactionDir(), v.Request.AttemptID+".json"), b, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			before := len(model.commands)
			if _, e := s.siteArchiveInventory(context.Background(), []string{in.Site.ID}); e == nil || len(model.commands) != before {
				t.Fatal("corrupt inventory was accepted or touched services", e)
			}
		})
	}
}

func TestSiteArchiveInventoryRouteRejectsUnboundedOrDuplicateIdentity(t *testing.T) {
	s, in, model := archivePHPFixture(t)
	mux := http.NewServeMux()
	s.siteArchiveRoutes(mux)
	for _, query := range []string{"", "?ids=", "?ids=../../etc", "?ids=" + in.Site.ID + "," + in.Site.ID, "?ids=" + in.Site.ID + "&ids=" + core.ID(), "?ids=" + in.Site.ID + "&other=x", "?ids=" + strings.Repeat(core.ID()+",", 50) + core.ID()} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/sites/archives"+query, nil))
		if w.Code != 400 || len(model.commands) != 0 {
			t.Fatal(query, w.Code, model.commands)
		}
	}
}
