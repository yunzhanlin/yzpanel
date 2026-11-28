//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Exercise the installer-facing checker with a loaded historical-format
// admission record. This fixture models that gate, not native WAF health.
func TestWAFHistoricalRendererInspectionDoesNotRequirePriorAppMigration(t *testing.T) {
	s, store, before, calls := rendererFixture(t)
	_, cfg, _ := wafBodyPlanFixture(t)
	if err := s.writeSoftwareManifest(softwareManifest{ID: "nginx-waf", Version: "2.5.2", InstalledAt: core.Now(), Settings: core.WAFSettings(cfg)}); err != nil {
		t.Fatal(err)
	}
	if err := s.requireSharedWAFForHotMutation(); err == nil {
		t.Fatal("fixture did not exercise historical native admission")
	}
	manifest, _ := os.ReadFile(s.softwareManifestPath("nginx-waf"))
	entry, _ := os.ReadFile(s.systemPath(panelAccessConfig))
	if err := s.checkPanelAccessRenderer(context.Background()); err != nil {
		t.Fatal("read-only candidate checker deadlocked application upgrade", err)
	}
	if err := s.normalizePanelAccessRenderer(context.Background()); err == nil {
		t.Fatal("legacy shared entry normalization bypassed native hot-write gate")
	}
	actual, _ := os.ReadFile(s.systemPath(panelAccessConfig))
	if string(actual) != string(entry) || len(*calls) != 0 {
		t.Fatal("inspection or rejected shared write changed entry or ran native command")
	}
	current, _ := renderPanelAccess(before)
	if err := os.WriteFile(s.systemPath(panelAccessConfig), []byte(current), 0640); err != nil {
		t.Fatal(err)
	}
	if err := s.checkPanelAccessRenderer(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.normalizePanelAccessRenderer(context.Background()); err != nil {
		t.Fatal("already-current entry attempted a legacy WAF mutation", err)
	}
	after, _ := store.PanelAccess()
	got, _ := os.ReadFile(s.softwareManifestPath("nginx-waf"))
	if !reflect.DeepEqual(before, after) || string(got) != string(manifest) || len(*calls) != 0 {
		t.Fatal("read-only/current normalization changed policy, DB or process")
	}
	if err := s.sharedWebMutationGuard(); err == nil {
		t.Fatal("inspection exemption escaped to ordinary website writer")
	}
}

func TestWAFHistoricalRendererInspectionRetainsUnknownAndPendingGuards(t *testing.T) {
	for _, fault := range []string{"unknown-entry", "corrupt-nginx-guard", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			s, store, before, calls := rendererFixture(t)
			_, cfg, _ := wafBodyPlanFixture(t)
			if err := s.writeSoftwareManifest(softwareManifest{ID: "nginx-waf", Version: "2.5.2", InstalledAt: core.Now(), Settings: core.WAFSettings(cfg)}); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			switch fault {
			case "unknown-entry":
				p := s.systemPath(panelAccessConfig)
				b, _ := os.ReadFile(p)
				if err := os.WriteFile(p, append(b, []byte("# operator edit\n")...), 0640); err != nil {
					t.Fatal(err)
				}
			case "corrupt-nginx-guard":
				dir := filepath.Join(s.Config.StateDir, "nginx-switches")
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, strings.Repeat("a", 32)+".json"), []byte(`{"state":"pending"}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			entry, _ := os.ReadFile(s.systemPath(panelAccessConfig))
			if err := s.checkPanelAccessRenderer(ctx); err == nil {
				t.Fatal("unsafe inspection accepted", fault)
			}
			actual, _ := os.ReadFile(s.systemPath(panelAccessConfig))
			after, _ := store.PanelAccess()
			if string(actual) != string(entry) || !reflect.DeepEqual(before, after) || len(*calls) != 0 {
				t.Fatal("rejected inspection changed entry, DB or ran command")
			}
		})
	}
}

func rendererFixture(t *testing.T) (*Service, *core.Store, core.PanelAccess, *[]string) {
	t.Helper()
	s, store, _, calls := accessTransactionFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Test123456/" || r.URL.Path == "/Test123456/api/health" {
			w.WriteHeader(200)
		} else {
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	v, _ := store.PanelAccess()
	v.HTTPEnabled, v.HTTPIP, v.HTTPPort, v.HTTPEntry = true, "127.0.0.1", port, "Test123456"
	v.AllowedCIDRs = []string{"127.0.0.1/32"}
	v, err := store.CommitPanelAccess(v, "admin")
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := renderPanelAccessLegacyHTTP(v)
	if err = os.WriteFile(s.systemPath(panelAccessConfig), []byte(legacy), 0640); err != nil {
		t.Fatal(err)
	}
	return s, store, v, calls
}

func TestLegacyAccessRendererUpgradePreservesDatabaseAndIdentity(t *testing.T) {
	s, store, before, calls := rendererFixture(t)
	if err := s.normalizePanelAccessRenderer(context.Background()); err != nil {
		t.Fatal(err)
	}
	actual, _ := os.ReadFile(s.systemPath(panelAccessConfig))
	current, _ := renderPanelAccess(before)
	if string(actual) != current || !strings.Contains(current, "  allow 127.0.0.1/32;\n  deny all;") {
		t.Fatal("public CIDRs not upgraded exactly")
	}
	after, _ := store.PanelAccess()
	op, err := s.readPanelAccessOperation()
	if err != nil || op.Format != 2 || op.Kind != "renderer" || op.State != "committed" || !reflect.DeepEqual(before, after) {
		t.Fatal("renderer changed DB or failed to persist completion", op, err)
	}
	if len(*calls) < 3 || !strings.Contains((*calls)[0], "restart "+gatewayRecoveryTimer) {
		t.Fatal("no independent recovery before entry write", calls)
	}
	n := len(*calls)
	if err = s.normalizePanelAccessRenderer(context.Background()); err != nil || n != len(*calls) {
		t.Fatal("current renderer replay ran commands", err)
	}
}

func TestLegacyAccessRendererPreparedAndAppliedRecoveryPreserveLaterAudit(t *testing.T) {
	for _, applied := range []bool{false, true} {
		t.Run(strconv.FormatBool(applied), func(t *testing.T) {
			s, store, before, _ := rendererFixture(t)
			legacy, _ := renderPanelAccessLegacyHTTP(before)
			current, _ := renderPanelAccess(before)
			op := panelAccessOperation{Format: 2, Kind: "renderer", ID: core.ID(), State: "prepared", Previous: before, Target: before, PreviousSHA: core.Hash(legacy), CandidateSHA: core.Hash(current), CreatedAt: core.Now()}
			if err := s.savePanelAccessOperation(op); err != nil {
				t.Fatal(err)
			}
			if applied {
				os.WriteFile(s.systemPath(panelAccessConfig), []byte(current), 0640)
			}
			store.DB.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('admin','qa.renderer.later','sentinel','success',?)`, core.Now())
			state, err := s.recoverPanelAccess(context.Background(), op.ID)
			after, _ := store.PanelAccess()
			var count int
			store.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='qa.renderer.later'`).Scan(&count)
			actual, _ := os.ReadFile(s.systemPath(panelAccessConfig))
			if err != nil || state != "committed" || !reflect.DeepEqual(before, after) || count != 1 || string(actual) != current {
				t.Fatal("renderer recovery lost current data", state, err, count)
			}
		})
	}
}

func TestLegacyAccessRendererRefusesUnknownContentAndDoesNotPublish(t *testing.T) {
	for _, fault := range []string{"comment", "cidr", "timer", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			s, store, before, calls := rendererFixture(t)
			path := s.systemPath(panelAccessConfig)
			b, _ := os.ReadFile(path)
			ctx := context.Background()
			switch fault {
			case "comment":
				b = append(b, []byte("# operator\n")...)
				os.WriteFile(path, b, 0640)
			case "cidr":
				b = []byte(strings.Replace(string(b), "client_max_body_size 4g;", "allow all; client_max_body_size 4g;", 1))
				os.WriteFile(path, b, 0640)
			case "timer":
				s.Config.Run = func(context.Context, string, ...string) (string, error) { return "", errors.New("timer failed") }
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			if err := s.normalizePanelAccessRenderer(ctx); err == nil {
				t.Fatal("unsafe renderer update accepted")
			}
			actual, _ := os.ReadFile(path)
			after, _ := store.PanelAccess()
			if string(actual) != string(b) || len(*calls) != 0 || !reflect.DeepEqual(before, after) {
				t.Fatal("refusal mutated original state")
			}
			if _, err := os.Lstat(s.panelAccessOperationPath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal published receipt", err)
			}
		})
	}
}

func TestLegacyAccessRendererReceiptRejectsRevisedSettingsAndUnknownKind(t *testing.T) {
	for _, fault := range []string{"revision", "cidr", "kind", "format", "digest"} {
		t.Run(fault, func(t *testing.T) {
			s, _, before, _ := rendererFixture(t)
			legacy, _ := renderPanelAccessLegacyHTTP(before)
			current, _ := renderPanelAccess(before)
			op := panelAccessOperation{Format: 2, Kind: "renderer", ID: core.ID(), State: "prepared", Previous: before, Target: before, PreviousSHA: core.Hash(legacy), CandidateSHA: core.Hash(current), CreatedAt: core.Now(), UpdatedAt: core.Now()}
			switch fault {
			case "revision":
				op.Target.Revision++
			case "cidr":
				op.Target.AllowedCIDRs = []string{"0.0.0.0/0"}
			case "kind":
				op.Kind = "force"
			case "format":
				op.Format = 1
			case "digest":
				op.PreviousSHA = core.Hash(current)
			}
			b, _ := json.Marshal(op)
			os.WriteFile(s.panelAccessOperationPath(), b, 0600)
			if _, err := s.readPanelAccessOperation(); err == nil {
				t.Fatal("unsafe renderer recovery receipt accepted", fault)
			}
		})
	}
}
