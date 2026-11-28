//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPanelAccessRelativeRedirectRetainsFrozen704Bytes(t *testing.T) {
	v := core.PanelAccess{Port: 19443, HTTPEnabled: true, HTTPIP: "127.0.0.1", HTTPPort: 27727, HTTPEntry: "Test123456", AllowedCIDRs: []string{"127.0.0.1/32"}, Revision: 7}
	// Computed by executing the exact frozen704 renderer before this edit,
	// not by deriving expectations from the new renderer during the test.
	for _, row := range []struct {
		render func(core.PanelAccess) (string, error)
		sha    string
	}{
		{renderPanelAccessPreRelativeRedirect, "b8a0e39ea75f1eb8d734bc4d90ba90a2fcc519a6185bd4282d2447d77da4581e"},
		{renderPanelAccessPreShare, "3f09eda1b03a5a63002d726850013ffeb0d1d6a5ab9f25b9d30c356d489e8edf"},
		{renderPanelAccessLegacyHTTP, "e9950aaa220451d8334663e5041e6f55db249db7521e10b7f28c8311dda4e17c"},
	} {
		out, err := row.render(v)
		if err != nil || core.Hash(out) != row.sha {
			t.Fatal("historical bytes changed", row.sha, err)
		}
	}
	old, _ := renderPanelAccessPreRelativeRedirect(v)
	current, err := renderPanelAccess(v)
	if err != nil || strings.Count(current, "absolute_redirect off;") != 1 || strings.Replace(current, "    absolute_redirect off;\n", "", 1) != old || !strings.Contains(current, "location = /Test123456 {\n    access_log off;\n    absolute_redirect off;\n    return 302 /Test123456/;") {
		t.Fatal("change escaped the exact entry canonicalization location", err)
	}
}

func TestPanelAccessRelativeRedirectKeepsCompleted704ReceiptsReadOnly(t *testing.T) {
	for _, state := range []string{"committed", "rolled_back"} {
		for _, kind := range []string{"normal704", "legacy-to704", "preShare-to704", "legacy-toPreShare"} {
			t.Run(state+"/"+kind, func(t *testing.T) {
				s, store, before, calls := rendererFixture(t)
				target := before
				target.Revision++
				target.HTTPPort++
				previous, _ := renderPanelAccessPreRelativeRedirect(before)
				candidate, _ := renderPanelAccessPreRelativeRedirect(target)
				op := panelAccessOperation{Format: 1, ID: core.ID(), State: state, Previous: before, Target: target, PreviousSHA: core.Hash(previous), CandidateSHA: core.Hash(candidate), CreatedAt: core.Now(), UpdatedAt: core.Now()}
				if kind != "normal704" {
					op.Format, op.Kind, op.Target = 2, "renderer", before
					if kind == "preShare-to704" {
						previous, _ = renderPanelAccessPreShare(before)
					} else {
						previous, _ = renderPanelAccessLegacyHTTP(before)
					}
					candidate, _ = renderPanelAccessPreRelativeRedirect(before)
					if kind == "legacy-toPreShare" {
						candidate, _ = renderPanelAccessPreShare(before)
					}
					op.PreviousSHA, op.CandidateSHA = core.Hash(previous), core.Hash(candidate)
				}
				raw, _ := json.Marshal(op)
				if err := os.WriteFile(s.panelAccessOperationPath(), raw, 0600); err != nil {
					t.Fatal(err)
				}
				got, err := s.recoverPanelAccess(context.Background(), op.ID)
				actual, _ := os.ReadFile(s.panelAccessOperationPath())
				after, _ := store.PanelAccess()
				if err != nil || got != state || string(actual) != string(raw) || !reflect.DeepEqual(before, after) || len(*calls) != 0 {
					t.Fatal("completed historical receipt replay changed state", got, err)
				}
			})
		}
	}
}

func TestPanelAccessRelativeRedirectRejectsPending704AndMixedGenerations(t *testing.T) {
	for _, fault := range []string{"pending704-normal", "pending704-renderer", "mixed-terminal", "reverse-renderer", "operator-edit"} {
		t.Run(fault, func(t *testing.T) {
			s, store, before, calls := rendererFixture(t)
			target := before
			target.Revision++
			previous, _ := renderPanelAccessPreRelativeRedirect(before)
			candidate, _ := renderPanelAccessPreRelativeRedirect(target)
			op := panelAccessOperation{Format: 1, ID: core.ID(), State: "committed", Previous: before, Target: target, PreviousSHA: core.Hash(previous), CandidateSHA: core.Hash(candidate), CreatedAt: core.Now(), UpdatedAt: core.Now()}
			switch fault {
			case "pending704-normal":
				op.State = "prepared"
			case "pending704-renderer":
				op.Format, op.Kind, op.State, op.Target = 2, "renderer", "prepared", before
				previous, _ = renderPanelAccessPreShare(before)
				candidate, _ = renderPanelAccessPreRelativeRedirect(before)
				op.PreviousSHA, op.CandidateSHA = core.Hash(previous), core.Hash(candidate)
			case "mixed-terminal":
				candidate, _ = renderPanelAccess(target)
				op.CandidateSHA = core.Hash(candidate)
			case "reverse-renderer":
				op.Format, op.Kind, op.Target = 2, "renderer", before
				previous, _ = renderPanelAccess(before)
				candidate, _ = renderPanelAccessPreRelativeRedirect(before)
				op.PreviousSHA, op.CandidateSHA = core.Hash(previous), core.Hash(candidate)
			case "operator-edit":
				op.PreviousSHA = core.Hash(previous + "# operator\n")
			}
			raw, _ := json.Marshal(op)
			os.WriteFile(s.panelAccessOperationPath(), raw, 0600)
			if _, err := s.recoverPanelAccess(context.Background(), op.ID); err == nil {
				t.Fatal("unsafe receipt admitted", fault)
			}
			actual, _ := os.ReadFile(s.panelAccessOperationPath())
			after, _ := store.PanelAccess()
			if string(actual) != string(raw) || !reflect.DeepEqual(before, after) || len(*calls) != 0 {
				t.Fatal("rejected receipt changed original state")
			}
		})
	}
}

func TestPanelAccessRelativeRedirectNormalizes704AndRestoresExactBytesOnFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "validation-failure-rollback"}[fail], func(t *testing.T) {
			s, store, before, calls := rendererFixture(t)
			old, _ := renderPanelAccessPreRelativeRedirect(before)
			path := s.systemPath(panelAccessConfig)
			os.WriteFile(path, []byte(old), 0640)
			if err := s.checkPanelAccessRenderer(context.Background()); err != nil || len(*calls) != 0 {
				t.Fatal("read-only704 recognition failed", err)
			}
			failed := false
			original := s.Config.RunWait
			if fail {
				s.Config.RunWait = func(ctx context.Context, limit time.Duration, name string, args ...string) (string, error) {
					if !failed {
						failed = true
						return "", errors.New("private fixture candidate syntax refusal")
					}
					return original(ctx, limit, name, args...)
				}
			}
			err := s.normalizePanelAccessRenderer(context.Background())
			actual, _ := os.ReadFile(path)
			after, _ := store.PanelAccess()
			op, readErr := s.readPanelAccessOperation()
			current, _ := renderPanelAccess(before)
			if !reflect.DeepEqual(before, after) || readErr != nil || op.PreviousSHA != core.Hash(old) || op.CandidateSHA != core.Hash(current) {
				t.Fatal("normalization changed settings/receipt identity", readErr)
			}
			if fail {
				if err == nil || !failed || string(actual) != old || op.State != "prepared" {
					t.Fatal("failure did not retain exact704 bytes and original pending guard", err, op.State)
				}
			} else if err != nil || op.State != "committed" || string(actual) != current {
				t.Fatal("704 normalization failed", err, op.State)
			}
		})
	}
}
