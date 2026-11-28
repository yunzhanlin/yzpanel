//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func intrusionTargetOriginFixture(t *testing.T, oneFamily bool) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	s, lock, g, raw, st := intrusionRecoveryBoundaryFixture(t)
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer module.Close()
	binding, err := s.readIntrusionTicketBinding(module, g, raw)
	if err != nil {
		t.Fatal(err)
	}
	native := s.systemPath("/usr/sbin/nft")
	if err = os.MkdirAll(filepath.Dir(native), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(native, []byte("fixture native program; never executed\n"), 0700); err != nil {
		t.Fatal(err)
	}
	program, err := intrusionBackendProgramRead(native, false)
	if err != nil {
		t.Fatal(err)
	}
	common := intrusionTargetCommon{1, g.ID, g.Attempt, binding.GuardSHA256, binding.ModuleSHA256}
	create := intrusionTargetCreate{common, "exclusive-create-table", p.TargetPolicy.Table, string(g.Kernel.NftTables), hardeningJournalDigest(g.Kernel.NftTables), intrusionTargetNative{"/usr/sbin/nft", program.SHA256}, intrusionTargetNetNS(), p.BootID, p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart}
	write := func(leaf string, value any) []byte {
		t.Helper()
		data, e := intrusionBackendGuardEncode(value)
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(module, leaf, data); e != nil {
			t.Fatal(e)
		}
		return data
	}
	intent := write("target-create.intent.json", create)
	target := intrusionBackendTargetFixture()
	empty := intrusionNftEncode(t, map[string]any{"nftables": target[:1]})
	origin := write("target-origin.json", intrusionTargetOrigin{common, hardeningJournalDigest(intent), string(empty), hardeningJournalDigest(empty)})
	readyObjects := target
	if oneFamily {
		readyObjects = target[:4]
	}
	ready := intrusionNftEncode(t, map[string]any{"nftables": readyObjects})
	write("target-ready.json", intrusionTargetReady{common, hardeningJournalDigest(origin), string(ready), hardeningJournalDigest(ready)})
	var full, dir map[string][]map[string]any
	json.Unmarshal(st.Ruleset, &full)
	json.Unmarshal(st.Directory, &dir)
	full["nftables"] = append(full["nftables"], target...)
	dir["nftables"] = append(dir["nftables"], target[0])
	st.Ruleset = intrusionNftEncode(t, full)
	st.Directory = intrusionNftEncode(t, dir)
	return s, lock, g, raw, st
}

func TestIntrusionTargetOriginRequiresActualOriginalObjectIdentities(t *testing.T) {
	for _, kind := range []string{"complete", "new-family"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, _ := intrusionTargetOriginFixture(t, kind == "new-family")
			got, err := s.readIntrusionBackendRecoveryBoundary(context.Background(), lock, g, raw)
			if err != nil {
				t.Fatal(err)
			}
			defer got.Close()
			if got.Origin == nil || got.Origin.TableHandle != 1 || got.Origin.CreateSHA256 == "" || len(got.Phase.Kernel.TargetBans) != 2 {
				t.Fatal("original provenance missing")
			}
		})
	}
}

func TestIntrusionTargetOriginRejectsMissingChangedOrReplacedTable(t *testing.T) {
	for _, kind := range []string{"missing", "partial", "alias", "wrong-job", "wrong-native", "wrong-netns", "wrong-boot", "origin-sha", "ready-sha", "table-replaced", "chain-replaced", "set-replaced", "rule-replaced", "policy-changed"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionTargetOriginFixture(t, false)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			edit := func(leaf string, change func(map[string]any)) {
				t.Helper()
				p := filepath.Join(base, leaf)
				data, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				var v map[string]any
				json.Unmarshal(data, &v)
				change(v)
				data, _ = json.Marshal(v)
				if e = os.WriteFile(p, data, 0600); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "missing":
				os.Remove(filepath.Join(base, "target-origin.json"))
			case "partial":
				os.WriteFile(filepath.Join(base, "target-origin.json"), []byte("{"), 0600)
			case "alias":
				edit("target-create.intent.json", func(v map[string]any) { v["Operation"] = v["operation"]; delete(v, "operation") })
			case "wrong-job":
				edit("target-create.intent.json", func(v map[string]any) { v["id"] = g.Attempt })
			case "wrong-native":
				edit("target-create.intent.json", func(v map[string]any) { v["native"].(map[string]any)["sha256"] = strings.Repeat("0", 64) })
			case "wrong-netns":
				edit("target-create.intent.json", func(v map[string]any) { v["netns"] = 0 })
			case "wrong-boot":
				edit("target-create.intent.json", func(v map[string]any) { v["boot"] = "changed" })
			case "origin-sha":
				edit("target-origin.json", func(v map[string]any) { v["image_sha256"] = strings.Repeat("0", 64) })
			case "ready-sha":
				edit("target-ready.json", func(v map[string]any) { v["image_sha256"] = strings.Repeat("0", 64) })
			default:
				var doc map[string][]map[string]any
				json.Unmarshal(st.Ruleset, &doc)
				selected := strings.TrimSuffix(kind, "-replaced")
				if kind == "policy-changed" {
					selected = "chain"
				}
				for _, obj := range doc["nftables"] {
					if v, ok := obj[selected].(map[string]any); ok && (v["family"] == "inet") {
						if kind == "policy-changed" {
							v["policy"] = "drop"
						} else {
							v["handle"] = 99
						}
						break
					}
				}
				st.Ruleset = intrusionNftEncode(t, doc)
			}
			got, err := s.readIntrusionBackendRecoveryBoundary(context.Background(), lock, g, raw)
			if err == nil {
				got.Close()
				t.Fatal("changed provenance or same-name replacement admitted")
			}
		})
	}
}
