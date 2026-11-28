//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// Each mutation keeps the envelope's size/content identities consistent.
// A hash-valid container is not evidence of a valid original capture.
func TestIntrusionTargetArchiveCaptureRejectsResealedHistory(t *testing.T) {
	c, _, capture := intrusionTargetArchiveProtocolFixture(t)
	original, err := capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"source", "binding", "spec", "intent-path", "intent-control", "stage-intent", "stage-identity", "begin-time", "frame", "static", "model-capture"} {
		t.Run(kind, func(t *testing.T) {
			var a intrusionStartupTargetArchive
			if err := json.Unmarshal(original, &a); err != nil {
				t.Fatal(err)
			}
			base := intrusionStartupGateDirectory + "/" + intrusionBackendOperationName(c.g) + "/" + c.g.Protection.Control + "/"
			put := func(name string, body []byte) {
				label := base + name
				a.Startup.Files[label] = body
				found := false
				for i, pin := range a.Startup.Entries {
					if pin.Label == label {
						pin.Size = int64(len(body))
						pin.SHA256 = hardeningJournalDigest(body)
						a.Startup.Entries[i] = pin
						found = true
					}
				}
				if !found {
					t.Fatal("missing fixture file", label)
				}
			}
			change := func(name string, v any) {
				b, e := intrusionBackendGuardEncode(v)
				if e != nil {
					t.Fatal(e)
				}
				put(name, b)
			}
			switch kind {
			case "source":
				name, _ := intrusionCurrentGateModuleName(c.g.Protection.Control)
				put(name, append(a.Startup.Files[base+name], []byte("\n# altered\n")...))
			case "binding":
				put("binding.json", []byte("{}\n"))
			case "spec":
				var v intrusionCurrentGateSpec
				json.Unmarshal(a.Startup.Files[base+"lease-spec.json"], &v)
				v.Control = core.ID()
				change("lease-spec.json", v)
			case "intent-path", "intent-control":
				var v intrusionStartupGateIntent
				json.Unmarshal(a.Startup.Files[base+"current.intent.json"], &v)
				if kind == "intent-path" {
					v.ModulePath = filepath.Join("/other", filepath.Base(v.ModulePath))
				} else {
					v.Control = core.ID()
				}
				change("current.intent.json", v)
			case "stage-intent":
				var v intrusionStartupPhaseIntent
				json.Unmarshal(a.Startup.Files[base+"current-stage.intent.json"], &v)
				v.IntentSHA256 = core.Hash("other original")
				change("current-stage.intent.json", v)
			case "stage-identity", "begin-time":
				name := "current-stage.result.json"
				if kind == "begin-time" {
					name = "current-begin.result.json"
				}
				var v intrusionCurrentPhaseReply
				json.Unmarshal(a.Startup.Files[base+name], &v)
				if kind == "begin-time" {
					v.At = "2000-01-01T00:00:00Z"
				} else {
					var r map[string]any
					json.Unmarshal([]byte(v.Reply), &r)
					r["identity"] = map[string]any{}
					b, _ := json.Marshal(r)
					v.Reply = string(b)
				}
				change(name, v)
			case "frame", "static", "model-capture":
				var v intrusionStartupCapture
				json.Unmarshal(a.Startup.Files[base+"snapshot.json"], &v)
				if kind == "frame" {
					v.Frame.ModuleSHA256 = core.Hash("other frame")
				} else if kind == "static" {
					v.Static.Identity.Control = core.ID()
				} else {
					if v.Frame.Phase == "ready" {
						v.Frame.Phase = "checked"
					} else {
						v.Frame.Phase = "ready"
					}
				}
				change("snapshot.json", v)
			}
			raw, _ := json.Marshal(a)
			raw = append(raw, '\n')
			if _, err := intrusionStartupTargetArchiveDecode(raw); err != nil {
				t.Fatal("negative broke structural envelope", err)
			}
			if err := intrusionTargetArchiveCaptureProtocol(a, c.g); err == nil {
				t.Fatal("foreign capture admitted", kind)
			}
			if _, err := decodeIntrusionStartupTargetArchiveProtocol(raw); err == nil {
				t.Fatal("complete protocol admitted foreign capture", kind)
			}
		})
	}
}

func TestIntrusionTargetArchiveCaptureExactInventoryAndCache(t *testing.T) {
	for _, kind := range []string{"complete", "cache", "empty-cache", "foreign-cache", "unknown", "nested", "directory-for-file"} {
		t.Run(kind, func(t *testing.T) {
			c, _, capture := intrusionTargetArchiveProtocolFixture(t)
			gate := filepath.Join(c.s.Config.SecurityDir, intrusionStartupGateDirectory, intrusionBackendOperationName(c.g), c.g.Protection.Control)
			add := func(path string, body []byte) {
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(kind, "cache") {
				dir := filepath.Join(gate, "__pycache__")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if kind != "empty-cache" {
					name := "current_" + c.g.Protection.Control + ".cpython-311.pyc"
					if kind == "foreign-cache" {
						name = "other.pyc"
					}
					add(filepath.Join(dir, name), []byte("opaque cache bytes, never loaded"))
				}
			}
			switch kind {
			case "unknown":
				add(filepath.Join(gate, "other.json"), []byte("{}\n"))
			case "nested":
				if err := os.Mkdir(filepath.Join(gate, "other"), 0700); err != nil {
					t.Fatal(err)
				}
			case "directory-for-file":
				name, _ := intrusionCurrentGateModuleName(c.g.Protection.Control)
				if err := os.Remove(filepath.Join(gate, name)); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(gate, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := capture(context.Background())
			if err != nil {
				t.Fatal("structural capture", err)
			}
			a, err := intrusionStartupTargetArchiveDecode(raw)
			if err != nil {
				t.Fatal("structural inventory", err)
			}
			err = intrusionTargetArchiveCaptureProtocol(a, c.g)
			if kind == "complete" || kind == "cache" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unknown inventory accepted", kind)
			}
		})
	}
}
