//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionCurrentOriginalControlSingleAttemptAndLostReply(t *testing.T) {
	spec, sha, _, _ := intrusionCurrentStaticFixture(t)
	for _, cut := range []string{"before-stage", "stage-sent-reply-lost", "stage-reply", "begin-sent-reply-lost", "begin-reply"} {
		t.Run(cut, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "control")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			intent := intrusionCurrentControlIntent{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256, Spec: spec, ModuleSHA256: sha, At: core.Now()}
			raw, e := intrusionBackendGuardEncode(intent)
			if e != nil {
				t.Fatal(e)
			}
			if e = intrusionBackendExclusiveWrite(root, "current.intent.json", raw); e != nil {
				t.Fatal(e)
			}
			_, pin, e := intrusionRejoinRead(root, "current.intent.json", "current-intent", intrusionBackendGuardBytes)
			if e != nil {
				t.Fatal(e)
			}
			c := &intrusionCurrentControl{record: root, intent: intent, raw: raw, pin: pin}
			if e = c.before("begin"); e == nil {
				t.Fatal("begin without stage reply")
			}
			if cut != "before-stage" {
				if e = c.before("stage"); e != nil {
					t.Fatal(e)
				}
				before, _, _ := intrusionRejoinRead(root, "current-stage.intent.json", "stage", 8192)
				if e = c.before("stage"); e == nil {
					t.Fatal("stage sent twice")
				}
				after, _, _ := intrusionRejoinRead(root, "current-stage.intent.json", "stage", 8192)
				if !bytes.Equal(before, after) {
					t.Fatal("original stage changed")
				}
				if cut != "stage-sent-reply-lost" {
					if e = c.after("stage", `{"passed":true,"phase":"stage","result":"panel-current-lease","timing":[]}`); e != nil {
						t.Fatal(e)
					}
					if e = c.after("stage", `{"passed":true,"phase":"stage","result":"panel-current-lease","timing":[]}`); e == nil {
						t.Fatal("reply overwritten")
					}
					if cut != "stage-reply" {
						if e = c.before("begin"); e != nil {
							t.Fatal(e)
						}
						if e = c.before("begin"); e == nil {
							t.Fatal("begin sent twice")
						}
						if cut == "begin-reply" {
							if e = c.after("begin", `{"passed":true,"phase":"begin","result":"started","timing":[]}`); e != nil {
								t.Fatal(e)
							}
						}
					}
				}
			}
			s, _, g, guard, _ := intrusionRejoinCheckpointFixture(t)
			_ = s
			first, e := readIntrusionRejoinStatus(root, g, guard, spec.Control)
			if e != nil || first.Checkpoint != nil || first.MutationSentThisCall || len(first.CurrentControlRecords) == 0 {
				t.Fatal("partial original status", e, first)
			}
			second, e := readIntrusionRejoinStatus(root, g, guard, spec.Control)
			if e != nil || !reflect.DeepEqual(first, second) {
				t.Fatal("read changes partial records", e)
			}
		})
	}
}

func TestIntrusionCurrentControlRefusesBareMalformedReplies(t *testing.T) {
	spec, sha, _, _ := intrusionCurrentStaticFixture(t)
	c := intrusionCurrentControl{intent: intrusionCurrentControlIntent{Format: 1, Spec: spec, ModuleSHA256: sha}}
	for _, reply := range []string{`0`, `{}`, `{"passed":true,"phase":"stage","result":"panel-current-lease"}`, `{"passed":false,"phase":"stage","result":"panel-current-lease","timing":[]}`, `{"passed":true,"phase":"begin","result":"started","timing":[]}`, `{"passed":true,"phase":"stage","result":"other","timing":[]}`, `{"passed":true,"phase":"stage","result":"panel-current-lease","timing":null}`, `{"passed":true,"Phase":"stage","result":"panel-current-lease","timing":[]}`} {
		if c.validateReply("stage", reply) == nil {
			t.Fatal("unclosed success", reply)
		}
	}
}

func TestIntrusionCurrentHistoryOldAndUniqueModulesAndStrictInventory(t *testing.T) {
	s, _, g, raw, cp := intrusionRejoinCheckpointFixture(t)
	parent, e := s.intrusionRejoinRoot(g, true)
	if e != nil {
		t.Fatal(e)
	}
	defer parent.Close()
	for i := 0; i < 2; i++ {
		id := core.ID()
		r, _, e := intrusionBackendOpenPrivate(parent, id, true)
		if e != nil {
			t.Fatal(e)
		}
		if i == 1 {
			if e = intrusionBackendExclusiveWrite(r, "current.intent.json", nil); e != nil {
				t.Fatal(e)
			}
		}
		r.Close()
	}
	pins, e := intrusionRejoinInventory(parent, "")
	if e != nil || len(pins) != 13 || intrusionRejoinControlCount(pins) != 2 {
		t.Fatal("old4/new9 inventory", len(pins), e)
	}
	root, e := s.intrusionJournalRoot()
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	dir, _, e := intrusionBackendOpenPrivate(root, intrusionCurrentGateDirectory, true)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	op, _, e := intrusionBackendOpenPrivate(dir, intrusionBackendOperationName(g), true)
	if e != nil {
		t.Fatal(e)
	}
	defer op.Close()
	ids := []string{core.ID(), core.ID()}
	for i, id := range ids {
		r, _, e := intrusionBackendOpenPrivate(op, id, true)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		name, _ := intrusionCurrentGateModuleName(id)
		if i == 0 {
			name = "current-action.py"
		}
		for _, leaf := range []string{"lease-spec.json", "binding.json", name} {
			if e = intrusionBackendExclusiveWrite(r, leaf, []byte("unknown-original")); e != nil {
				t.Fatal(e)
			}
		}
		cache, _, e := intrusionBackendOpenPrivate(r, "__pycache__", true)
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(cache, name[:len(name)-3]+".cpython-311.pyc", []byte("opaque-private-cache")); e != nil {
			t.Fatal(e)
		}
		cache.Close()
	}
	got, e := s.intrusionCurrentModuleInventory(g, "")
	if e != nil || len(got) != 12 {
		t.Fatal("historical source inventory", len(got), e)
	}
	again, e := s.intrusionCurrentModuleInventory(g, ids[1])
	if e != nil || len(again) != 6 {
		t.Fatal("exclude only current", e)
	}
	for _, p := range got {
		if p.Exists && p.Inode == 0 {
			t.Fatal("lost inode")
		}
	}
	r, _, e := intrusionBackendOpenPrivate(op, ids[0], false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if e = intrusionBackendExclusiveWrite(r, "unknown.py", nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.intrusionCurrentModuleInventory(g, ""); e == nil {
		t.Fatal("extra source accepted")
	}
	// Original format1 checkpoints still round-trip unmodified.
	encoded, e := intrusionBackendGuardEncode(cp)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := intrusionRejoinCheckpointDecode(encoded, g, raw, cp.ControlID)
	if e != nil {
		t.Fatal(e)
	}
	encodedAgain, _ := json.MarshalIndent(decoded, "", "  ")
	if !bytes.Equal(append(encodedAgain, '\n'), encoded) {
		t.Fatal("historical checkpoint changed")
	}
}
