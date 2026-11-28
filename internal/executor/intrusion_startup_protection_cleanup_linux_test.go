//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionStartupCleanupFixture(t *testing.T) (intrusionStartupProtectionModel, []byte, intrusionStartupProtectionOriginSnapshot) {
	t.Helper()
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	origin := intrusionStartupOriginFixture(t, p)
	full, dir, rules := intrusionStartupShapeFixture(t, p)
	rules.Generation = 8
	proof, _, _, e := inspectIntrusionStartupProtectionShape(p, full, dir, rules)
	if e != nil {
		t.Fatal(e)
	}
	table := intrusionStartupOriginTableFixture(p, origin, proof.TableHandle)
	s := intrusionStartupProtectionOriginSnapshot{Table: intrusionStartupProtectionTableProof{Format: 1, IntentSHA256: core.Hash(string(origin)), Table: p.Table, NetNS: p.Spec.NetNS, Generation: 8, Handle: proof.TableHandle, RawSHA256: core.Hash(string(table)), Present: true, MarkerMatched: true}, NativeTable: table, Shape: intrusionStartupProtectionShapeSnapshot{Proof: proof, Full: full, Directory: dir, NativeRules: []byte("raw-fixture-not-native-evidence")}}
	if e = validateIntrusionStartupProtectionOriginSnapshot(p, origin, s); e != nil {
		t.Fatal(e)
	}
	return p, origin, s
}

func TestIntrusionStartupCleanupIntentOriginalWindow(t *testing.T) {
	p, origin, s := intrusionStartupCleanupFixture(t)
	i, e := intrusionStartupProtectionIntentDecode(p, origin)
	if e != nil {
		t.Fatal(e)
	}
	ci, e := deriveIntrusionStartupProtectionCleanupIntent(p, origin, s, i.At)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := intrusionBackendGuardEncode(ci)
	if _, e = decodeIntrusionStartupProtectionCleanupIntent(p, origin, raw); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"format", "operation", "job", "attempt", "control", "create", "model", "boot", "namespace", "table", "handle-zero", "handle-large", "generation", "shape", "metadata", "time", "extra", "missing", "duplicate", "alias", "noncanonical"} {
		t.Run(kind, func(t *testing.T) {
			x := ci
			switch kind {
			case "format":
				x.Format++
			case "operation":
				x.Operation = "delete-by-name"
			case "job":
				x.ID = core.ID()
			case "attempt":
				x.Attempt = core.ID()
			case "control":
				x.Control = core.ID()
			case "create":
				x.CreateIntentSHA256 = core.Hash("other")
			case "model":
				x.ModelSHA256 = core.Hash("other")
			case "boot":
				x.Boot = "other"
			case "namespace":
				x.NetNS++
			case "table":
				x.Table = "foreign"
			case "handle-zero":
				x.TableHandle = 0
			case "handle-large":
				x.TableHandle = 1 << 53
			case "generation":
				x.Generation++
			case "shape":
				x.TargetShapeSHA256 = ""
			case "metadata":
				x.TableRawSHA256 = ""
			case "time":
				x.At = "bad"
			}
			b, _ := intrusionBackendGuardEncode(x)
			switch kind {
			case "extra":
				b = bytes.Replace(b, []byte(`"format": 1`), []byte(`"format": 1,"future":true`), 1)
			case "missing":
				var fields map[string]any
				json.Unmarshal(b, &fields)
				delete(fields, "model_sha256")
				b, _ = json.Marshal(fields)
			case "duplicate":
				b = bytes.Replace(b, []byte(`"format": 1`), []byte(`"format":1,"format":1`), 1)
			case "alias":
				b = bytes.Replace(b, []byte(`"table_handle"`), []byte(`"Table_handle"`), 1)
			case "noncanonical":
				b = append(b, ' ')
			}
			if _, e := decodeIntrusionStartupProtectionCleanupIntent(p, origin, b); e == nil {
				t.Fatal("changed original cleanup intent accepted")
			}
		})
	}
	changed := s
	changed.Table.Generation++
	changed.NativeTable = bytes.Clone(s.NativeTable)
	binary.BigEndian.PutUint16(changed.NativeTable[18:], 9)
	changed.Table.RawSHA256 = core.Hash(string(changed.NativeTable))
	rules := s.Shape.Proof.Rules
	rules.Generation = 9
	changed.Shape.Proof, _, _, e = inspectIntrusionStartupProtectionShape(p, s.Shape.Full, s.Shape.Directory, rules)
	if e != nil {
		t.Fatal(e)
	}
	if e = validateIntrusionStartupProtectionOriginSnapshot(p, origin, changed); e != nil {
		t.Fatal("later snapshot must be internally valid before window refusal", e)
	}
	if _, e = deriveIntrusionStartupProtectionCleanupIntent(p, origin, changed, i.At); e == nil {
		t.Fatal("later global generation adopted from JSON-only remainder")
	}
	if _, e = deriveIntrusionStartupProtectionCleanupIntent(p, origin, s, "bad"); e == nil {
		t.Fatal("unknown time accepted")
	}
}

func TestIntrusionStartupCleanupAcknowledgedReceipt(t *testing.T) {
	p, origin, s := intrusionStartupCleanupFixture(t)
	oi, _ := intrusionStartupProtectionIntentDecode(p, origin)
	i, e := deriveIntrusionStartupProtectionCleanupIntent(p, origin, s, oi.At)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := intrusionBackendGuardEncode(i)
	digest := core.Hash(string(raw))
	r := intrusionStartupProtectionCleanupReceipt{1, digest, "delete_acknowledged_absent", 9, core.Hash("ENOENT fixture"), i.At}
	valid, _ := intrusionBackendGuardEncode(r)
	if _, e = decodeIntrusionStartupProtectionCleanupReceipt(valid, i, digest); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"format", "intent", "state", "generation", "raw", "time", "extra", "alias", "partial", "empty", "noncanonical"} {
		t.Run(kind, func(t *testing.T) {
			x := r
			switch kind {
			case "format":
				x.Format++
			case "intent":
				x.CleanupIntentSHA256 = core.Hash("other")
			case "state":
				x.State = "absent_so_success"
			case "generation":
				x.Generation++
			case "raw":
				x.AbsenceRawSHA256 = ""
			case "time":
				x.At = "bad"
			}
			b, _ := intrusionBackendGuardEncode(x)
			switch kind {
			case "extra":
				b = bytes.Replace(b, []byte(`"format": 1`), []byte(`"format":1,"future":true`), 1)
			case "alias":
				b = bytes.Replace(b, []byte(`"generation"`), []byte(`"Generation"`), 1)
			case "partial":
				b = b[:len(b)/2]
			case "empty":
				b = nil
			case "noncanonical":
				b = append(b, ' ')
			}
			if _, e := decodeIntrusionStartupProtectionCleanupReceipt(b, i, digest); e == nil {
				t.Fatal("unknown historical receipt made acknowledged")
			}
		})
	}
	for _, raw := range [][]byte{nil, []byte("{"), valid[:len(valid)/2]} {
		if !intrusionTargetCleanupReceiptPartial(raw) {
			t.Fatal("known partial not classified unknown")
		}
	}
	if intrusionTargetCleanupReceiptPartial([]byte(`{"html":true}`)) {
		t.Fatal("complete unrelated result classified partial")
	}
}

type intrusionStartupCleanupRejectedBoundary struct{}

func (intrusionStartupCleanupRejectedBoundary) Check(context.Context) error {
	return errors.New("original boundary denied")
}

func TestIntrusionStartupCleanupUnsafeHistoryAndMissingAuthority(t *testing.T) {
	p, origin, s := intrusionStartupCleanupFixture(t)
	oi, _ := intrusionStartupProtectionIntentDecode(p, origin)
	ci, e := deriveIntrusionStartupProtectionCleanupIntent(p, origin, s, oi.At)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := intrusionBackendGuardEncode(ci)
	for _, kind := range []string{"valid", "empty", "partial", "link", "fifo", "public-mode", "extra-object", "source-changed"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			if e = intrusionBackendExclusiveWrite(root, intrusionStartupProtectionIntentLeaf, origin); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(root.Name(), intrusionStartupProtectionCleanupIntentLeaf)
			switch kind {
			case "link":
				e = os.Symlink("/dev/null", path)
			case "fifo":
				e = unix.Mkfifo(path, 0600)
			default:
				b := raw
				if kind == "empty" {
					b = nil
				}
				if kind == "partial" {
					b = b[:len(b)/2]
				}
				e = intrusionBackendExclusiveWrite(root, intrusionStartupProtectionCleanupIntentLeaf, b)
				if kind == "public-mode" {
					e = os.Chmod(path, 0644)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			if kind == "extra-object" {
				if e = os.WriteFile(filepath.Join(root.Name(), "unknown.json"), []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "source-changed" {
				if e = os.WriteFile(filepath.Join(root.Name(), intrusionStartupProtectionIntentLeaf), []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			st, _ := root.Lstat(intrusionStartupProtectionCleanupIntentLeaf)
			_, got, _, _, e := readIntrusionStartupProtectionCleanupIntent(root, p)
			if kind == "valid" {
				if e != nil || !bytes.Equal(got, raw) {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("unknown original history accepted")
			}
			channel := &intrusionNftCAS{fd: -1}
			if _, _, _, e = channel.beginStartupProtectionCleanup(context.Background(), root, p, nil); e == nil || !channel.retired {
				t.Fatal("missing boundary reached mutation")
			}
			channel = &intrusionNftCAS{fd: -1}
			if _, _, _, e = channel.beginStartupProtectionCleanup(context.Background(), root, p, intrusionStartupCleanupRejectedBoundary{}); e == nil || !channel.retired {
				t.Fatal("rejected boundary reached socket")
			}
			after, _ := root.Lstat(intrusionStartupProtectionCleanupIntentLeaf)
			if !intrusionCleanupRecordSame(st, after) {
				t.Fatal("unsafe/history intent replaced")
			}
		})
	}
}
