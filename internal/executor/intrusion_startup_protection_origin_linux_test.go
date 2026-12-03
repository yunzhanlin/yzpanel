//go:build linux

package executor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionStartupOriginFixture(t *testing.T, p intrusionStartupProtectionModel) []byte {
	t.Helper()
	g, e := intrusionBackendGuardDecode(p.Guard)
	if e != nil {
		t.Fatal(e)
	}
	i, e := intrusionStartupProtectionIntent(p, 7, "0123456789abcdef0123456789abcdef", g.StartedAt)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := intrusionBackendGuardEncode(i)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func intrusionStartupOriginTableFixture(p intrusionStartupProtectionModel, raw []byte, handle uint64) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint64(h, handle)
	attrs := intrusionStartupAttrs(intrusionNftAttr(1, intrusionStartupZ(p.Table)), intrusionNftAttr(2, intrusionStartupU32(0)), intrusionNftAttr(3, intrusionStartupU32(2)), intrusionNftAttr(5, nil), intrusionNftAttr(4, h), intrusionNftAttr(6, intrusionStartupProtectionUserdata(raw)))
	return intrusionNftMessage(10<<8, 0, 100, 200, 1, 8, attrs)
}

func TestIntrusionStartupOriginIntentBindings(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	raw := intrusionStartupOriginFixture(t, p)
	i, e := intrusionStartupProtectionIntentDecode(p, raw)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"format", "operation", "job", "attempt", "control", "guard", "module", "model", "boot", "namespace", "generation-zero", "generation-overflow", "nonce", "time", "unknown", "missing", "duplicate", "alias", "noncanonical"} {
		t.Run(kind, func(t *testing.T) {
			var x intrusionStartupProtectionCreateIntent
			json.Unmarshal(raw, &x)
			switch kind {
			case "format":
				x.Format++
			case "operation":
				x.Operation = "delete-table"
			case "job":
				x.ID = core.ID()
			case "attempt":
				x.Attempt = core.ID()
			case "control":
				x.Control = core.ID()
			case "guard":
				x.GuardSHA256 = core.Hash("other")
			case "module":
				x.ModuleSHA256 = core.Hash("other")
			case "model":
				x.ModelSHA256 = core.Hash("other")
			case "boot":
				x.Boot = "other"
			case "namespace":
				x.NetNS++
			case "generation-zero":
				x.BeforeGeneration = 0
			case "generation-overflow":
				x.BeforeGeneration = ^uint32(0) - 1
			case "nonce":
				x.Nonce = "guess"
			case "time":
				x.At = "bad"
			}
			b, _ := intrusionBackendGuardEncode(x)
			switch kind {
			case "unknown":
				b = bytes.Replace(b, []byte(`"format": 1`), []byte(`"format": 1, "future": true`), 1)
			case "missing":
				var m map[string]any
				json.Unmarshal(b, &m)
				delete(m, "nonce")
				b, _ = json.Marshal(m)
			case "duplicate":
				b = bytes.Replace(b, []byte(`"format": 1`), []byte(`"format": 1, "format": 1`), 1)
			case "alias":
				b = bytes.Replace(b, []byte(`"nonce"`), []byte(`"Nonce"`), 1)
			case "noncanonical":
				b = append(b, ' ')
			}
			if _, e := intrusionStartupProtectionIntentDecode(p, b); e == nil {
				t.Fatal("changed intent accepted")
			}
		})
	}
	changed := i
	changed.Nonce = core.ID()
	b, _ := intrusionBackendGuardEncode(changed)
	if intrusionStartupProtectionMarker(b) == intrusionStartupProtectionMarker(raw) {
		t.Fatal("nonce did not bind unique source")
	}
	if _, e := intrusionStartupProtectionIntentDecode(p, raw); e != nil {
		t.Fatal("original mutated", e)
	}
}

func TestIntrusionStartupOriginWireAndExactTable(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	intent := intrusionStartupOriginFixture(t, p)
	_, old, e := intrusionNftStartupProtectionBatch(p, 7, 100, 200)
	if e != nil {
		t.Fatal(e)
	}
	batch, marked, e := intrusionNftStartupProtectionOriginBatch(p, intent, 7, 100, 200)
	if e != nil || len(old) != len(marked) {
		t.Fatal(e)
	}
	for seq, m := range old {
		if seq != 101 && !bytes.Equal(m, marked[seq]) {
			t.Fatal("unrelated closed command changed")
		}
	}
	attrs, e := intrusionStartupNLAMap(marked[101][20:], 7)
	if e != nil || len(attrs) != 2 || !bytes.Equal(attrs[6].Data, intrusionStartupProtectionUserdata(intent)) || binary.NativeEndian.Uint16(marked[101][6:]) != unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL {
		t.Fatal("marker/EXCL changed", e)
	}
	if len(batch) > 1<<20 || len(intrusionStartupProtectionUserdata(intent)) > 128 || intrusionStartupProtectionUserdata(intent)[0] != 0 {
		t.Fatal("marker capacity/TLV")
	}
	if _, _, e = intrusionNftStartupProtectionOriginBatch(p, intent, 8, 100, 200); e == nil {
		t.Fatal("changed intent generation accepted")
	}
	original := intrusionStartupOriginTableFixture(p, intent, 19)
	if h, e := intrusionStartupProtectionTableDecode(original, p, intent, 8, 100, 200); e != nil || h != 19 {
		t.Fatal("positive table", h, e)
	}
	for _, kind := range []string{"short", "length", "kind", "flags", "seq", "port", "family", "version", "generation", "table-name", "dormant", "owner", "scope-use", "handle-zero", "handle-large", "userdata-missing", "userdata-byte", "userdata-extra-hidden", "unknown-field", "duplicate-field", "padding", "nested"} {
		t.Run(kind, func(t *testing.T) {
			b := bytes.Clone(original)
			switch kind {
			case "short":
				b = b[:19]
			case "length":
				b[0]++
			case "kind":
				b[4]++
			case "flags":
				b[6]++
			case "seq":
				b[8]++
			case "port":
				b[12]++
			case "family":
				b[16]++
			case "version":
				b[17]++
			case "generation":
				b[19]++
			default:
				fields, _ := intrusionStartupNLAList(b[20:], 7)
				out := []byte{}
				for _, f := range fields {
					data := bytes.Clone(f.Data)
					k := f.Kind
					switch {
					case kind == "table-name" && k == 1:
						data = intrusionStartupZ("same_prefix_other")
					case kind == "dormant" && k == 2:
						data = intrusionStartupU32(1)
					case kind == "scope-use" && k == 3:
						data = intrusionStartupU32(3)
					case kind == "handle-zero" && k == 4:
						data = make([]byte, 8)
					case kind == "handle-large" && k == 4:
						binary.BigEndian.PutUint64(data, 1<<53)
					case kind == "userdata-missing" && k == 6:
						continue
					case kind == "userdata-byte" && k == 6:
						data[10] ^= 1
					case kind == "userdata-extra-hidden" && k == 6:
						data = append(data, 1, 1, 0)
					case kind == "padding" && k == 5:
						data = []byte{1}
					case kind == "nested" && k == 6:
						k |= unix.NLA_F_NESTED
					}
					out = append(out, intrusionNftAttr(k, data)...)
				}
				if kind == "owner" {
					out = append(out, intrusionNftAttr(7, intrusionStartupU32(200))...)
				}
				if kind == "unknown-field" {
					out = append(out, intrusionNftAttr(8, nil)...)
				}
				if kind == "duplicate-field" {
					out = append(out, intrusionNftAttr(1, intrusionStartupZ(p.Table))...)
				}
				b = intrusionNftMessage(10<<8, 0, 100, 200, 1, 8, out)
			}
			if _, e := intrusionStartupProtectionTableDecode(b, p, intent, 8, 100, 200); e == nil {
				t.Fatal("unknown raw table accepted")
			}
		})
	}
	many := make([]intrusionCurrentTicket, 512)
	for n := range many {
		many[n] = intrusionCurrentTicket{IP: fmt.Sprintf("192.0.%d.%d", n/256, n%256), Object: uint64(n + 1), Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}
	}
	large := intrusionStartupProtectionFixture(t, many)
	b, requests, e := intrusionNftStartupProtectionOriginBatch(large, intrusionStartupOriginFixture(t, large), 7, 100, 200)
	if e != nil || len(b) > 1<<20 || len(requests) != 518 {
		t.Fatal("full512 atomic marked scope", len(requests), e)
	}
}

func TestIntrusionStartupOriginDurableRecordsAndScope(t *testing.T) {
	p := intrusionStartupProtectionFixture(t, intrusionStartupProtectionFixtureRows())
	root, e := os.OpenRoot(privateFixtureDir(t))
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	raw, e := prepareIntrusionStartupProtectionIntent(root, p, 7)
	if e != nil {
		t.Fatal(e)
	}
	before, _ := root.Lstat(intrusionStartupProtectionIntentLeaf)
	if _, e = prepareIntrusionStartupProtectionIntent(root, p, 7); e == nil {
		t.Fatal("second prepare overwrote original")
	}
	_, actual, e := readIntrusionStartupProtectionIntent(root, p)
	after, _ := root.Lstat(intrusionStartupProtectionIntentLeaf)
	if e != nil || !bytes.Equal(actual, raw) || !intrusionCleanupRecordSame(before, after) {
		t.Fatal("passive read changed original")
	}
	full, dir, rules := intrusionStartupShapeFixture(t, p)
	rules.Generation = 8
	proof, _, _, e := inspectIntrusionStartupProtectionShape(p, full, dir, rules)
	if e != nil {
		t.Fatal(e)
	}
	if proof.OriginVerified || proof.FullKernelVerified || proof.MutationAuthorized {
		t.Fatal("visible JSON was treated as source or write authority")
	}
	tableRaw := intrusionStartupOriginTableFixture(p, raw, proof.TableHandle)
	s := intrusionStartupProtectionOriginSnapshot{Table: intrusionStartupProtectionTableProof{Format: 1, Table: p.Table, NetNS: p.Spec.NetNS, Present: true, MarkerMatched: true, Handle: proof.TableHandle, Generation: 8, IntentSHA256: core.Hash(string(raw)), RawSHA256: core.Hash(string(tableRaw))}, NativeTable: tableRaw, Shape: intrusionStartupProtectionShapeSnapshot{Proof: proof, Full: full, Directory: dir, NativeRules: []byte("raw-fixture-not-native-evidence")}}
	if e = validateIntrusionStartupProtectionOriginSnapshot(p, raw, s); e != nil {
		t.Fatal("complete constructed binding", e)
	}
	for _, kind := range []string{"namespace", "generation", "table-raw", "rule-raw", "visible-table", "shape-hash"} {
		t.Run("snapshot-"+kind, func(t *testing.T) {
			x := s
			switch kind {
			case "namespace":
				x.Table.NetNS++
			case "generation":
				x.Table.Generation++
			case "table-raw":
				x.NativeTable = append(bytes.Clone(x.NativeTable), 0)
			case "rule-raw":
				x.Shape.NativeRules = []byte("other")
			case "visible-table":
				x.Shape.Full = bytes.Replace(full, []byte(`"accept"`), []byte(`"drop"`), 1)
			case "shape-hash":
				x.Shape.Proof.TargetShapeSHA256 = core.Hash("other")
			}
			if e := validateIntrusionStartupProtectionOriginSnapshot(p, raw, x); e == nil {
				t.Fatal("incomplete snapshot accepted")
			}
		})
	}
	if ok, e := verifyIntrusionStartupProtectionOriginReceipt(root, p, raw, s); e != nil || ok {
		t.Fatal("missing receipt inferred commit", e)
	}
	if e = recordIntrusionStartupProtectionOrigin(root, p, raw, 8, s); e != nil {
		t.Fatal(e)
	}
	receipt, _ := os.ReadFile(filepath.Join(root.Name(), intrusionStartupProtectionOriginLeaf))
	pin, _ := root.Lstat(intrusionStartupProtectionOriginLeaf)
	for n := 0; n < 2; n++ {
		ok, e := verifyIntrusionStartupProtectionOriginReceipt(root, p, raw, s)
		now, _ := root.Lstat(intrusionStartupProtectionOriginLeaf)
		again, _ := os.ReadFile(filepath.Join(root.Name(), intrusionStartupProtectionOriginLeaf))
		if e != nil || !ok || !intrusionCleanupRecordSame(pin, now) || !bytes.Equal(receipt, again) {
			t.Fatal("observation refreshed original", e)
		}
	}
	if e = recordIntrusionStartupProtectionOrigin(root, p, raw, 8, s); e == nil {
		t.Fatal("receipt rewritten")
	}
	s.Table.Handle++
	if ok, e := verifyIntrusionStartupProtectionOriginReceipt(root, p, raw, s); e == nil || ok {
		t.Fatal("new same-name handle adopted")
	}
	for _, kind := range []string{"partial", "link", "fifo", "public-mode"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			r, e := os.OpenRoot(base)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			path := filepath.Join(base, intrusionStartupProtectionIntentLeaf)
			if kind == "link" {
				e = os.Symlink("/dev/null", path)
			} else if kind == "fifo" {
				e = unix.Mkfifo(path, 0600)
			} else {
				e = os.WriteFile(path, []byte("{"), 0600)
				if kind == "public-mode" {
					e = os.Chmod(path, 0644)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			st, _ := r.Lstat(intrusionStartupProtectionIntentLeaf)
			if _, _, e = readIntrusionStartupProtectionIntent(r, p); e == nil {
				t.Fatal("unsafe/partial origin accepted")
			}
			if _, e = prepareIntrusionStartupProtectionIntent(r, p, 7); e == nil {
				t.Fatal("unsafe/partial original replaced")
			}
			now, _ := r.Lstat(intrusionStartupProtectionIntentLeaf)
			if !intrusionCleanupRecordSame(st, now) {
				t.Fatal("original changed")
			}
		})
	}
	if !reflect.DeepEqual(p.Ports, []int{2882}) {
		t.Fatal("source model changed")
	}
}
