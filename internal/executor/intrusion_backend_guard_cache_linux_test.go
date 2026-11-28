//go:build linux

package executor

import (
	"bytes"
	"fmt"
	"reflect"
	"sync"
	"testing"
)

func TestIntrusionBackendGuardShapeCacheFreshCopiesAndExactBytes(t *testing.T) {
	_, g, raw, _, _ := intrusionStartupGateFixture(t)
	var cache intrusionBackendGuardShapeCache
	want := bytes.Clone(raw)
	got, err := cache.decode(raw)
	if err != nil || !reflect.DeepEqual(got, g) {
		t.Fatal(err)
	}
	got.Startup.Properties["MainPID"] = "different"
	got.Preparation[0] = '!'
	got.Kernel.NftRuleset[0] = '!'
	raw[0] = '!'
	if !bytes.Equal(cache.last.Load().raw, want) {
		t.Fatal("retained caller backing store")
	}
	again, err := cache.decode(want)
	if err != nil || !reflect.DeepEqual(again, g) {
		t.Fatal("returned object or input changed later result", err)
	}
	if _, err = cache.decode(raw); err == nil {
		t.Fatal("changed bytes reused valid result")
	}
	for _, bad := range [][]byte{nil, {}, append(bytes.Clone(want), ' '), bytes.Replace(want, []byte(`"format": 1`), []byte(`"format": 1, "unknown": true`), 1), bytes.Replace(want, []byte(`"format": 1`), []byte(`"format": 1, "format": 1`), 1), bytes.Replace(want, []byte(`"startup"`), []byte(`"Startup"`), 1)} {
		if _, err := cache.decode(bad); err == nil {
			t.Fatal("unknown/partial/noncanonical bytes accepted")
		}
		if !bytes.Equal(cache.last.Load().raw, want) {
			t.Fatal("failed validation replaced canonical slot")
		}
	}
	if _, err := cache.decode(want); err != nil {
		t.Fatal(err)
	}
}

func TestIntrusionBackendGuardShapeCacheConcurrentDifferentImages(t *testing.T) {
	_, g, first, _, _ := intrusionStartupGateFixture(t)
	g = intrusionStartupProtectedFixtureGuard(t, g)
	second, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	var cache intrusionBackendGuardShapeCache
	var wg sync.WaitGroup
	errors := make(chan error, 8)
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for i := 0; i < 4; i++ {
				raw := first
				if (n+i)%2 == 0 {
					raw = second
				}
				g, e := cache.decode(raw)
				if e != nil {
					errors <- e
					return
				}
				out, e := intrusionBackendGuardEncode(g)
				if e != nil || !bytes.Equal(out, raw) {
					errors <- fmt.Errorf("cross-image decode result")
					return
				}
				if _, e = cache.decode([]byte(`{"format":1}`)); e == nil {
					errors <- fmt.Errorf("invalid concurrent input accepted")
					return
				}
			}
		}(n)
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		t.Error(e)
	}
	image := cache.last.Load()
	if image == nil || (!bytes.Equal(image.raw, first) && !bytes.Equal(image.raw, second)) {
		t.Fatal("single slot not a validated input")
	}
}

func TestIntrusionBackendGuardShapeCacheRejectsSchemaMismatch(t *testing.T) {
	_, _, raw, _, _ := intrusionStartupGateFixture(t)
	var cache intrusionBackendGuardShapeCache
	// A mismatched schema cannot bless malformed bytes even if they exactly
	// match the stored byte image. Only full validation may replace the slot.
	bad := []byte(`{"format":1}`)
	cache.last.Store(&intrusionBackendGuardShape{raw: bytes.Clone(bad), schema: "other-compiled-layout"})
	if _, e := cache.decode(bad); e == nil {
		t.Fatal("foreign schema reused")
	}
	if _, e := cache.decode(raw); e != nil {
		t.Fatal(e)
	}
	if cache.last.Load().schema != intrusionBackendGuardShapeSchema() {
		t.Fatal("validated schema not recorded")
	}
}
