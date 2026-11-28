package appcatalog

import "testing"

func TestIntrusionSourceIntegrationDoesNotAdvertiseUnqualifiedNativeFeature(t *testing.T) {
	if panelFeatureAvailable("intrusion-preserving-journal-v2") {
		t.Fatal("source integration prematurely advertised native qualification")
	}
}
