package executor

import "testing"

func TestWAFVersionCapabilitiesRejectUnknownFutureAndAcceptRetentionPatch(t *testing.T) {
	for _, test := range []struct {
		version                 string
		rotation, retention, cc bool
	}{
		{"2.0.1", false, false, false}, {"2.3.0", false, false, true},
		{"2.4.0", true, false, true}, {"2.5.0", true, true, true}, {"2.5.1", true, true, true},
		{"2.5.2", true, true, true}, {"2.5.3", false, false, false}, {"2.6.0", true, true, true}, {"2.6.1", true, true, true}, {"2.6.2", true, true, true}, {"2.6.3", false, false, false}, {"3.0.0", false, false, false}, {"", false, false, false},
	} {
		if wafBodyRotationVersion(test.version) != test.rotation || wafRetentionVersion(test.version) != test.retention || wafCCObservationVersion(test.version) != test.cc {
			t.Fatal("incorrect version capability", test.version)
		}
		if wafBoundHealthVersion(test.version) != (test.version == "2.5.2" || test.version == "2.6.0" || test.version == "2.6.1" || test.version == "2.6.2") {
			t.Fatal("unknown health exemption capability", test.version)
		}
	}
	for _, version := range []string{"2.5.1", "2.5.2", "2.6.0", "2.6.1", "2.6.2"} {
		if !wafNativeRecoveryVersion(version) {
			t.Fatal("authenticated historical recovery lost", version)
		}
	}
	for _, version := range []string{"2.5.3", "2.6.0-dev", "2.6.3"} {
		if wafNativeRecoveryVersion(version) {
			t.Fatal("unreviewed authenticated recovery format accepted", version)
		}
	}
}
