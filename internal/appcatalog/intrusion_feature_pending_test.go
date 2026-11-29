package appcatalog

import (
	"runtime"
	"testing"
)

func TestIntrusionCompiledFeatureMatchesSupportedProgrammePlatform(t *testing.T) {
	// Compiled handler availability is separate from actual host acceptance.
	if panelFeatureAvailable("intrusion-preserving-journal-v2") != (runtime.GOOS == "linux") {
		t.Fatal("compiled intrusion handler advertised on the wrong programme platform")
	}
}
