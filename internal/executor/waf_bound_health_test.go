package executor

import (
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestWAFHealthExemptionBindsCurrentSiteMethodAndExactRequest(t *testing.T) {
	h, _ := renderWAFPolicy(core.DefaultWAFConfig())
	if strings.Contains(h, `map "$uri" $pw_health`) || !strings.Contains(h, `map "$panel_waf_site:$request_method:$request_uri" $pw_health`) {
		t.Fatal("health exemption is not bound to the current managed site and exact request")
	}
}

func TestWAFLegacyHealthRendererPreservesVerifiedOldBytes(t *testing.T) {
	for _, version := range []string{"2.0.1", "2.1.0", "2.1.1", "2.2.0", "2.3.0", "2.4.0", "2.5.0", "2.5.1"} {
		h, _ := renderWAFPolicyVersion(core.DefaultWAFConfig(), version)
		if !strings.Contains(h, `map "$uri" $pw_health`) || !strings.Contains(h, `~^/__panel_health_[a-f0-9]{32}$`) || strings.Contains(h, `$panel_waf_site:$request_method:$request_uri`) {
			t.Fatalf("historical %s render changed before explicit application upgrade", version)
		}
	}
}
