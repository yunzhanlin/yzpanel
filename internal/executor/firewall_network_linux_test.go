package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"strings"
	"testing"
)

func TestNetworkRules(t *testing.T) {
	f := core.PortMapping{Port: 18080, Destination: 18081, Protocol: "tcp", Source: "192.0.2.0/24", Enabled: true}
	n := networkSnapshot{Protected: []int{21555}}
	n.Policy.Forwards = []core.PortMapping{f}
	n.Policy.Blocks = []core.RegionBlock{{Places: []string{"AU"}, Protocol: "both", Ports: "18443,19000-19010", Enabled: true}}
	check := func(name string) {
		t.Helper()
		text, summary, err := networkRender(n)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(summary)
		if !strings.Contains(text, "tcp dport { 22, 19443, 21555 } return") || !strings.Contains(text, "ip saddr @zone0_0") || !strings.Contains(text, "ip6 saddr @zone0_1") {
			t.Fatal("missing protection or region")
		}
		if dir := os.Getenv("PANEL_NETWORK_TEST_DIR"); dir != "" {
			if err = os.WriteFile(dir+"/"+name+".nft", []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = RunCommand(context.Background(), "/usr/sbin/nft", "-c", "-f", dir+"/"+name+".nft"); err != nil {
				t.Fatal(err)
			}
		}
	}
	check("local")
	n.Policy.Forwards[0].Target = "10.44.0.2"
	n.Policy.Forwards[0].Protocol = "udp"
	check("remote")
	n.Policy.Forwards[0] = f
	n.Policy.Forwards[0].Port = 21555
	if _, _, err := networkRender(n); err == nil {
		t.Fatal("protected port accepted")
	}
	n.Policy.Forwards = nil
	n.Policy.Blocks = nil
	if text, _, err := networkRender(n); err != nil || strings.Contains(text, "hook") {
		t.Fatal("empty policy retained hooks")
	}
}
