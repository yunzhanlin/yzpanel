//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHFirewallModelRefusesUnknownOrForeignState(t *testing.T) {
	v := core.FirewallConfig{Revision: 1, DefaultAction: "accept"}
	objects, err := sshFirewallObjects(v, []int{2222})
	if err != nil {
		t.Fatal(err)
	}
	want, err := expectedSSHFirewall(v, []int{2222})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"nftables": objects})
	actual, err := canonicalSSHFirewall(raw)
	if err != nil || actual != want {
		t.Fatal("own structural model differs", err)
	}
	for _, data := range []string{string(raw) + " {}", `{"nftables":[{"set":{"family":"inet","table":"panel"}}]}`, `{"nftables":[{"table":{"family":"inet","name":"foreign"}}]}`} {
		if _, err := canonicalSSHFirewall([]byte(data)); err == nil {
			t.Fatal("foreign or incomplete state accepted")
		}
	}
	objects = append(objects, sshNFTObject{"rule": map[string]any{"family": "inet", "table": "panel", "chain": "input", "expr": []any{map[string]any{"accept": nil}}, "comment": "independent administrator"}})
	raw, _ = json.Marshal(map[string]any{"nftables": objects})
	actual, err = canonicalSSHFirewall(raw)
	if err != nil || actual == want {
		t.Fatal("extra rule disappeared from identity", err)
	}
	v.Rules = []core.FirewallRule{{ID: core.ID(), Name: "unsafe", Protocol: "tcp;flush ruleset", Source: "0.0.0.0/0", PortFrom: 22, PortTo: 22, Action: "accept", Enabled: true}}
	if _, err := sshFirewallObjects(v, []int{22}); err == nil {
		t.Fatal("unvalidated rule reached renderer")
	}
}

func TestSSHFirewallNativeNamespaceHelper(t *testing.T) {
	if os.Getenv("PANEL_SSH_NFT_NAMESPACE_HELPER") != "1" {
		t.Skip("isolated network namespace subprocess only")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || current == os.Getenv("PANEL_SSH_NFT_PARENT_NAMESPACE") {
		t.Fatal("not isolated from host packet filtering", current, err)
	}
	s := sshPreviewFixture(t)
	configs := []core.FirewallConfig{{Revision: 1, DefaultAction: "accept"}, {Revision: 2, Enabled: true, DefaultAction: "drop"}, {Revision: 3, Enabled: true, DefaultAction: "accept"}}
	configs[1].Rules = []core.FirewallRule{
		{ID: core.ID(), Name: "all-source tcp", Protocol: "tcp", Source: "0.0.0.0/0", PortFrom: 8080, PortTo: 8081, Action: "accept", Enabled: true},
		{ID: core.ID(), Name: "one source", Protocol: "udp", Source: "192.0.2.4/32", PortFrom: 53, PortTo: 53, Action: "drop", Enabled: true},
		{ID: core.ID(), Name: "IPv6 subnet", Protocol: "tcp", Source: "2001:db8::/64", PortFrom: 1000, PortTo: 1010, Action: "accept", Enabled: true},
		{ID: core.ID(), Name: "IPv6 host", Protocol: "udp", Source: "2001:db8::1/128", PortFrom: 443, PortTo: 443, Action: "drop", Enabled: true},
	}
	for i := 0; i < 100; i++ {
		configs[2].Rules = append(configs[2].Rules, core.FirewallRule{ID: core.ID(), Name: fmt.Sprintf("rule-%03d", i), Protocol: "tcp", Source: "192.0.2.0/24", PortFrom: 10000 + i, PortTo: 10000 + i, Action: "drop", Enabled: true})
	}
	for i, cfg := range configs {
		if i > 0 {
			if out, err := RunCommand(context.Background(), "/usr/sbin/nft", "delete", "table", "inet", "panel"); err != nil {
				t.Fatal(err, out)
			}
		}
		text, err := renderFirewall(cfg, "panel", 22, 2222, 2223)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(s.Config.StateDir, "private-firewall.nft")
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := RunCommand(context.Background(), "/usr/sbin/nft", "-f", name); err != nil {
			t.Fatal(err, out)
		}
		actual, active, err := s.readSSHFirewall(context.Background())
		if err != nil || !active {
			t.Fatal("cannot inspect namespace table", err)
		}
		want, err := expectedSSHFirewall(cfg, []int{22, 2222, 2223})
		if err != nil {
			t.Fatal(err)
		}
		if actual != want {
			pos := 0
			for pos < len(actual) && pos < len(want) && actual[pos] == want[pos] {
				pos++
			}
			endA, endB := min(len(actual), pos+350), min(len(want), pos+350)
			t.Fatalf("case%d kernel differs at%d: actual=%s expected=%s", i, pos, actual[pos:endA], want[pos:endB])
		}
	}
	if out, err := RunCommand(context.Background(), "/usr/sbin/nft", "add", "rule", "inet", "panel", "input", "tcp", "dport", "9443", "accept"); err != nil {
		t.Fatal(err, out)
	}
	actual, _, err := s.readSSHFirewall(context.Background())
	want, _ := expectedSSHFirewall(configs[2], []int{22, 2222, 2223})
	if err == nil && actual == want {
		t.Fatal("independent extra kernel rule was ignored", err)
	}
	t.Log("real nft JSON matched disabled, IPv4/IPv6, singleton/range and 100-rule models inside a separate network namespace; foreign rule detected")
}

func TestSSHFirewallNativeIsolatedKernelModels(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_FIREWALL") != "1" {
		t.Skip("explicit isolated Debian kernel acceptance only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native kernel acceptance requires root")
	}
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{})
	before, active, err := s.readSSHFirewall(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/unshare", "--net", "--", executable, "-test.run=^TestSSHFirewallNativeNamespaceHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "PANEL_SSH_NFT_NAMESPACE_HELPER=1", "PANEL_SSH_NFT_PARENT_NAMESPACE="+parent)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal("isolated nft kernel comparison failed", err, string(out))
	}
	after, stillActive, err := s.readSSHFirewall(context.Background())
	if err != nil || active != stillActive || before != after {
		t.Fatal("host firewall changed", err)
	}
	t.Log(strings.TrimSpace(string(out)))
}

func TestSSHFirewallNativeCurrentManagedTableReadOnly(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_FIREWALL") != "1" {
		t.Skip("explicit current Debian panel acceptance only")
	}
	db, err := sql.Open("sqlite", "file:/var/lib/panel/panel.db?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v core.FirewallConfig
	var enabled int
	var rules string
	if err := db.QueryRow("SELECT enabled,default_action,rules_json,revision FROM security_firewall WHERE id=1").Scan(&enabled, &v.DefaultAction, &rules, &v.Revision); err != nil {
		t.Fatal(err)
	}
	v.Enabled = enabled != 0
	if err := json.Unmarshal([]byte(rules), &v.Rules); err != nil {
		t.Fatal(err)
	}
	s := New(Config{})
	out, err := s.sshEffectiveConfiguration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, err := expectedSSHFirewall(v, parseSSHD(out).Ports)
	if err != nil {
		t.Fatal(err)
	}
	actual, active, err := s.readSSHFirewall(context.Background())
	if err != nil || !active || actual != want {
		t.Fatal("actual managed firewall does not match persisted policy", active, err)
	}
	t.Log("current actual panel table matches current Core policy and SSH ports; read only")
}
