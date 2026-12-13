package core

import "testing"

func TestNetworkPolicyValidation(t *testing.T) {
	for _, s := range []string{"*", "1", "80,443,5000-6000", "65535"} {
		if !validBlockPorts(s) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"0", "1-0", "65536", "-4", "01", "80,80", "90-95,94", "22;", "1,", "80-90-100", "1\n"} {
		if validBlockPorts(s) {
			t.Fatal(s)
		}
	}
	f := PortMapping{Port: 8000, Destination: 8080, Protocol: "tcp", Source: "192.0.2.0/24", Enabled: true}
	p := NetworkPolicy{Forwards: []PortMapping{f}}
	if p.Validate() != nil {
		t.Fatal("valid rule")
	}
	for _, target := range []string{"127.0.0.1", "169.254.169.254", "::1", "1.2.3.4", "10.0.0.1;"} {
		p.Forwards[0].Target = target
		if p.Validate() == nil {
			t.Fatal(target)
		}
	}
	p.Forwards = []PortMapping{f, f}
	if p.Validate() == nil {
		t.Fatal("duplicate")
	}
	p.Forwards[1].Enabled = false
	if p.Validate() != nil {
		t.Fatal("disabled")
	}
}
