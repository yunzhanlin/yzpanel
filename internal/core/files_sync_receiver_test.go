package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestFilesSyncReceiverConfigRequiresExactPublicKeyAndSource(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear(private)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	valid := FilesSyncReceiverConfig{
		ID: strings.Repeat("a", 32), Name: "同步接收端", Address: "192.0.2.10", Port: 19300,
		Source: "192.0.2.44", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
	}
	got, err := valid.Normalize()
	if err != nil || got.Source != "192.0.2.44/32" || got.PublicKey != valid.PublicKey {
		t.Fatal("receiver did not canonicalize an exact allowed source", got.Source, err)
	}
	for _, invalid := range []struct {
		address string
		source  string
		key     string
	}{
		{"0.0.0.0", valid.Source, valid.PublicKey},
		{valid.Address, "0.0.0.0/0", valid.PublicKey},
		{valid.Address, "192.0.2.44/24", valid.PublicKey},
		{valid.Address, valid.Source, "restrict " + valid.PublicKey},
		{valid.Address, valid.Source, valid.PublicKey + "\n" + valid.PublicKey},
	} {
		params := valid
		params.Address, params.Source, params.PublicKey = invalid.address, invalid.source, invalid.key
		if _, err := params.Normalize(); err == nil {
			t.Fatal("unsafe listener, source, or key options accepted")
		}
	}
}

func TestFilesSyncInventoryPathRejectsAmbiguousNames(t *testing.T) {
	for raw, expected := range map[string]string{"": "", "path=%E7%AB%99%E7%82%B9%2Fa+b": "站点/a b"} {
		if got, ok := FilesSyncInventoryPath(raw); !ok || got != expected {
			t.Fatalf("inventory path changed: %q, %t", got, ok)
		}
	}
	for _, query := range []string{"path=../backups", "path=/backups", "path=a&path=b", "path=a&scope=backup", "path=%2e", "path=a%2f%2e%2e", "path=.panel-secret", "path=%00"} {
		if _, ok := FilesSyncInventoryPath(query); ok {
			t.Fatalf("unsafe or ambiguous inventory path accepted: %s", query)
		}
	}
}
