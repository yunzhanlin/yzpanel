//go:build linux

package executor

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRemotePinnedHostKeyOnMultiKeyServer(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	makeKey := func() ssh.Signer {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	pinned := makeKey()
	for _, tc := range []struct {
		name   string
		server ssh.Signer
		ok     bool
	}{
		{"pinned second", pinned, true}, {"same type different key", makeKey(), false}, {"pinned type missing", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			config := &ssh.ServerConfig{NoClientAuth: true}
			config.AddHostKey(primary)
			if tc.server != nil {
				config.AddHostKey(tc.server)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				server, _, _, err := ssh.NewServerConn(c, config)
				if err == nil {
					server.Close()
				}
			}()
			c, err := ssh.Dial("tcp", l.Addr().String(), remoteSSHConfig("test", ssh.Password("fixture"), pinned.PublicKey()))
			if c != nil {
				c.Close()
			}
			l.Close()
			<-done
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected negotiation result: %v", err)
			}
		})
	}
}
