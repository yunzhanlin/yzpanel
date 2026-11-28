package core

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"
)

func TestSnapshotCertificateMaterialAuthIdentityAndReadOnly(t *testing.T) {
	s := testStore(t)
	key, err := s.accountKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.encryptionKey = key
	now := time.Now()
	leaf, private, ca := certificateFixture(t, []string{"snapshot.localhost"}, now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageServerAuth)
	cert, err := s.SaveCertificate("snapshot", leaf+ca, private, "snapshot", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	m, err := SnapshotCertificateMaterial(s.DB, key, cert.ID)
	if err != nil || m.PrivateKeyPEM != private || m.ID != cert.ID {
		t.Fatal("snapshot material", err)
	}
	for _, kind := range []string{"wrong_key", "short_key", "wrong_id", "invalid_id"} {
		t.Run(kind, func(t *testing.T) {
			k, id := key, cert.ID
			switch kind {
			case "wrong_key":
				k = bytes.Repeat([]byte{7}, 32)
			case "short_key":
				k = key[:16]
			case "wrong_id":
				id = ID()
			case "invalid_id":
				id = "../key"
			}
			if _, e := SnapshotCertificateMaterial(s.DB, k, id); e == nil {
				t.Fatal("invalid snapshot identity accepted")
			}
		})
	}
}
