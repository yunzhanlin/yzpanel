//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func recoveryCertificateFixture(t *testing.T) (string, recoveryCertificatePlan) {
	t.Helper()
	base, _ := backupRecoveryDirectory(t)
	m := executorCertificate(t)
	c, err := core.ParseCertificate(m.CertificatePEM, m.PrivateKeyPEM, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.ID = m.ID
	c.CreatedAt = core.Now()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return base, recoveryCertificatePlan{m.ID: map[string][]byte{"chain.pem": []byte(m.CertificatePEM), "key.pem": []byte(m.PrivateKeyPEM), "manifest.json": raw}}
}

func TestRecoveryCertificatesPublicationAndOrdinaryReaderReplay(t *testing.T) {
	base, plan := recoveryCertificateFixture(t)
	n, err := publishRecoveryCertificates(context.Background(), base, plan)
	if err != nil || n != 3 {
		t.Fatal("publish", n, err)
	}
	files := map[string]os.FileInfo{}
	for id, items := range plan {
		cert, err := (certificateFS{root: base}).load(id)
		if err != nil || cert.ID != id {
			t.Fatal("ordinary certificate reader", err)
		}
		for name, want := range items {
			p := filepath.Join(base, id, name)
			b, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(b, want) {
				t.Fatal("material changed")
			}
			files[p], err = os.Stat(p)
			if err != nil || files[p].Mode().Perm() != 0600 {
				t.Fatal("not private")
			}
		}
		if err = os.Chmod(filepath.Join(base, id, "chain.pem"), 0644); err != nil {
			t.Fatal(err)
		} // a valid chain installed by the existing TLS stage
	}
	if n, err = publishRecoveryCertificates(context.Background(), base, plan); err != nil || n != 3 {
		t.Fatal("replay", err)
	}
	for p, before := range files {
		after, err := os.Stat(p)
		if err != nil || !os.SameFile(before, after) {
			t.Fatal("replay changed inode")
		}
	}
}

func TestRecoveryCertificatesRefuseForeignFilesBeforeAnyPublication(t *testing.T) {
	for _, kind := range []string{"content", "symlink", "hardlink", "mode", "unknown", "incomplete_plan"} {
		t.Run(kind, func(t *testing.T) {
			base, plan := recoveryCertificateFixture(t)
			var id string
			for v := range plan {
				id = v
			}
			dir := filepath.Join(base, id)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "key.pem")
			var err error
			switch kind {
			case "content":
				err = os.WriteFile(file, []byte("foreign secret"), 0600)
			case "symlink":
				err = os.Symlink("outside", file)
			case "hardlink":
				err = os.WriteFile(file, plan[id]["key.pem"], 0600)
				if err == nil {
					err = os.Link(file, filepath.Join(base, "linked"))
				}
			case "mode":
				err = os.WriteFile(file, plan[id]["key.pem"], 0644)
				if err == nil {
					err = os.Chmod(file, 0644)
				}
			case "unknown":
				err = os.WriteFile(filepath.Join(dir, "foreign.json"), []byte("keep"), 0600)
			case "incomplete_plan":
				delete(plan[id], "key.pem")
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = publishRecoveryCertificates(context.Background(), base, plan); err == nil {
				t.Fatal("foreign destination accepted")
			}
			if _, err = os.Lstat(filepath.Join(dir, "chain.pem")); !os.IsNotExist(err) {
				t.Fatal("published before full preflight")
			}
		})
	}
}

func TestRecoveryCertificatesResumeOnlyCompleteAuthenticatedFiles(t *testing.T) {
	base, plan := recoveryCertificateFixture(t)
	var id string
	for v := range plan {
		id = v
	}
	dir := filepath.Join(base, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "chain.pem")
	if err := os.WriteFile(file, plan[id]["chain.pem"], 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(file)
	if n, err := publishRecoveryCertificates(context.Background(), base, plan); err != nil || n != 3 {
		t.Fatal("resume failed", err)
	}
	after, _ := os.Stat(file)
	if !os.SameFile(before, after) {
		t.Fatal("complete file replaced")
	}
}
