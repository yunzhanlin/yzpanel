// Generates private, local-only HTTPS acceptance fixtures; does not contact any CA.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func write(dir, name string, b []byte) {
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	must(e)
	_, e = f.Write(b)
	must(e)
	must(f.Close())
}
func main() {
	if len(os.Args) != 3 {
		panic("usage: tls-fixtures PRIVATE_OUTPUT_DIR comma-separated-domains")
	}
	dir := os.Args[1]
	must(os.Mkdir(dir, 0700))
	hosts := strings.Split(os.Args[2], ",")
	now := time.Now()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	ca := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "Panel Local Acceptance CA"}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(370 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(e)
	ca, e = x509.ParseCertificate(caDER)
	must(e)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	write(dir, "ca.pem", caPEM)
	for i, name := range []string{"first", "replacement", "browser", "expired", "future", "wrong-domain"} {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano() + int64(i) + 1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if name == "expired" {
			leaf.NotBefore = now.Add(-48 * time.Hour)
			leaf.NotAfter = now.Add(-time.Hour)
		}
		if name == "future" {
			leaf.NotBefore = now.Add(time.Hour)
		}
		if name == "wrong-domain" {
			leaf.DNSNames = []string{"wrong.localhost"}
		}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		must(e)
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		must(e)
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...)
		write(dir, name+".pem", chain)
		write(dir, name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	}
	b, e := json.Marshal(map[string]any{"domains": hosts, "generated_at": now})
	must(e)
	write(dir, "metadata.json", b)
}
