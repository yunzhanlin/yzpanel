package core

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDockerRegistryLifecycle(t *testing.T) {
	s := testStore(t)
	s.encryptionKey = bytes.Repeat([]byte{7}, 32)
	admin := accessUser(t, s, "registry-admin", "admin", nil)
	viewer := accessUser(t, s, "registry-viewer", "viewer", []string{"overview"})
	_, call, login := diskHostHTTPServer(t, s)
	ac, at := login(admin.Username)
	vc, vt := login(viewer.Username)
	const path = "/api/docker/registries"
	body := `{"host":"registry.example.com","username":"qa","password":"temporary-test-value"}`
	if w := call("POST", path+"/add", body, vc, vt); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("POST", path+"/add", body, ac, ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("POST", path+"/add", body, ac, at); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w := call("GET", path, "", ac, "")
	var list struct {
		Registries []dockerRegistry `json:"registries"`
	}
	if json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Registries) != 1 || strings.Contains(w.Body.String(), "temporary-test-value") {
		t.Fatal("invalid list")
	}
	var stored []byte
	if s.DB.QueryRow("SELECT secret FROM docker_registries").Scan(&stored) != nil || bytes.Contains(stored, []byte("temporary-test-value")) {
		t.Fatal("missing encryption")
	}
	row := list.Registries[0]
	if decoded, e := decryptCredential(s.encryptionKey, row.purpose(), stored); e != nil || string(decoded) != "temporary-test-value" {
		t.Fatal("round trip")
	}
	data, _ := json.Marshal(registryInput{dockerRegistry: row, Password: "replacement"})
	if w := call("POST", path+"/edit", string(data), ac, at); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call("POST", path+"/delete", string(data), ac, at); w.Code != 409 {
		t.Fatal(w.Code)
	}
	for _, bad := range []string{"a.com/path", "user@a.com", "127.0.0.1", "a.com:0", "a.com:443?q"} {
		if registryHostValid(bad) {
			t.Fatal(bad)
		}
	}
}

func TestDockerRegistryUpgrade(t *testing.T) {
	s := testStore(t)
	s.encryptionKey = bytes.Repeat([]byte{8}, 32)
	row := dockerRegistry{ID: ID(), Host: "docker.io", Username: "test", Revision: ID()}
	encrypted, e := encryptCredential(s.encryptionKey, row.purpose(), []byte("upgrade"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("DROP TABLE docker_registries;CREATE TABLE docker_registries(id TEXT PRIMARY KEY,host TEXT NOT NULL,username TEXT NOT NULL,revision TEXT NOT NULL,secret BLOB NOT NULL,UNIQUE(host,username))"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("INSERT INTO docker_registries VALUES(?,?,?,?,?)", row.ID, row.Host, row.Username, row.Revision, encrypted); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		if e = s.migrateDockerRegistries(); e != nil {
			t.Fatal(e)
		}
	}
	var name, namespace, note string
	var enc []byte
	if e = s.DB.QueryRow("SELECT name,namespace,note,secret FROM docker_registries WHERE id=?", row.ID).Scan(&name, &namespace, &note, &enc); e != nil || name != row.Host || namespace != "" || note != "" || !bytes.Equal(enc, encrypted) {
		t.Fatal("migration changed identity or secret", e)
	}
}

func TestDockerRegistryTransferRequiresExactReference(t *testing.T) {
	v := RegistryTransfer{Host: "registry.example.com:5000", Repository: "team/test", Tag: "v1", Action: "pull"}
	if !v.Valid() {
		t.Fatal("valid tagged pull rejected")
	}
	v.Action = "push"
	if v.Valid() {
		t.Fatal("missing local identity")
	}
	v.ImageID = "sha256:" + Hash("fixture")
	if !v.Valid() {
		t.Fatal("valid tagged push rejected")
	}
	for _, name := range []string{"../test", "a:latest", "team//test", "/test", "team/test@sha256:bad", "team/test?tag=other"} {
		v.Repository = name
		if v.Valid() {
			t.Fatal("bad repository", name)
		}
	}
}

func TestDockerRegistryClient(t *testing.T) {
	c := registryHTTPClient()
	tr := c.Transport.(*http.Transport)
	if c.Timeout != 18*time.Second || tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || tr.Proxy != nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("registry client limits or destination policy changed")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:443"); err != errWebhookDestinationDenied {
		t.Fatal("unexpected loopback policy", err)
	}
	w := webhookLoopbackAllowlist(nil).httpClient()
	if w.Timeout != 8*time.Second || w.Transport.(*http.Transport).TLSHandshakeTimeout != 3*time.Second {
		t.Fatal("webhook client changed")
	}
}
