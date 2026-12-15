package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
