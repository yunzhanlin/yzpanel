//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"

	"golang.org/x/crypto/ssh"
)

func TestFilesSyncReceiverNativeOpenSSH(t *testing.T) {
	if os.Getenv("PANEL_QA_FILES_SYNC_RECEIVER") != "1" {
		t.Skip("owned AMD64 private receiver fixture required")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa857clean-u22amd" || os.Geteuid() != 0 {
		t.Fatal("receiver fixture belongs to exact disposable guest")
	}
	t.Setenv("TMPDIR", "/run")
	base := t.TempDir()
	service := New(Config{StateDir: filepath.Join(base, "state"), SecurityDir: filepath.Join(base, "security"), SystemRoot: "/"})
	if err := moduleWrite(filepath.Join(service.moduleDir("files-sync"), "installed.json"), map[string]any{"id": "files-sync", "version": core.SoftwareImplementationVersion("files-sync")}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	id := core.ID()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	receiver := core.FilesSyncReceiverConfig{ID: id, Name: "QA inbound " + id[:12], Address: "127.0.0.1", Port: port, Source: "127.0.0.1", PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))}
	for _, p := range []string{service.filesSyncReceiverHome(id), service.filesSyncReceiverUnitPath(id), service.filesSyncReceiverAuthorizedKey(receiver)} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("native test fixture path already exists", p)
		}
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		if err := ordinary(service.filesSyncReceiverUnitPath(id), false); err == nil {
			if _, err = RunCommand(ctx, "/usr/bin/systemctl", "disable", "--now", "--", filesSyncReceiverUnit(id)); err != nil {
				t.Error("fixture receiver stop failed", err)
				return
			}
			if err = os.Remove(service.filesSyncReceiverUnitPath(id)); err != nil {
				t.Error(err)
			}
			_, _ = RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload")
		}
		if _, _, err := service.verifyFilesSyncReceiverAccount(receiver, false); err == nil {
			_, err = sftpCommand(ctx, nil, "/usr/sbin/userdel", core.FilesSyncReceiverUsername(id))
			if err != nil {
				t.Error(err)
			}
		}
		if err := os.Remove(service.filesSyncReceiverAuthorizedKey(receiver)); err != nil && !os.IsNotExist(err) {
			t.Error(err)
		}
		if err := os.RemoveAll(service.filesSyncReceiverHome(id)); err != nil {
			t.Error(err)
		}
	})
	mux := http.NewServeMux()
	service.filesSyncReceiverRoutes(mux)
	const path = "/v1/app-modules/files-sync/receivers"
	call := func(method, endpoint string, body any, want int) []byte {
		t.Helper()
		request, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, endpoint, bytes.NewReader(request)).WithContext(t.Context()))
		if w.Code != want {
			t.Fatal(method, endpoint, w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	read := func(method, endpoint string, body any) core.FilesSyncReceiver {
		t.Helper()
		var out core.FilesSyncReceiver
		if err := json.Unmarshal(call(method, endpoint, body, 200), &out); err != nil || out.ID != id {
			t.Fatal("wrong receiver receipt", out, err)
		}
		return out
	}
	prepared := read(http.MethodPost, path, receiver)
	if prepared.Status != "stopped" || prepared.Fingerprint == "" || prepared.Source != "127.0.0.1/32" {
		t.Fatal("configuration preparation did not return a stopped receiver", prepared)
	}
	if got := read(http.MethodPost, path, receiver); got.Revision != prepared.Revision {
		t.Fatal("same preparation did not replay original receiver state")
	}
	enabled := true
	change := core.FilesSyncReceiverChange{ExpectedRevision: prepared.Revision, Enabled: &enabled}
	running := read(http.MethodPut, path+"/"+id, change)
	if running.Status != "running" || running.Fingerprint != prepared.Fingerprint || running.Revision == prepared.Revision ||
		service.filesSyncReceiversUninstallReady(t.Context()) == nil {
		t.Fatal("receiver did not verify its actual listener or uninstallation barrier", running)
	}
	call(http.MethodPut, path+"/"+id, change, 409)
	opts := remoteSyncConfig{ID: "qa-receiver", Target: running.Peer, Revision: 1, Enabled: true, AuthKind: "private-key"}
	opts.SpecSHA = remoteSpecSHA(opts.Target)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	secret := pem.EncodeToMemory(block)
	defer clear(secret)
	opts.Cipher, err = service.sealRemoteAuth(opts, secret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := service.dialRemoteSync(t.Context(), opts)
	if err != nil {
		t.Fatal("existing sender did not connect to the receiver", err)
	}
	defer client.Close()
	if uid, err := remoteRoots(client.client, opts); err != nil || uid == 0 {
		t.Fatal("sender did not verify both private receiver directories", uid, err)
	}
	original := []byte("retained-receiver-file")
	file, err := client.client.Create("/backups/checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(original); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if err = client.client.PosixRename("/backups/checkpoint", "/payload/received.bin"); err != nil {
		t.Fatal("atomic same-filesystem receiver publication failed", err)
	}
	file, err = client.client.Open("/payload/received.bin")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(file)
	file.Close()
	if err != nil || !bytes.Equal(body, original) {
		t.Fatal("native sender could not read received file", err)
	}
	if err := client.client.Mkdir("/payload/nested"); err != nil {
		t.Fatal(err)
	}
	if err := client.client.Symlink("/backups", "/payload/refuse-link"); err != nil {
		t.Fatal(err)
	}
	inventoryURL := path + "/" + id + "/inventory"
	var inventory core.FilesSyncInventory
	if err := json.Unmarshal(call(http.MethodGet, inventoryURL, nil, 200), &inventory); err != nil ||
		inventory.ReceiverID != id || len(inventory.Entries) != 2 || inventory.Skipped != 1 || inventory.Truncated ||
		inventory.Entries[0].Name != "nested" || !inventory.Entries[0].Directory || inventory.Entries[1].Name != "received.bin" ||
		inventory.Entries[1].Directory || inventory.Entries[1].Bytes != int64(len(original)) {
		t.Fatalf("real intake inventory did not match received files: %+v %v", inventory, err)
	}
	if err := json.Unmarshal(call(http.MethodGet, inventoryURL+"?path=nested", nil, 200), &inventory); err != nil ||
		inventory.Path != "nested" || len(inventory.Entries) != 0 {
		t.Fatalf("nested receiver directory did not open: %+v %v", inventory, err)
	}
	call(http.MethodGet, inventoryURL+"?path=refuse-link", nil, 409)
	call(http.MethodGet, inventoryURL+"?path=../backups", nil, 400)
	enabled = false
	stopped := read(http.MethodPut, path+"/"+id, core.FilesSyncReceiverChange{ExpectedRevision: running.Revision, Enabled: &enabled})
	if stopped.Status != "stopped" || service.filesSyncReceiversUninstallReady(t.Context()) != nil {
		t.Fatal("receiver did not stop or release uninstallation barrier", stopped)
	}
	if data, err := os.ReadFile(filepath.Join(service.filesSyncReceiverHome(id), "payload", "received.bin")); err != nil || !bytes.Equal(data, original) {
		t.Fatal("stopping receiver did not retain original data", err)
	}
	if connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", net.JoinHostPort(running.Peer.Address, stringPort(port))); err == nil {
		connection.Close()
		t.Fatal("receiver still owns a listener after pause")
	}
	if err := json.Unmarshal(call(http.MethodGet, inventoryURL, nil, 200), &inventory); err != nil ||
		len(inventory.Entries) != 2 || inventory.Entries[1].Bytes != int64(len(original)) {
		t.Fatal("original intake inventory not available after pausing", inventory, err)
	}
	t.Log("pinned SFTP transferred a file; intake reported exact size, isolated nested directory, refused links and preserved contents after pause")
}
