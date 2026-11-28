//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestSystemServiceSnapshotActualProducerAcceptance(t *testing.T) {
	id, passFile, tlsID, reportFile := os.Getenv("PANEL_SERVICE_SNAPSHOT_ID"), os.Getenv("PANEL_SERVICE_SNAPSHOT_PASS_FILE"), os.Getenv("PANEL_SERVICE_SNAPSHOT_TLS_INSTANCE"), os.Getenv("PANEL_SERVICE_SNAPSHOT_REPORT")
	if id == "" && passFile == "" && tlsID == "" && reportFile == "" {
		t.Skip("explicit live Root backup producer")
	}
	if os.Geteuid() != 0 || !core.ValidID(id) || !core.ValidID(tlsID) || !filepath.IsAbs(reportFile) {
		t.Fatal("invalid explicit live acceptance identities")
	}
	if _, err := os.Lstat(filepath.Join(systemBackupDir, id+".pbackup")); !os.IsNotExist(err) {
		t.Fatal("live acceptance output already exists; inspect original receipt")
	}
	pass, err := readPrivateSystemRestoreFile(passFile, 258)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var b core.SystemBackup
	if err := core.NewExecutorClient("/run/panel-executor/control.sock").Call(ctx, http.MethodPost, "/v1/system-backups/create", core.SystemBackupCreateRequest{ID: id, Passphrase: string(pass)}, &b); err != nil {
		t.Fatal(err)
	}
	v, err := loadSystemRestoreBundle(filepath.Join(systemBackupDir, id+".pbackup"), passFile)
	if err != nil {
		t.Fatal(err)
	}
	if v.manifest.ServiceState == nil || len(v.manifest.ServiceState.Services) < 11 {
		t.Fatal("actual source intent missing")
	}
	name := "etc/panel/mariadb/" + tlsID + "/" + mariaDBTLSFile
	actual, err := os.ReadFile("/" + name)
	if err != nil || !bytes.Equal(v.files[name], actual) || validateMariaDBTLSIdentity(v.files[name], tlsID, time.Now()) != nil {
		t.Fatal("original TLS identity not included intact")
	}
	found := false
	for _, s := range v.manifest.ServiceState.Services {
		if s.Kind == "mariadb" && s.ResourceID == tlsID && s.Present && s.ActiveState == "active" {
			found = true
		}
	}
	if !found {
		t.Fatal("actual newly configured MariaDB source state missing")
	}
	sum := sha256.Sum256(actual)
	if err = writeJSON(reportFile, map[string]any{"backup": b, "source_service_intent_known": true, "captured_services": len(v.manifest.ServiceState.Services), "source_tls_instance_id": tlsID, "source_tls_sha256": hex.EncodeToString(sum[:]), "source_tls_identity_intact": true, "whole_machine_restored": false}); err != nil {
		t.Fatal(err)
	}
	t.Logf("actual encrypted backup %s: %d captured services; original TLS identity retained; whole restore false", id, len(v.manifest.ServiceState.Services))
}
