//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryCoordinatorAuthenticatesOriginalImportBeforeWork(t *testing.T) {
	s, receipt, password := uploadedRecoveryImportFixture(t)
	if _, err := s.startRecoveryImportStage(receipt.ID, password); err != nil {
		t.Fatal(err)
	}
	stage := awaitImportStage(t, s, receipt.ID)
	if stage.State != "verified" {
		t.Fatal(stage)
	}
	w, err := s.openRecoveryImport(receipt.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if _, release, e := w.authenticateCoordinatorSource(context.Background(), "wrong-original-password"); e == nil {
		release()
		t.Fatal("verified flag bypassed wrong password")
	}
	source, release, err := w.authenticateCoordinatorSource(context.Background(), password)
	if err != nil {
		t.Fatal(err)
	}
	if source.ImportID != receipt.ID || source.CipherSHA256 != receipt.SHA256 || source.SnapshotSHA256 != stage.SnapshotSHA256 || len(source.Files) != stage.StagedFiles {
		release()
		t.Fatal("source binding differs")
	}
	// Auth/source preparation must not allocate an execution journal or apply
	// anything, and must keep the original stage lock until the worker releases.
	if _, e := os.Stat(s.systemPath(recoveryCoordinatorBase)); !os.IsNotExist(e) {
		release()
		t.Fatal("authentication allocated recovery execution material")
	}
	other, err := s.openRecoveryImportLock(receipt.ID, false, false)
	if err != nil {
		release()
		t.Fatal(err)
	}
	if _, unlock, e := other.authenticateCoordinatorSource(context.Background(), password); e == nil {
		unlock()
		other.close()
		release()
		t.Fatal("another worker bypassed original stage lock")
	}
	other.close()
	release()
	j, err := w.read()
	if err != nil {
		t.Fatal(err)
	}
	staged, err := w.readStage(j)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(w.path, "stage-work/staged/control.pbackup")
	if err = os.Rename(p, p+".original"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p + ".original")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, unlock, e := w.authenticateCoordinatorSource(context.Background(), password); e == nil {
		unlock()
		t.Fatal("byte-identical replaced staged inode accepted")
	}
	if staged.Status.State != "verified" {
		t.Fatal("fixture stage changed")
	}
}
