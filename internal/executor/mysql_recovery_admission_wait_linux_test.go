//go:build linux

package executor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type recoveryAdmissionWriterInput struct {
	Action, Base, Stage string
	Request             mysqlRehearsalRequest
}

func recoveryAdmissionWriterChild(t *testing.T, action string) bool {
	t.Helper()
	path := os.Getenv("PANEL_SOURCE_ADMISSION_WRITER_INPUT")
	if path == "" {
		return false
	}
	var in recoveryAdmissionWriterInput
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &in) != nil || in.Action != action {
		t.Fatal("private writer input invalid", err)
	}
	if f, err := lockMySQLRehearsalAdmission(in.Base, true); !errors.Is(err, errMySQLRehearsalAdmissionBusy) {
		if f != nil {
			f.Close()
		}
		t.Fatal("original reader was not independently observed", err)
	}
	fmt.Fprintln(os.Stdout, "WAITING_ORIGINAL_WRITER")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if action == "stop" {
		if err = stopMySQLRehearsalAt(ctx, in.Base, in.Request); err != nil {
			t.Fatal("original stop failed on a brief reader", err)
		}
	} else {
		status, err := StartMySQLRehearsalCleanup(ctx, in.Stage, false)
		if err != nil || !status.Committed {
			t.Fatal("completed cleanup observation failed on a brief reader", status, err)
		}
	}
	return true
}

func runRecoveryAdmissionWriter(t *testing.T, in recoveryAdmissionWriterInput) {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateFixtureDir(t), "writer.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := lockMySQLRehearsalAdmission(in.Base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), "PANEL_SOURCE_ADMISSION_WRITER_INPUT="+path)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	if line, err := bufio.NewReader(pipe).ReadString('\n'); err != nil || line != "WAITING_ORIGINAL_WRITER\n" {
		t.Fatal("child did not reach real writer contention", line, err)
	}
	select {
	case err := <-finished:
		t.Fatal("writer ended while original reader still owns admission", err)
	case <-time.After(150 * time.Millisecond):
	}
	reader.Close()
	if err = <-finished; err != nil {
		t.Fatal("same original writer did not continue after release", err)
	}
}

func TestMySQLRehearsalStopAdmissionWait(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux stop required")
	}
	if recoveryAdmissionWriterChild(t, "stop") {
		return
	}
	base, fs, in, plan, dir := rehearsalCleanupFixture(t)
	before, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	runRecoveryAdmissionWriter(t, recoveryAdmissionWriterInput{Action: "stop", Base: base, Request: in})
	after, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil || string(before) != string(after) {
		t.Fatal("already stopped record changed", err)
	}
	if _, err = os.Stat(filepath.Join(fs.private, plan.Name, "data/b.txt")); err != nil {
		t.Fatal("stop removed private state instead of only observing it", err)
	}
}

func completedCleanupAdmissionFixture(t *testing.T) (string, string, []byte, []byte) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux cleanup observation required")
	}
	stage := os.Getenv("PANEL_SOURCE_COMPLETED_CLEANUP_ATTEMPT")
	if stage == "" {
		t.Skip("explicit already-completed owned cleanup attempt required")
	}
	status, err := InspectMySQLRehearsalCleanup(t.Context(), stage)
	if err != nil || !status.Committed {
		t.Fatal("original cleanup must already be complete", status, err)
	}
	dir := filepath.Join(mysqlRehearsals, stage)
	record, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	controller, err := os.ReadFile(filepath.Join(dir, "cleanup-worker.json"))
	if err != nil {
		t.Fatal(err)
	}
	return stage, dir, record, controller
}

func requireCompletedCleanupUnchanged(t *testing.T, dir string, record, controller []byte) {
	t.Helper()
	for name, want := range map[string][]byte{"record.json": record, "cleanup-worker.json": controller} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != string(want) {
			t.Fatal("observing original completed attempt changed history", name, err)
		}
	}
}

func TestMySQLCleanupCompletedDispatchAdmissionWait(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux cleanup observation required")
	}
	if recoveryAdmissionWriterChild(t, "dispatch") {
		return
	}
	stage, dir, record, controller := completedCleanupAdmissionFixture(t)
	runRecoveryAdmissionWriter(t, recoveryAdmissionWriterInput{Action: "dispatch", Base: mysqlRehearsals, Stage: stage})
	requireCompletedCleanupUnchanged(t, dir, record, controller)
}

func TestMySQLCleanupDispatchAdmissionDeadline(t *testing.T) {
	stage, dir, record, controller := completedCleanupAdmissionFixture(t)
	reader, err := lockMySQLRehearsalAdmission(mysqlRehearsals, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err = StartMySQLRehearsalCleanup(ctx, stage, false)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errMySQLRehearsalAdmissionBusy) {
		t.Fatal("held reader did not honor the real dispatch deadline", err)
	}
	requireCompletedCleanupUnchanged(t, dir, record, controller)
}
