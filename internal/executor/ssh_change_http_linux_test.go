//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSSHMutationHelperAcceptsOnlyFixedOperationAndID(t *testing.T) {
	id := core.ID()
	for _, op := range []string{"apply", "commit", "rollback"} {
		args, err := sshChangeHelperArgs(op, id)
		if err != nil {
			t.Fatal(err)
		}
		wantTail := []string{"--", "/opt/panel/current/bin/panel-executor", "--ssh-change-" + op, id}
		if !reflect.DeepEqual(args[len(args)-4:], wantTail) {
			t.Fatal(args)
		}
		for _, v := range []string{"--unit=panel-ssh-" + op + "-" + id, "--property=ProtectSystem=strict", "--property=ReadWritePaths=/etc/ssh /etc/panel /etc/fail2ban /var/lib/panel-executor /run", "--property=TimeoutStartSec=120s", "--property=NoNewPrivileges=true"} {
			if !slices.Contains(args, v) {
				t.Fatal("missing fixed constraint", v)
			}
		}
	}
	for _, tc := range [][2]string{{"prove", id}, {"recover", id}, {"shell", id}, {"apply", "../../sshd"}, {"commit", "a;id"}, {"rollback", ""}} {
		if _, err := sshChangeHelperArgs(tc[0], tc[1]); err == nil {
			t.Fatal("unrestricted host command accepted", tc)
		}
	}
}

func sshMutationFixture(t *testing.T) (*Service, *sshProtectionModel, core.SSHChangeRequest, *int) {
	t.Helper()
	s, m, revision := sshProtectionFixture(t, true)
	runs := 0
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/sbin/sshd" && slices.Contains(args, "-f") {
			i := slices.Index(args, "-f")
			if i+1 >= len(args) || !strings.HasPrefix(args[i+1], s.Config.StateDir+"/") {
				t.Fatal("candidate parser escaped private fixture")
			}
			return RunCommand(ctx, name, args...)
		}
		return run(ctx, name, args...)
	}
	in := core.SSHChangeRequest{ID: core.ID(), Actor: core.ID(), Settings: previewSettings(), SourceRevision: revision, Firewall: m.fw}
	s.Config.RunWait = func(ctx context.Context, budget time.Duration, name string, args ...string) (string, error) {
		runs++
		if name != "/usr/bin/systemd-run" || budget != 130*time.Second {
			t.Fatal(name, budget)
		}
		op := strings.TrimPrefix(args[len(args)-2], "--ssh-change-")
		want, err := sshChangeHelperArgs(op, in.ID)
		if err != nil || !reflect.DeepEqual(want, args) {
			t.Fatal("helper arguments changed", args)
		}
		switch op {
		case "apply":
			_, err = s.applyPreparedSSHChange(ctx, in.ID)
		case "commit":
			_, err = s.commitSSHChange(ctx, in.ID, in.Actor)
		case "rollback":
			_, err = s.rollbackSSHChange(ctx, in.ID)
		default:
			t.Fatal(op)
		}
		return "", err
	}
	return s, m, in, &runs
}
func TestSSHMutationApplyAndCommitUseBoundReceiptAndNoHTTPProof(t *testing.T) {
	s, m, in, runs := sshMutationFixture(t)
	out, err := s.applySSHConfiguration(context.Background(), in)
	if err != nil || out.Phase != "pending_login" || out.SourceRevision != in.SourceRevision || *runs != 1 {
		t.Fatal(out, err, *runs)
	}
	before := readSSHChangeTest(t, s)
	for range 2 {
		if out, err := s.applySSHConfiguration(context.Background(), in); err != nil || out.ID != in.ID || *runs != 1 {
			t.Fatal("replay started helper", out, err, *runs)
		}
	}
	if after := readSSHChangeTest(t, s); !reflect.DeepEqual(before, after) {
		t.Fatal("replay renewed timer or rewrote original transaction")
	}
	bad := in
	bad.Actor = core.ID()
	if _, err := s.applySSHConfiguration(context.Background(), bad); err == nil || *runs != 1 {
		t.Fatal("owner rebound")
	}
	bad = in
	bad.Settings.Ports = []int{2203}
	if _, err := s.applySSHConfiguration(context.Background(), bad); err == nil || *runs != 1 {
		t.Fatal("target rebound")
	}
	if _, err := s.runSSHChangeHelper(context.Background(), "commit", in.ID, in.Actor); err == nil || *runs != 1 {
		t.Fatal("committed without recorded login proof")
	}
	mux := http.NewServeMux()
	s.sshConfigurationRoutes(mux)
	raw := `{"id":"` + in.ID + `","actor":"` + in.Actor + `","login_proof":{"ready":true}}`
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/security/ssh/commit", strings.NewReader(raw)))
	if w.Code != 400 || *runs != 1 {
		t.Fatal("HTTP proof accepted", w.Code, *runs)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/security/ssh/prove", strings.NewReader(`{}`)))
	if w.Code != 404 {
		t.Fatal("HTTP proof route exposed", w.Code)
	}
	testSSHProof(t, s, in.ID) // Private file fixture only; never a production or HTTP proof.
	if out, err = s.runSSHChangeHelper(context.Background(), "commit", in.ID, in.Actor); err != nil || out.Phase != "committed" || !out.ProofReady || *runs != 2 {
		t.Fatal(out, err, *runs)
	}
	if !reflect.DeepEqual(m.firewallPorts, in.Settings.Ports) || !reflect.DeepEqual(m.jailPorts, in.Settings.Ports) {
		t.Fatal("protection not coordinated", m.firewallPorts, m.jailPorts)
	}
	if _, err := s.applySSHConfiguration(context.Background(), in); err != nil || *runs != 2 {
		t.Fatal("terminal apply replayed", err, *runs)
	}
	if _, err := s.runSSHChangeHelper(context.Background(), "rollback", in.ID, in.Actor); err == nil || *runs != 2 {
		t.Fatal("committed decision reversed")
	}
}
func TestSSHMutationLostHelperReplyAndBareSuccessAreNotAnotherApply(t *testing.T) {
	for _, kind := range []string{"lost-reply", "bare-success"} {
		t.Run(kind, func(t *testing.T) {
			s, _, in, runs := sshMutationFixture(t)
			run := s.Config.RunWait
			s.Config.RunWait = func(ctx context.Context, budget time.Duration, name string, args ...string) (string, error) {
				if kind == "bare-success" {
					*runs++
					return "", nil
				}
				_, err := run(ctx, budget, name, args...)
				if err != nil {
					return "", err
				}
				return "", errors.New("helper reply lost after apply")
			}
			if _, err := s.applySSHConfiguration(context.Background(), in); err == nil {
				t.Fatal("ambiguous result reported as applied")
			}
			receipt, err := s.sshChangeReceiptByID(in.ID)
			if err != nil || receipt.ID != in.ID {
				t.Fatal(receipt, err)
			}
			if kind == "lost-reply" {
				if out, err := s.applySSHConfiguration(context.Background(), in); err != nil || out.Phase != "pending_login" || *runs != 1 {
					t.Fatal("lost reply started new helper", out, err, *runs)
				}
			} else if receipt.Phase != "prepared" {
				t.Fatal(receipt.Phase)
			}
		})
	}
}
func TestSSHMutationReadOnlyLookupIncludesOriginalArchivedReceipt(t *testing.T) {
	s, _, in, _ := sshMutationFixture(t)
	if _, err := s.applySSHConfiguration(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if _, err := s.runSSHChangeHelper(context.Background(), "rollback", in.ID, in.Actor); err != nil {
		t.Fatal(err)
	}
	original := readSSHChangeTest(t, s)
	snapshot, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot))
	if err != nil {
		t.Fatal(err)
	}
	in.SourceRevision = snapshot.Revision()
	next := core.ID()
	if _, err := s.prepareCoordinatedSSHChange(context.Background(), next, in.Actor, in.Settings, in.SourceRevision, in.Firewall); err != nil {
		t.Fatal(err)
	}
	out, err := s.sshChangeReceiptByID(in.ID)
	if err != nil || !reflect.DeepEqual(original, out) {
		t.Fatal("archived intent changed", err)
	}
	before := readSSHChangeTest(t, s)
	mux := http.NewServeMux()
	s.sshConfigurationRoutes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/security/ssh/change/"+in.ID, nil))
	var status core.SSHChangeStatus
	if json.Unmarshal(w.Body.Bytes(), &status) != nil || w.Code != 200 || status.ID != in.ID || status.Phase != "rolled_back" || strings.Contains(w.Body.String(), "request_sha256") || strings.Contains(w.Body.String(), "files") {
		t.Fatal(w.Code, w.Body.String())
	}
	if after := readSSHChangeTest(t, s); !reflect.DeepEqual(before, after) {
		t.Fatal("read changed pending next intent")
	}
}
