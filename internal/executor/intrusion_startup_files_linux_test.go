//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Constructed private filesystem component fixture. Its packet/manager model
// is NOT current native authority or a normal GuardStore positive proof.
func intrusionStartupFilesFixture(t *testing.T) (*intrusionStartupFileControl, *Service, intrusionBackendGuard, []byte) {
	return intrusionStartupFilesFixtureWithProtection(t, false)
}

func intrusionStartupFilesFixtureWithProtection(t *testing.T, protected bool) (*intrusionStartupFileControl, *Service, intrusionBackendGuard, []byte) {
	return intrusionStartupFilesFixtureWithFormat(t, protected, 1)
}

func intrusionStartupFilesFixtureWithFormat(t *testing.T, protected bool, format int, metadata ...int) (*intrusionStartupFileControl, *Service, intrusionBackendGuard, []byte) {
	t.Helper()
	if len(metadata) > 1 || len(metadata) == 1 && (format != 4 || metadata[0] != 1) {
		t.Fatal("private fixture only supports the explicit format4 metadata1 profile")
	}
	s, lock, g, v := intrusionStartupFixture(t)
	for _, name := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		if err := os.MkdirAll(s.systemPath("/"+filepath.Dir(name)), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := os.MkdirAll(s.systemPath("/"+intrusionStartupTrash(name)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	image, err := s.readIntrusionStartupImage()
	if err != nil {
		t.Fatal(err)
	}
	v.Before = image
	v, err = intrusionStartupDerive(g, v)
	if err != nil {
		t.Fatal(err)
	}
	g.Startup = &v
	g, err = intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	if protected {
		g = intrusionStartupProtectedFixtureGuard(t, g)
	}
	if format != 1 {
		v.Format, v.HandoffRoot = format, s.Config.SecurityDir
		if len(metadata) == 1 {
			v.TicketMetadata = metadata[0]
		}
		v, err = intrusionStartupDerive(g, v)
		if err != nil {
			t.Fatal(err)
		}
		g.Startup = &v
		g, err = intrusionBackendGuardDerive(g)
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := intrusionBackendGuardEncode(g)
	root, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	err = intrusionBackendExclusiveWrite(root, intrusionPendingName, raw)
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.openIntrusionStartupFileControl(lock, g, raw, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.boundary = func(context.Context) error {
		if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
			return err
		}
		_, err := c.projection()
		return err
	}
	return c, s, g, raw
}

func TestIntrusionStartupFilesPublishAndExplicitRetraction(t *testing.T) {
	c, s, g, raw := intrusionStartupFilesFixture(t)
	ctx := context.Background()
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := c.Publish(ctx, name); err != nil {
			t.Fatal(name, err)
		}
		path, after, _ := intrusionStartupFileTarget(g, name)
		body, err := os.ReadFile(s.systemPath("/" + path))
		if err != nil || !bytes.Equal(body, after.Data) {
			t.Fatal("actual published file", err)
		}
	}
	if err := c.Publish(ctx, "launcher"); err == nil {
		t.Fatal("replayed original file")
	}
	reopened, err := s.openIntrusionStartupFileControl(c.lock, g, raw, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.boundary = c.boundary
	if err = reopened.Publish(ctx, "service-dropin"); err == nil {
		t.Fatal("new invocation obtained old write permission")
	}
	if err = c.Retract(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		if _, err = os.Lstat(s.systemPath("/" + name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("file not retracted", err)
		}
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if err = reopened.Retract(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("historical retraction wrote again")
	}
	if s.intrusionStartupFilesRequireClosed() == nil {
		t.Fatal("file retraction masqueraded as service closure")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	f, err := intrusionBackendReadGuard(root, intrusionPendingName)
	root.Close()
	if err != nil || !bytes.Equal(f.data, raw) {
		t.Fatal("file recovery changed/closed original guard", err)
	}
}

func TestIntrusionStartupFilesMissingReceiptTargetStopsJointPublication(t *testing.T) {
	c, s, _, _ := intrusionStartupFilesFixture(t)
	ctx := context.Background()
	if err := c.Publish(ctx, "launcher"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.systemPath("/" + intrusionStartupLauncher)); err != nil {
		t.Fatal(err)
	}
	c.boundary = func(context.Context) error {
		_, err := c.projectionForPublication()
		return err
	}
	if err := c.Publish(ctx, "service-dropin"); err == nil {
		t.Fatal("published drop-in after its receipted launcher disappeared")
	}
	if _, err := c.root.Lstat("service-dropin.intent.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created a new dispatch intent despite the missing launcher", err)
	}
	if _, err := c.projection(); err != nil {
		t.Fatal("missing owned target must remain observable in recovery", err)
	}
}

func TestIntrusionStartupProtectedPlanCacheStillRejectsChangedEvidence(t *testing.T) {
	_, _, g, _ := intrusionStartupFixture(t)
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan.Observation.Settings["findtime"] = -1
	again, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil || again.Observation.Settings["findtime"] == -1 {
		t.Fatal("a returned mutable map changed the next decode", err)
	}
	if _, err := intrusionBackendPlanDecode(g.Preparation, strings.Repeat("0", 32)); err == nil {
		t.Fatal("cache admitted a different task")
	}
	changed := append(bytes.Clone(g.Preparation), '\n')
	if _, err := intrusionBackendPlanDecode(changed, g.ID); err == nil {
		t.Fatal("cache admitted a noncanonical original plan")
	}
}

func TestIntrusionStartupFilesAnonymousIntentAndLostPublicationReply(t *testing.T) {
	for _, cut := range []int{2, 3} {
		t.Run(map[int]string{2: "before-link", 3: "after-link-before-receipt"}[cut], func(t *testing.T) {
			c, s, g, _ := intrusionStartupFilesFixture(t)
			base := c.boundary
			calls := 0
			c.boundary = func(ctx context.Context) error {
				if err := base(ctx); err != nil {
					return err
				}
				calls++
				if calls == cut {
					return errors.New("explicit private component cut")
				}
				return nil
			}
			if err := c.Publish(context.Background(), "launcher"); err == nil {
				t.Fatal("cut not reached")
			}
			c.boundary = base
			data, _, err := c.records()
			if err != nil || len(data["launcher.intent.json"]) == 0 || len(data["launcher.receipt.json"]) != 0 {
				t.Fatal("original unknown intent lost", err)
			}
			_, err = os.Lstat(s.systemPath("/" + intrusionStartupLauncher))
			if (err == nil) != (cut == 3) {
				t.Fatal("wrong actual link boundary", err)
			}
			if err = c.Publish(context.Background(), "launcher"); err == nil {
				t.Fatal("ambiguous original file was replayed")
			}
			if err = c.Retract(context.Background()); err != nil {
				t.Fatal("explicit retraction", err)
			}
			if _, err = os.Lstat(s.systemPath("/" + intrusionStartupLauncher)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("known owned file remains", err)
			}
			_, after, _ := intrusionStartupFileTarget(g, "launcher")
			var claim intrusionStartupFileClaim
			_ = json.Unmarshal(data["launcher.intent.json"], &claim)
			if claim.Inode.SHA256 != hardeningJournalDigest(after.Data) {
				t.Fatal("not actual original source")
			}
		})
	}
}

func TestIntrusionStartupFilesRefusesForeignChangesWithoutRepair(t *testing.T) {
	for _, kind := range []string{"same-byte-new-inode", "changed-body", "foreign-second-dropin", "partial-intent", "unknown-control", "fifo-receipt", "missing-spec"} {
		t.Run(kind, func(t *testing.T) {
			c, s, g, _ := intrusionStartupFilesFixture(t)
			ctx := context.Background()
			if err := c.Publish(ctx, "launcher"); err != nil {
				t.Fatal(err)
			}
			path := s.systemPath("/" + intrusionStartupLauncher)
			switch kind {
			case "same-byte-new-inode":
				hold, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer hold.Close()
				body, _ := os.ReadFile(path)
				if err = os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-body":
				if err := os.WriteFile(path, []byte("administrator edit\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign-second-dropin":
				if err := c.Publish(ctx, "service-dropin"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(s.systemPath("/etc/systemd/system/fail2ban.service.d/99-admin.conf"), []byte("[Service]\n"), 0644); err != nil {
					t.Fatal(err)
				}
			case "partial-intent":
				if err := os.WriteFile(filepath.Join(c.root.Name(), "launcher.intent.json"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown-control":
				if err := os.WriteFile(filepath.Join(c.root.Name(), "unknown"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "fifo-receipt":
				if err := os.Remove(filepath.Join(c.root.Name(), "launcher.receipt.json")); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(filepath.Join(c.root.Name(), "launcher.receipt.json"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-spec":
				if err := os.Remove(filepath.Join(c.root.Name(), "spec.json")); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if err := c.Retract(ctx); err == nil {
				t.Fatal("foreign/unknown state retracted", kind)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("repaired foreign evidence")
			}
			_ = g
		})
	}
}

func TestIntrusionStartupFilesNeedsProvisionedParentsBeforeControl(t *testing.T) {
	s, lock, g, v := intrusionStartupFixture(t)
	g.Startup = &v
	g, err := intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := intrusionBackendGuardEncode(g)
	root, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	err = intrusionBackendExclusiveWrite(root, intrusionPendingName, raw)
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if _, err = s.openIntrusionStartupFileControl(lock, g, raw, true); err == nil {
		t.Fatal("unprovisioned directory adopted")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("made unrecorded target directory")
	}
}

func TestIntrusionStartupFilesReplacementAfterCheckIsPreservedInQuarantine(t *testing.T) {
	c, s, _, _ := intrusionStartupFilesFixture(t)
	ctx := context.Background()
	if err := c.Publish(ctx, "launcher"); err != nil {
		t.Fatal(err)
	}
	base := c.boundary
	calls := 0
	target := s.systemPath("/" + intrusionStartupLauncher)
	hold, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	c.boundary = func(ctx context.Context) error {
		if err := base(ctx); err != nil {
			return err
		}
		calls++
		if calls == 4 {
			if err := os.Remove(target); err != nil {
				return err
			}
			return os.WriteFile(target, []byte("administrator replacement during check/rename\n"), 0600)
		}
		return nil
	}
	if err = c.Retract(ctx); err == nil || !strings.Contains(err.Error(), "内容未删除") {
		t.Fatal("replacement was not preserved", err, calls)
	}
	path := s.systemPath("/" + intrusionStartupTrash("launcher") + "/" + c.trashLeaf("launcher"))
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "administrator replacement during check/rename\n" {
		t.Fatal("administrator bytes lost", err)
	}
	data, _, err := c.records()
	if err != nil || len(data["rollback.receipt.json"]) != 0 {
		t.Fatal("false completed retraction", err)
	}
}

const intrusionStartupM521QA = "/var/lib/panel-m511-qa/m521-files-v1"

func intrusionStartupM521Source(t *testing.T) {
	t.Helper()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	host, he := os.Hostname()
	if err != nil || he != nil || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || host != "lima-panel-managed-m511-debian12" || os.Getenv("PANEL_OWNED_M521_FILES") != "private-startup-file-death-retraction" {
		t.Fatal("wrong fixed source")
	}
}
func intrusionStartupM521Save(t *testing.T, leaf string, v any) {
	t.Helper()
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(intrusionStartupM521QA, leaf), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(append(body, '\n'))
	ce := f.Close()
	if err != nil || ce != nil {
		t.Fatal(err, ce)
	}
}

func TestOwnedM521StartupFileProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M521_ROLE") != "producer" {
		t.Skip("fixed separate private producer only")
	}
	intrusionStartupM521Source(t)
	c, s, g, raw := intrusionStartupFilesFixture(t)
	if !strings.HasPrefix(s.Config.SystemRoot, intrusionStartupM521QA+"/trusted-tmp/") {
		t.Fatal("private fixture outside original QA")
	}
	intrusionStartupM521Save(t, "prepared.json", map[string]any{"root": s.Config.SystemRoot, "security": s.Config.SecurityDir, "guard_sha256": hardeningJournalDigest(raw), "ID": g.ID, "Attempt": g.Attempt, "scope": "constructed private filesystem model, not native kernel/manager or normal GuardStore/API"})
	end := time.Now().Add(10 * time.Second)
	for {
		if body, err := os.ReadFile(filepath.Join(intrusionStartupM521QA, "armed.json")); err == nil && len(body) > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("original independent timer not armed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := c.Publish(context.Background(), "launcher"); err != nil {
		t.Fatal(err)
	}
	base := c.boundary
	c.boundary = func(ctx context.Context) error {
		if err := base(ctx); err != nil {
			return err
		}
		data, _, err := c.records()
		if err != nil {
			return err
		}
		if len(data["service-dropin.intent.json"]) > 0 {
			intrusionStartupM521Save(t, "cut-ready.json", map[string]any{"actual_launcher_published": true, "dropin_claim_durable_not_linked": true, "original_guard": hardeningJournalDigest(raw), "PID": os.Getpid()})
			for {
				time.Sleep(time.Second)
			}
		}
		return nil
	}
	_ = c.Publish(context.Background(), "service-dropin")
	t.Fatal("private original producer was not externally killed")
}

func TestOwnedM521StartupFileIndependentRetraction(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M521_ROLE") != "recover" {
		t.Skip("fixed original timer receiver only")
	}
	intrusionStartupM521Source(t)
	body, err := os.ReadFile(filepath.Join(intrusionStartupM521QA, "prepared.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Root     string `json:"root"`
		Security string `json:"security"`
		GuardSHA string `json:"guard_sha256"`
	}
	if json.Unmarshal(body, &p) != nil || !strings.HasPrefix(p.Root, intrusionStartupM521QA+"/trusted-tmp/") || filepath.Clean(p.Root) != p.Root || p.Security != filepath.Join(p.Root, "security") {
		t.Fatal("invalid original private root")
	}
	s := New(Config{SystemRoot: p.Root, SecurityDir: p.Security})
	lock, err := s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	g, raw, err := s.intrusionBackendGuardPending()
	if err != nil || hardeningJournalDigest(raw) != p.GuardSHA {
		t.Fatal("original guard changed", err)
	}
	c, err := s.openIntrusionStartupFileControl(lock, g, raw, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.boundary = func(context.Context) error {
		if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
			return err
		}
		_, err := c.projection()
		return err
	}
	before, _, err := c.records()
	if err != nil || len(before["launcher.receipt.json"]) == 0 || len(before["service-dropin.intent.json"]) == 0 || len(before["service-dropin.receipt.json"]) != 0 {
		t.Fatal("required original actual cut not preserved", err)
	}
	if err = c.Retract(context.Background()); err != nil {
		t.Fatal(err)
	}
	after, pins, err := c.records()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Retract(context.Background()); err != nil {
		t.Fatal(err)
	}
	again, pins2, err := c.records()
	if err != nil || !reflect.DeepEqual(after, again) || !reflect.DeepEqual(pins, pins2) {
		t.Fatal("completed recovery replayed", err)
	}
	for _, name := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		if _, err = os.Lstat(s.systemPath("/" + name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("owned target still visible", err)
		}
	}
	_, guardAgain, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(raw, guardAgain) || s.intrusionStartupFilesRequireClosed() == nil {
		t.Fatal("files-only proof closed full guard", err)
	}
	intrusionStartupM521Save(t, "independent-retraction-proof.json", map[string]any{"passed": true, "original_guard_kept": true, "original_intents_and_receipt_kept": true, "files_retracted": true, "second_read_no_mutation": true, "rollback_receipt_SHA256": hardeningJournalDigest(after["rollback.receipt.json"]), "normal_API_or_native_startup_passed": false, "scope": "private filesystem model; actual process death and separate timer, same production file primitives, not stock systemd publication"})
}
