//go:build linux

package executor

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionStartupDefinitionProperties(props map[string]string) string {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out strings.Builder
	for _, k := range keys {
		out.WriteString(k + "=" + props[k] + "\n")
	}
	return out.String()
}

func TestIntrusionStartupDefinitionRejectsUnownedOrChangedProcess(t *testing.T) {
	_, _, _, v := intrusionStartupFixture(t)
	stock := intrusionStartupDefinitionProperties(v.Properties)
	target := strings.Replace(stock, "DropInPaths=\n", "DropInPaths=/"+intrusionStartupDropIn+"\n", 1)
	target = strings.Replace(target, "ExecStart="+v.Properties["ExecStart"], "ExecStart="+
		intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher), 1)
	got, err := intrusionStartupDecodeDefinition(target, v.Properties)
	if err != nil || got.Kind != "owned" || got.Dirty {
		t.Fatal("exact loaded definition", err)
	}
	for name, raw := range map[string]string{
		"unexpected-unit": strings.Replace(target, "Id=fail2ban.service", "Id=ssh.service", 1),
		"foreign-dropin":  strings.Replace(target, "DropInPaths=/"+intrusionStartupDropIn, "DropInPaths=/"+intrusionStartupDropIn+" /etc/foreign.conf", 1),
		"wrong-command":   strings.Replace(target, "-I -B /"+intrusionStartupLauncher, "-I -B /tmp/foreign.py", 1),
		"new-invocation":  strings.Replace(target, "InvocationID="+v.Properties["InvocationID"], "InvocationID="+core.ID(), 1),
		"new-main":        strings.Replace(target, "MainPID="+v.Properties["MainPID"]+"\n", "MainPID=12345\n", 1),
		"duplicate":       target + "DropInPaths=/" + intrusionStartupDropIn + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := intrusionStartupDecodeDefinition(raw, v.Properties); err == nil {
				t.Fatal("adopted unrelated manager state")
			}
		})
	}
}

func TestIntrusionStartupDefinitionJobIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		id   uint32
		ok   bool
	}{
		{"idle", `[0,"/"]`, 0, true},
		{"pending", `[42,"/org/freedesktop/systemd1/job/42"]`, 42, true},
		{"mismatched-number", `[42,"/org/freedesktop/systemd1/job/43"]`, 0, false},
		{"pending-with-idle-path", `[42,"/"]`, 0, false},
		{"idle-with-job-path", `[0,"/org/freedesktop/systemd1/job/42"]`, 0, false},
		{"noncanonical-path", `[42,"/org/freedesktop/systemd1/job/042"]`, 0, false},
		{"wrong-signature", `["42","/org/freedesktop/systemd1/job/42"]`, 0, false},
		{"missing-id", `[null,"/"]`, 0, false},
		{"overflow", `[4294967296,"/org/freedesktop/systemd1/job/4294967296"]`, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := intrusionStartupDefinitionJobID([]byte(tc.raw))
			if (err == nil) != tc.ok || id != tc.id {
				t.Fatalf("got job %d, err %v", id, err)
			}
		})
	}
}

func TestIntrusionStartupDefinitionAmbiguousReplyKeepsLauncherUntilObservedStock(t *testing.T) {
	c, s, g, _ := intrusionStartupFilesFixtureWithProtection(t, true)
	ctx := context.Background()
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := c.Publish(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	root, _, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files, _, err := c.records()
	if err != nil {
		t.Fatal(err)
	}
	load := intrusionStartupDefinitionIntent{1, "load", hardeningJournalDigest(c.guard), intrusionStartupOriginalRecords(files), ":1.3", "", core.Now()}
	loadRaw, err := intrusionStartupWriteDefinition(root, "load.intent.json", load)
	if err != nil {
		t.Fatal(err)
	}
	state, err := c.readDefinition(root)
	if err != nil || state.LoadAck || state.LoadSeen || state.RestoreRaw != nil {
		t.Fatal("intent alone must not imply an ACK", err)
	}
	if err = c.retractStartupFileStage(ctx, []string{"service-dropin"}, false); err != nil {
		t.Fatal(err)
	}
	if err = c.requireDefinitionDisk(true); err != nil {
		t.Fatal("launcher must remain available to the currently loaded definition", err)
	}
	if _, err = os.Lstat(s.systemPath("/" + intrusionStartupLauncher)); err != nil {
		t.Fatal(err)
	}
	restore := intrusionStartupDefinitionIntent{1, "restore", load.GuardSHA, load.FilesSHA, load.Owner, hardeningJournalDigest(loadRaw), core.Now()}
	restoreRaw, err := intrusionStartupWriteDefinition(root, "restore.intent.json", restore)
	if err != nil {
		t.Fatal(err)
	}
	stock := intrusionStartupDefinitionProperties(g.Startup.Properties)
	if _, err = intrusionStartupWriteDefinition(root, "restore.observed.json",
		intrusionStartupDefinitionReceipt{1, hardeningJournalDigest(restoreRaw), "observed", stock, core.Now()}); err != nil {
		t.Fatal(err)
	}
	state, err = c.readDefinition(root)
	if err != nil || !state.RestoreSeen || state.RestoreAck || state.LoadAck {
		t.Fatal("current stock does not turn either lost reply into an ACK", err)
	}
	if err = c.Retract(ctx); err != nil {
		t.Fatal(err)
	}
	if err = c.requireDefinitionDisk(false); err != nil {
		t.Fatal(err)
	}
}

func TestIntrusionStartupProtectedIncompleteGateWithoutFilesDoesNotRetract(t *testing.T) {
	s, lock, g, v := intrusionStartupFixture(t)
	g.Startup = &v
	g = intrusionStartupProtectedFixtureGuard(t, g)
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	gate, _, err := intrusionBackendOpenPrivate(root, intrusionStartupGateDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	gate.Close()
	if s.intrusionStartupProtectedDispatchRecordsAbsent() {
		t.Fatal("partial gate must remain visible")
	}
	handled, err := s.retractIntrusionStartupFiles(context.Background(), lock, g, raw)
	if err != nil || handled {
		t.Fatal("a positively absent file ledger has nothing to retract", err)
	}
	if s.intrusionStartupFilesRequireClosed() == nil {
		t.Fatal("partial coordination must still block full closure")
	}
}
