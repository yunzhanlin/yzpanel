//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestOwnedM542ReplacementCleanup(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M542_CLEANUP") != "debian12-private-replacement-cleanup" {
		t.Skip("fixed private replacement cleanup")
	}
	const fixture = "/var/lib/panel-m511-qa/m542-native-v3"
	const boot = "eddc3c84-86ac-4b6b-82b5-7c9cd898fc8d"
	host, _ := os.Hostname()
	program, _ := os.Executable()
	currentBoot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, _ := os.ReadFile("/etc/machine-id")
	hostNetRaw, _ := os.ReadFile(fixture + "/host-netns.txt")
	hostNet, err := strconv.ParseUint(strings.TrimSpace(string(hostNetRaw)), 10, 64)
	if err != nil || hostNet == 0 || hostNet == intrusionTargetNetNS() ||
		host != "lima-panel-managed-m511-debian12" || program != fixture+"/executor.test" ||
		string(currentBoot) != boot+"\n" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" ||
		os.Geteuid() != 0 {
		t.Fatal("fixed private kernel and machine required", err)
	}
	ctx, done := context.WithTimeout(context.Background(), 65*time.Second)
	defer done()
	conn := func(t *testing.T) *intrusionNftCAS {
		t.Helper()
		c, err := openIntrusionNftCAS()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	gen := func(t *testing.T, c *intrusionNftCAS) uint32 {
		t.Helper()
		g, err := c.generation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	command := func(t *testing.T, name string, args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			t.Fatal(args, err, string(output))
		}
	}
	initial, err := readIntrusionStartupShapeJSON(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	objects, err := intrusionStartupShapeDocument(initial)
	if err != nil || len(objects) != 1 || objects[0]["metainfo"] == nil {
		t.Fatal("private kernel is not empty", err)
	}
	services := New(Config{})
	rows := []intrusionCurrentTicket{
		{IP: "127.0.0.95", Object: 1, Start: 1700000000, Duration: -1, End: 253402300799, Banned: true, BanCount: 1},
	}
	bans := []netip.Addr{netip.MustParseAddr(rows[0].IP)}

	for _, phase := range []string{"known", "after-delete-observation-failed", "saved-before-delete"} {
		t.Run(phase, func(t *testing.T) {
			p := intrusionStartupProtectionFixture(t, rows)
			g, err := intrusionBackendGuardDecode(p.Guard)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
			if err != nil {
				t.Fatal(err)
			}
			plan.BootID = boot
			plan, err = intrusionBackendPlanDerive(plan)
			if err != nil {
				t.Fatal(err)
			}
			g.Preparation, err = intrusionBackendGuardEncode(plan)
			if err != nil {
				t.Fatal(err)
			}
			g.Startup.BootID = boot
			g.Startup.PreparationSHA256 = hardeningJournalDigest(g.Preparation)
			g, err = intrusionBackendGuardDerive(g)
			if err != nil {
				t.Fatal(err)
			}
			p.Guard, err = intrusionBackendGuardEncode(g)
			if err != nil {
				t.Fatal(err)
			}
			p.Spec.Boot, p.Spec.NetNS, p.Spec.GuardSHA256 = boot, intrusionTargetNetNS(), hardeningJournalDigest(p.Guard)
			p.Frame.NetNS, p.Frame.GuardSHA256 = p.Spec.NetNS, p.Spec.GuardSHA256
			module, _, _, err := renderIntrusionStartupGate(g, p.Guard, p.Current, p.Spec)
			if err != nil {
				t.Fatal(err)
			}
			p.ModuleSHA256 = hardeningJournalDigest(module)
			p.Frame.ModuleSHA256 = p.ModuleSHA256
			p, err = planIntrusionStartupProtection(g, p.Guard, p.Current, p.Spec, p.ModuleSHA256, p.Frame)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Ports) != 1 || p.Ports[0] != 2882 {
				t.Fatal("fixed test port")
			}
			name := filepath.Join(fixture, phase)
			if err = os.Mkdir(name, 0700); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(name)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			c := conn(t)
			start := gen(t, c)
			create, err := prepareIntrusionStartupProtectionIntent(root, p, start)
			if err != nil {
				t.Fatal(err)
			}
			created, err := c.createStartupProtectionOrigin(ctx, p, create)
			if err != nil || created != start+1 {
				t.Fatal(created, err)
			}
			original, err := c.observeStartupProtectionOrigin(ctx, root, p, created)
			if err != nil {
				t.Fatal(err)
			}
			if err = recordIntrusionStartupProtectionOrigin(root, p, create, created, original); err != nil {
				t.Fatal(err)
			}
			originRaw, err := root.ReadFile(intrusionStartupProtectionOriginLeaf)
			if err != nil {
				t.Fatal(err)
			}
			if phase == "known" {
				command(t, "/usr/sbin/iptables", "-N", "f2b-sshd")
				command(t, "/usr/sbin/iptables", "-I", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "2882", "-j", "f2b-sshd")
				command(t, "/usr/sbin/iptables", "-A", "f2b-sshd", "-s", rows[0].IP, "-j", "REJECT", "--reject-with", "icmp-port-unreachable")
				command(t, "/usr/sbin/iptables", "-A", "f2b-sshd", "-j", "RETURN")
			} else {
				name := "panel_m542_" + map[string]string{"after-delete-observation-failed": "changed", "saved-before-delete": "stopped"}[phase]
				command(t, "/usr/sbin/nft", "add", "table", "inet", name)
			}
			cut := gen(t, c)
			if cut <= created {
				t.Fatal("test did not reach new generation", cut, created)
			}
			scope := intrusionStartupHandoffScope{Job: p.Spec.ID, Attempt: p.Spec.Attempt, Control: p.Spec.Control,
				GuardSHA: p.Spec.GuardSHA256, BootID: boot, NetNS: p.Spec.NetNS, OriginSHA: hardeningJournalDigest(originRaw)}
			ledger := intrusionStartupRestartLedger{Scope: scope, ClaimPin: intrusionRejoinPin{Exists: true, SHA256: core.Hash(phase + ":private-test-claim")}}
			observation := func(socket *intrusionNftCAS, fail bool) intrusionStartupReplacementCleanupObserver {
				count := 0
				return func(ctx context.Context, allowAbsent bool) (out intrusionStartupReplacementKernel, snapshot intrusionStartupProtectionOriginSnapshot, err error) {
					count++
					generation, err := socket.generation(ctx)
					if err != nil {
						return out, snapshot, err
					}
					if fail && (phase == "after-delete-observation-failed" && allowAbsent || phase == "saved-before-delete" && count == 2) {
						return out, snapshot, errors.New("QA interrupted observation")
					}
					snapshot, err = socket.observeStartupProtectionOrigin(ctx, root, p, generation)
					if err != nil {
						return out, snapshot, err
					}
					var sample intrusionBackendKernelObservation
					if snapshot.Table.Present {
						ok, e := verifyIntrusionStartupProtectionOriginReceipt(root, p, create, snapshot)
						if e != nil || !ok {
							return out, snapshot, errors.New("private original marker changed")
						}
						sample, err = services.readIntrusionBackendLegacySaves(ctx)
						sample.NftRuleset, sample.NftTables = snapshot.Shape.RemainingRuleset, snapshot.Shape.RemainingDirectory
					} else if allowAbsent {
						sample, err = services.readIntrusionBackendKernelSample(ctx, "panel_m542_migration")
					} else {
						return out, snapshot, errors.New("original temporary rules already missing")
					}
					if err != nil {
						return out, snapshot, err
					}
					out, err = qualifyIntrusionStartupReplacementKernel(sample, p.Ports, bans, "panel_m542_migration")
					out.Generation, out.ClaimSHA256 = generation, ledger.ClaimPin.SHA256
					again, e := socket.generation(ctx)
					if err == nil && (e != nil || again != generation) {
						err = errors.New("private legacy scope changed")
					}
					return out, snapshot, err
				}
			}
			err = c.recoverStartupReplacementCleanup(ctx, root, p, ledger, observation(c, phase != "known"))
			if (err == nil) != (phase == "known") {
				t.Fatal(err)
			}
			intent, err := root.ReadFile(intrusionStartupProtectionCleanupIntentLeaf)
			if err != nil {
				t.Fatal(err)
			}
			follow := conn(t)
			after := gen(t, follow)
			want := cut + 1
			if phase == "saved-before-delete" {
				want = cut
			}
			if after != want {
				t.Fatal("unexpected native deletion count", after, want)
			}
			err = follow.recoverStartupReplacementCleanup(ctx, root, p, ledger, observation(follow, false))
			if (err == nil) != (phase != "saved-before-delete") {
				t.Fatal("unexpected independent observation", err)
			}
			again, err := root.ReadFile(intrusionStartupProtectionCleanupIntentLeaf)
			if err != nil || !bytes.Equal(intent, again) || gen(t, conn(t)) != after {
				t.Fatal("observation changed history or kernel", err)
			}
			_, err = root.Stat(intrusionStartupProtectionCleanupReceiptLeaf)
			if phase == "known" && err != nil || phase != "known" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected historical acknowledgment", err)
			}
			t.Logf("created=%d coverage=%d observed=%d original_intent_SHA256=%s", created, cut, after, hardeningJournalDigest(intent))
		})
	}
}
