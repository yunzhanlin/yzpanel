//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionM528QA = "/var/lib/panel-m511-qa/m528-native-v1"
const intrusionM528ObserveUnit = "panel-m528-private-cleanup-observe-v1.service"

func intrusionM528Machine(t *testing.T) {
	t.Helper()
	host, _ := os.Hostname()
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, _ := os.Executable()
	machine, _ := os.ReadFile("/etc/machine-id")
	if host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != intrusionM528QA+"/executor.test" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || os.Geteuid() != 0 {
		t.Fatal("fixed original QA machine/boot/program")
	}
	var i struct {
		HostNetNS uint64 `json:"host_netns"`
	}
	b, e := os.ReadFile(intrusionM528QA + "/input.json")
	if e != nil || json.Unmarshal(b, &i) != nil || i.HostNetNS == 0 || intrusionTargetNetNS() == 0 || intrusionTargetNetNS() == i.HostNetNS {
		t.Fatal("fixed private network required")
	}
}
func intrusionM528Save(t *testing.T, name string, v any) {
	t.Helper()
	q, e := os.OpenRoot(intrusionM528QA)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	b, e := intrusionBackendGuardEncode(v)
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(q, name, b); e != nil {
		t.Fatal(e)
	}
}
func intrusionM528Wire(t *testing.T, name string, b []byte) {
	t.Helper()
	q, e := os.OpenRoot(intrusionM528QA)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	if e = intrusionBackendExclusiveWrite(q, name, b); e != nil {
		t.Fatal(e)
	}
}
func intrusionM528Model(t *testing.T) intrusionStartupProtectionModel {
	t.Helper()
	p := intrusionStartupProtectionFixture(t, []intrusionCurrentTicket{{IP: "127.0.0.95", Object: 1, Start: 1700000000.5, Duration: 600, End: 1700000600.5, Banned: true, BanCount: 1}, {IP: "::1", Object: 2, Start: 1700000000, Duration: -1, End: 253402300799, Banned: true, BanCount: 1}})
	g, e := intrusionBackendGuardDecode(p.Guard)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		t.Fatal(e)
	}
	plan.BootID = "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9"
	plan, e = intrusionBackendPlanDerive(plan)
	if e != nil {
		t.Fatal(e)
	}
	g.Preparation, e = intrusionBackendGuardEncode(plan)
	if e != nil {
		t.Fatal(e)
	}
	g.Startup.BootID = plan.BootID
	g.Startup.PreparationSHA256 = core.Hash(string(g.Preparation))
	g, e = intrusionBackendGuardDerive(g)
	if e != nil {
		t.Fatal(e)
	}
	p.Guard, e = intrusionBackendGuardEncode(g)
	if e != nil {
		t.Fatal(e)
	}
	p.Spec.Boot = plan.BootID
	p.Spec.NetNS = intrusionTargetNetNS()
	p.Spec.GuardSHA256 = core.Hash(string(p.Guard))
	p.Frame.NetNS = p.Spec.NetNS
	p.Frame.GuardSHA256 = p.Spec.GuardSHA256
	m, _, _, e := renderIntrusionStartupGate(g, p.Guard, p.Current, p.Spec)
	if e != nil {
		t.Fatal(e)
	}
	p.ModuleSHA256 = core.Hash(string(m))
	p.Frame.ModuleSHA256 = p.ModuleSHA256
	p, e = planIntrusionStartupProtection(g, p.Guard, p.Current, p.Spec, p.ModuleSHA256, p.Frame)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

// Actual owned QA process/namespace/program/flock boundary. This is explicitly
// not a real authenticated Fail2ban lease or a product Root recovery guard.
type intrusionM528Boundary struct {
	file          *os.File
	pin           os.FileInfo
	ns            uint64
	program       intrusionBackendProgram
	calls, failAt int
}

func (b *intrusionM528Boundary) Check(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	b.calls++
	if b.failAt > 0 && b.calls >= b.failAt {
		return errors.New("explicit private QA boundary expired after intent")
	}
	st, e := b.file.Stat()
	if e != nil || !intrusionCleanupRecordSame(st, b.pin) || intrusionTargetNetNS() != b.ns {
		return errors.New("private original process/flock scope changed")
	}
	p, e := intrusionBackendProgramRead(b.program.Path, false)
	if e != nil || p != b.program {
		return errors.New("private original program changed")
	}
	return nil
}
func intrusionM528BoundaryAt(t *testing.T, label string, failAt int) *intrusionM528Boundary {
	t.Helper()
	path := filepath.Join(intrusionM528QA, label+"-mutation.lock")
	f, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	st, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	program, e := intrusionBackendProgramRead(intrusionM528QA+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.Close() })
	return &intrusionM528Boundary{f, st, intrusionTargetNetNS(), program, 0, failAt}
}

func TestOwnedM528CleanupKilledProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M528_CHILD") != "send-one-delete-then-SIGKILL" {
		t.Skip("fixed compiled QA child")
	}
	intrusionM528Machine(t)
	raw, e := os.ReadFile(intrusionM528QA + "/unknown-model.json")
	if e != nil {
		t.Fatal(e)
	}
	var p intrusionStartupProtectionModel
	if decodeIntrusionV2JSON(raw, &p) != nil || validateIntrusionStartupProtectionModel(p) != nil {
		t.Fatal("original owned model")
	}
	root, e := os.OpenRoot(intrusionM528QA + "/unknown")
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	boundary := intrusionM528BoundaryAt(t, "child", 0)
	c, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	i, rawIntent, _, e := c.beginStartupProtectionCleanup(ctx, root, p, boundary)
	if e != nil {
		t.Fatal(e)
	}
	seq := c.seq + 1
	batch, _, e := intrusionNftDeleteBatch(i.Generation, i.TableHandle, seq, c.port)
	if e != nil {
		t.Fatal(e)
	}
	intrusionM528Wire(t, "unknown-delete-wire.bin", batch)
	intrusionM528Save(t, "unknown-delete-send-intent.json", map[string]any{"cleanup_intent_SHA256": core.Hash(string(rawIntent)), "generation": i.Generation, "handle": i.TableHandle, "seq": seq, "port": c.port, "atomic_sends": 1, "ACK_receive_calls": 0, "boundary_calls": boundary.calls})
	if e = c.send(ctx, batch); e != nil {
		t.Fatal(e)
	}
	intrusionM528Save(t, "unknown-delete-sent.json", map[string]any{"actual_PID": os.Getpid(), "cleanup_intent_SHA256": core.Hash(string(rawIntent)), "atomic_sends": 1, "ACK_receive_calls": 0})
	if e = unix.Kill(os.Getpid(), unix.SIGKILL); e != nil {
		t.Fatal(e)
	}
	t.Fatal("SIGKILL did not terminate original producer")
}

type intrusionM528ObserveInput struct {
	ProgramSHA256, ModelSHA256, OriginSHA256, KeeperStart string
	KeeperPID                                             int
	NetNS                                                 uint64
}

func TestOwnedM528CleanupQueryWorker(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M528_OBSERVER") != "original45-readonly-unknown-delete" {
		t.Skip("fixed compiled private observer")
	}
	intrusionM528Machine(t)
	raw, e := os.ReadFile(intrusionM528QA + "/observer.input.json")
	if e != nil {
		t.Fatal(e)
	}
	var i intrusionM528ObserveInput
	if decodeIntrusionV2JSON(raw, &i) != nil || i.NetNS != intrusionTargetNetNS() {
		t.Fatal("original private observer scope")
	}
	program, e := intrusionBackendProgramRead(intrusionM528QA+"/executor.test", false)
	if e != nil || program.SHA256 != i.ProgramSHA256 {
		t.Fatal("same original observer ELF")
	}
	modelRaw, e := os.ReadFile(intrusionM528QA + "/unknown-model.json")
	if e != nil || core.Hash(string(modelRaw)) != i.ModelSHA256 {
		t.Fatal("original model changed")
	}
	var p intrusionStartupProtectionModel
	if decodeIntrusionV2JSON(modelRaw, &p) != nil || validateIntrusionStartupProtectionModel(p) != nil {
		t.Fatal("original model malformed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	show, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", intrusionM528ObserveUnit, "-p", "MainPID,InvocationID,ActiveState,CPUQuotaPerSecUSec,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,NoNewPrivileges,NetworkNamespacePath,CapabilityBoundingSet,ReadWritePaths,ProtectSystem").Output()
	if e != nil {
		t.Fatal(e)
	}
	props := map[string]string{}
	for _, s := range strings.Split(strings.TrimSpace(string(show)), "\n") {
		pair := strings.SplitN(s, "=", 2)
		if len(pair) != 2 {
			t.Fatal("unit properties")
		}
		props[pair[0]] = pair[1]
	}
	for k, w := range map[string]string{"MainPID": strconv.Itoa(os.Getpid()), "InvocationID": os.Getenv("INVOCATION_ID"), "ActiveState": "active", "CPUQuotaPerSecUSec": "1s", "MemoryHigh": "201326592", "MemoryMax": "268435456", "MemorySwapMax": "0", "TasksMax": "64", "NoNewPrivileges": "yes", "NetworkNamespacePath": fmt.Sprintf("/proc/%d/ns/net", i.KeeperPID), "CapabilityBoundingSet": "cap_dac_override cap_net_admin", "ReadWritePaths": intrusionM528QA, "ProtectSystem": "strict"} {
		if props[k] != w {
			t.Fatal("private original observer property", k, props[k], w)
		}
	}
	if !core.ValidID(props["InvocationID"]) {
		t.Fatal("missing actual invocation")
	}
	root, e := os.OpenRoot(intrusionM528QA + "/unknown")
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	_, origin, e := readIntrusionStartupProtectionIntent(root, p)
	if e != nil || core.Hash(string(origin)) != i.OriginSHA256 {
		t.Fatal("original creation intent changed")
	}
	lock, e := os.OpenFile(intrusionM528QA+"/child-mutation.lock", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		t.Fatal("original producer still owns mutation lock", e)
	}
	c, e := openIntrusionNftCAS()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	out, e := c.observeStartupProtectionCleanup(ctx, root, p)
	if e != nil {
		t.Fatal(e)
	}
	if out.State != "absent_delete_receipt_unknown" || !out.CurrentAbsent || !out.OriginalWindowVerified || out.HistoricalDeleteACKVerified || out.MutationAuthorized || out.ReceiptState != "missing" {
		t.Fatal("unknown original delete misclassified", out)
	}
	intrusionM528Save(t, "independent-observation.json", map[string]any{"passed": true, "at": core.Now(), "private_netns": intrusionTargetNetNS(), "actual_unit": string(show), "original_lock_drained": true, "observation": out, "product_guard_or_Root_kill_qualified": false})
}

func TestOwnedM528ProtectionCleanup(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M528_CLEANUP") != "debian12-private-original-cleanup-and-killed-producer" {
		t.Skip("fixed original cleanup QA")
	}
	intrusionM528Machine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	q, e := os.OpenRoot(intrusionM528QA)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	conn := func() *intrusionNftCAS {
		c, e := openIntrusionNftCAS()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.Close)
		return c
	}
	gen := func(c *intrusionNftCAS) uint32 {
		g, e := c.generation(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	read := func() []byte {
		b, e := readIntrusionStartupShapeJSON(ctx, false)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	empty := func(b []byte) {
		o, e := intrusionStartupShapeDocument(b)
		if e != nil {
			t.Fatal(e)
		}
		for _, x := range o {
			if len(x) != 1 || x["metainfo"] == nil {
				t.Fatal("private kernel not empty")
			}
		}
	}
	initial := read()
	empty(initial)
	intrusionM528Wire(t, "before-nft.json", initial)
	c := conn()
	before := gen(c)
	setup := func(label string, generation uint32) (*os.Root, intrusionStartupProtectionModel, uint32) {
		p := intrusionM528Model(t)
		intrusionM528Save(t, label+"-model.json", p)
		root, _, e := intrusionBackendOpenPrivate(q, label, true)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { root.Close() })
		intent, e := prepareIntrusionStartupProtectionIntent(root, p, generation)
		if e != nil {
			t.Fatal(e)
		}
		after, e := c.createStartupProtectionOrigin(ctx, p, intent)
		if e != nil {
			t.Fatal(e)
		}
		s, e := c.observeStartupProtectionOrigin(ctx, root, p, after)
		if e != nil {
			t.Fatal(e)
		}
		if e = recordIntrusionStartupProtectionOrigin(root, p, intent, after, s); e != nil {
			t.Fatal(e)
		}
		return root, p, after
	}
	known, p, created := setup("known", before)
	boundary := intrusionM528BoundaryAt(t, "known", 0)
	receipt, e := c.deleteStartupProtectionOriginal(ctx, known, p, boundary)
	if e != nil {
		t.Fatal(e)
	}
	if receipt.Generation != created+1 {
		t.Fatal("acknowledged generation")
	}
	empty(read())
	out, e := c.observeStartupProtectionCleanup(ctx, known, p)
	if e != nil || !out.HistoricalDeleteACKVerified || !out.CurrentAbsent || out.MutationAuthorized {
		t.Fatal("known acknowledged deletion", e, out)
	}
	intrusionM528Save(t, "known-observation.json", out)
	knownIntent, _ := known.Lstat(intrusionStartupProtectionCleanupIntentLeaf)
	knownReceipt, _ := known.Lstat(intrusionStartupProtectionCleanupReceiptLeaf)
	knownBytes, _ := os.ReadFile(known.Name() + "/" + intrusionStartupProtectionCleanupReceiptLeaf)
	if _, e = c.deleteStartupProtectionOriginal(ctx, known, p, boundary); e == nil || !c.retired {
		t.Fatal("existing deletion replayed")
	}
	c.Close()
	c = conn()
	again, e := c.observeStartupProtectionCleanup(ctx, known, p)
	if e != nil || !again.CurrentAbsent {
		t.Fatal(e)
	}
	nowI, _ := known.Lstat(intrusionStartupProtectionCleanupIntentLeaf)
	nowR, _ := known.Lstat(intrusionStartupProtectionCleanupReceiptLeaf)
	nowBytes, _ := os.ReadFile(known.Name() + "/" + intrusionStartupProtectionCleanupReceiptLeaf)
	if !intrusionCleanupRecordSame(knownIntent, nowI) || !intrusionCleanupRecordSame(knownReceipt, nowR) || !bytes.Equal(knownBytes, nowBytes) {
		t.Fatal("original successful history changed")
	}
	unknown, unknownModel, unknownCreated := setup("unknown", gen(c))
	_, origin, e := readIntrusionStartupProtectionIntent(unknown, unknownModel)
	if e != nil {
		t.Fatal(e)
	}
	program, e := intrusionBackendProgramRead(intrusionM528QA+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	modelRaw, _ := os.ReadFile(intrusionM528QA + "/unknown-model.json")
	keeper := os.Getppid()
	statRaw, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", keeper))
	if e != nil {
		t.Fatal(e)
	}
	fields := strings.Fields(strings.SplitN(string(statRaw), ") ", 2)[1])
	keeperStart := fields[19]
	nsInfo, e := os.Stat(fmt.Sprintf("/proc/%d/ns/net", keeper))
	if e != nil || nsInfo.Sys().(*syscall.Stat_t).Ino != intrusionTargetNetNS() {
		t.Fatal("original namespace keeper")
	}
	i := intrusionM528ObserveInput{program.SHA256, core.Hash(string(modelRaw)), core.Hash(string(origin)), keeperStart, keeper, intrusionTargetNetNS()}
	intrusionM528Save(t, "observer.input.json", i)
	props := []string{"Type=exec", "Restart=no", "CPUQuota=100%", "MemoryHigh=192M", "MemoryMax=256M", "MemorySwapMax=0", "TasksMax=64", "NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateMounts=yes", "PrivateDevices=yes", "ProtectSystem=strict", "ProtectHome=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "RestrictNamespaces=yes", "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_NET_ADMIN", "ReadWritePaths=" + intrusionM528QA, "ReadOnlyPaths=/etc/fail2ban /etc/ssh /var/lib/fail2ban", "NetworkNamespacePath=" + fmt.Sprintf("/proc/%d/ns/net", keeper), "UMask=0077", "RuntimeMaxSec=45s", "Environment=PANEL_OWNED_M528_OBSERVER=original45-readonly-unknown-delete GOMAXPROCS=1 GOMEMLIMIT=96MiB TMPDIR=" + intrusionM528QA + "/trusted-tmp"}
	args := []string{"--unit=" + intrusionM528ObserveUnit, "--on-active=45s", "--timer-property=AccuracySec=1s", "--timer-property=RandomizedDelaySec=0"}
	for _, s := range props {
		args = append(args, "--property="+s)
	}
	args = append(args, intrusionM528QA+"/executor.test", "-test.run=^TestOwnedM528CleanupQueryWorker$", "-test.v", "-test.count=1", "-test.timeout=35s")
	intrusionM528Save(t, "observer-arm-intent.json", map[string]any{"arguments": args, "starts": 1, "delay_seconds": 45, "original_keeper_PID": keeper, "keeper_start": keeperStart, "private_fixture_only": true})
	arm, e := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...).CombinedOutput()
	intrusionM528Wire(t, "observer-arm-output.txt", arm)
	if e != nil {
		t.Fatal(e, string(arm))
	}
	timer := strings.TrimSuffix(intrusionM528ObserveUnit, ".service") + ".timer"
	timerRaw, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", timer, "-p", "ActiveState,SubState,Unit,NextElapseUSecMonotonic").Output()
	if e != nil || !bytes.Contains(timerRaw, []byte("ActiveState=active")) || !bytes.Contains(timerRaw, []byte("SubState=waiting")) {
		t.Fatal("original timer not waiting", e, string(timerRaw))
	}
	intrusionM528Wire(t, "observer-original-waiting.txt", timerRaw)
	child := exec.Command(intrusionM528QA+"/executor.test", "-test.run=^TestOwnedM528CleanupKilledProducer$", "-test.v", "-test.count=1", "-test.timeout=25s")
	child.Env = append(os.Environ(), "PANEL_OWNED_M528_CHILD=send-one-delete-then-SIGKILL", "GOMAXPROCS=1", "GOMEMLIMIT=96MiB")
	log, e := os.OpenFile(intrusionM528QA+"/child.log", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	child.Stdout = log
	child.Stderr = log
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	childPID := child.Process.Pid
	e = child.Wait()
	log.Close()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || !exit.Sys().(syscall.WaitStatus).Signaled() || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("original producer not actually SIGKILL", e)
	}
	intrusionM528Save(t, "original-producer-terminal.json", map[string]any{"PID": childPID, "actual_signal": "SIGKILL", "original_timer": timer, "actual_product_Root_service": false})
	if gen(c) != unknownCreated+1 {
		t.Fatal("single native delete generation")
	}
	waitUntil := time.Now().Add(60 * time.Second)
	for {
		if _, e = os.Stat(intrusionM528QA + "/independent-observation.json"); e == nil {
			break
		}
		if time.Now().After(waitUntil) || ctx.Err() != nil {
			status, _ := exec.Command("/usr/bin/systemctl", "show", intrusionM528ObserveUnit, "-p", "MainPID,ActiveState,SubState,Result,ExecMainStatus").CombinedOutput()
			intrusionM528Wire(t, "original-observer-timeout-status.txt", status)
			t.Fatal("original observer pending/error; not resubmitted", string(status))
		}
		time.Sleep(300 * time.Millisecond)
	}
	observerRaw, e := os.ReadFile(intrusionM528QA + "/independent-observation.json")
	if e != nil {
		t.Fatal(e)
	}
	var observed struct {
		Passed      bool                                         `json:"passed"`
		Observation intrusionStartupProtectionCleanupObservation `json:"observation"`
	}
	if json.Unmarshal(observerRaw, &observed) != nil || !observed.Passed || observed.Observation.HistoricalDeleteACKVerified || !observed.Observation.CurrentAbsent {
		t.Fatal("independent current result")
	}
	ciPin, _ := unknown.Lstat(intrusionStartupProtectionCleanupIntentLeaf)
	ciRaw, _ := os.ReadFile(unknown.Name() + "/" + intrusionStartupProtectionCleanupIntentLeaf)
	if _, e = unknown.Lstat(intrusionStartupProtectionCleanupReceiptLeaf); !os.IsNotExist(e) {
		t.Fatal("unknown receipt was fabricated")
	}
	u, e := c.observeStartupProtectionCleanup(ctx, unknown, unknownModel)
	if e != nil || u.State != "absent_delete_receipt_unknown" {
		t.Fatal(e, u)
	}
	intrusionM528Save(t, "unknown-parent-reread.json", u)
	if e = intrusionBackendExclusiveWrite(unknown, intrusionStartupProtectionCleanupReceiptLeaf, []byte("{")); e != nil {
		t.Fatal(e)
	}
	partialPin, _ := unknown.Lstat(intrusionStartupProtectionCleanupReceiptLeaf)
	partial, e := c.observeStartupProtectionCleanup(ctx, unknown, unknownModel)
	if e != nil || partial.ReceiptState != "partial" || partial.HistoricalDeleteACKVerified {
		t.Fatal("partial original result changed", e)
	}
	intrusionM528Save(t, "unknown-partial-receipt-observation.json", partial)
	deco := exec.CommandContext(ctx, "/usr/sbin/nft", "add", "table", "inet", "panel_m528_decoy")
	if b, e := deco.CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	}
	changedGeneration := gen(c)
	changed, e := c.observeStartupProtectionCleanup(ctx, unknown, unknownModel)
	if e != nil || changed.State != "absent_generation_changed" || changed.OriginalWindowVerified || !changed.CurrentAbsent || changed.MutationAuthorized {
		t.Fatal("later global generation inferred old commit", e, changed)
	}
	intrusionM528Save(t, "unknown-global-generation-changed.json", changed)
	objects, e := intrusionStartupShapeDocument(read())
	if e != nil {
		t.Fatal(e)
	}
	var handle uint64
	for _, x := range objects {
		if table := x["table"]; table != nil && table["name"] == "panel_m528_decoy" {
			handle, e = intrusionStartupJSONHandle(table["handle"])
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	if handle == 0 {
		t.Fatal("explicit own decoy handle")
	}
	if _, e = c.delete(ctx, changedGeneration, handle); e != nil {
		t.Fatal(e)
	}
	empty(read())
	nowCI, _ := unknown.Lstat(intrusionStartupProtectionCleanupIntentLeaf)
	nowPartial, _ := unknown.Lstat(intrusionStartupProtectionCleanupReceiptLeaf)
	againCI, _ := os.ReadFile(unknown.Name() + "/" + intrusionStartupProtectionCleanupIntentLeaf)
	if !intrusionCleanupRecordSame(ciPin, nowCI) || !intrusionCleanupRecordSame(partialPin, nowPartial) || !bytes.Equal(ciRaw, againCI) {
		t.Fatal("unknown/partial original history rewritten")
	}
	expired, ep, expiredCreated := setup("expired", gen(c))
	denied := intrusionM528BoundaryAt(t, "expired", 3)
	if _, e = c.deleteStartupProtectionOriginal(ctx, expired, ep, denied); e == nil || !c.retired {
		t.Fatal("expired boundary sent deletion")
	}
	c.Close()
	c = conn()
	still, e := c.observeStartupProtectionCleanup(ctx, expired, ep)
	if e != nil || still.State != "original_present_delete_unknown" || still.CurrentAbsent || !still.OriginalWindowVerified {
		t.Fatal("persisted no-send original", e, still)
	}
	intrusionM528Save(t, "expired-boundary-observation.json", still)
	if gen(c) != expiredCreated {
		t.Fatal("expired boundary mutated kernel")
	}
	if _, e = c.delete(ctx, expiredCreated, still.Table.Handle); e != nil {
		t.Fatal(e)
	}
	empty(read())
	final := read()
	intrusionM528Wire(t, "final-nft.json", final)
	intrusionM528Save(t, "native-result.json", map[string]any{"passed": true, "private_netns": intrusionTargetNetNS(), "before_generation": before, "known_created_generation": created, "known_delete_generation": receipt.Generation, "known_receipt_kept": true, "unknown_created_generation": unknownCreated, "unknown_delete_generation": unknownCreated + 1, "unknown_actual_delete_sends": 1, "unknown_delete_ACK_receives": 0, "actual_original_producer_SIGKILL": true, "independent_original45_readonly_observer": intrusionM528ObserveUnit, "unknown_old_commit_not_fabricated": true, "partial_result_preserved": true, "global_generation_change_refused_as_original_window": true, "expired_boundary_after_intent_sent_no_delete": true, "final_generation": gen(c), "private_namespace_empty": true, "normal_protected_guard_Root_service_death_API_or_full_recovery": false, "full_kernel_verified": false, "mutation_authorized": false})
}
