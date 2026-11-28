//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed intrusion_startup_handoff.py
var intrusionStartupTicketHandoffScript string

//go:embed intrusion_startup_handoff_launch.py
var intrusionStartupHandoffLaunchScript string

const intrusionStartupHandoffDirectory = "handoff"
const intrusionStartupHandoffLimit = 128 << 10
const intrusionStartupHandoffCredential = "panel-ticket-handoff"
const intrusionStartupHandoffDB = "/var/lib/fail2ban/fail2ban.sqlite3"

var intrusionStartupHandoffRootPattern = regexp.MustCompile(`^(/[a-zA-Z0-9_.-]+)+$`)

func (p intrusionStartupPlan) usesHandoff() bool {
	return p.Format == 2 || p.Format == 3 || p.Format == 4
}

func (p intrusionStartupPlan) handoffDirectory() string {
	return path.Join(p.HandoffRoot, intrusionStartupFileDirectory, p.ID+"-"+p.Attempt, intrusionStartupDefinitionDirectory, intrusionStartupHandoffDirectory)
}

func intrusionStartupHandoffRender(g intrusionBackendGuard, p intrusionStartupPlan) (string, string, error) {
	if g.Format != 2 || g.Protection == nil || !intrusionStartupHandoffRootPattern.MatchString(p.HandoffRoot) ||
		path.Clean(p.HandoffRoot) != p.HandoffRoot || len(p.handoffDirectory()) > 1024 ||
		p.Manager.ControlGroup != "/system.slice/fail2ban.service" {
		return "", "", errors.New("启动交接缺原受保护守卫、固定服务或安全账簿目录")
	}
	base, ok := strings.CutSuffix(intrusionJournalTimeGuardScript, "\n\nif __name__ == \"__main__\":\n    start_managed_server()\n")
	if !ok {
		return "", "", errors.New("启动交接无法识别固定日志启动器")
	}
	if p.Format == 4 {
		return intrusionStartupTargetRender(g, p, base)
	}
	launcher := base + "\n\n" + intrusionStartupTicketHandoffScript + "\n\n" + intrusionStartupHandoffLaunchScript
	proof := ""
	if p.Format == 3 {
		launcher += "\n\n" + intrusionStartupReplacementProofScript
		proof = "    enable_startup_replacement_proof(" + strconv.Quote(p.handoffDirectory()) +
			", " + strconv.Quote(p.ID) + ", " + strconv.Quote(p.Attempt) + ", \"fail2ban.service\")\n"
	}
	launcher +=
		"\n\nif __name__ == \"__main__\":\n" +
			"    rows, captured_at = claim_startup_ticket_handoff(" + strconv.Quote(p.handoffDirectory()) +
			", " + strconv.Quote(p.ID) + ", " + strconv.Quote(p.Attempt) + ", \"fail2ban.service\")\n" +
			"    install_exact_ticket_handoff(rows, captured_at, database_path=" + strconv.Quote(intrusionStartupHandoffDB) + ")\n" +
			proof + "    start_managed_server()\n"
	dropIn := "LoadCredential=" + intrusionStartupHandoffCredential + ":" + path.Join(p.handoffDirectory(), "capsule.json") + "\nRestart=no\n"
	return launcher, dropIn, nil
}

type intrusionStartupHandoffScope struct {
	Job            string `json:"job"`
	Attempt        string `json:"attempt"`
	Control        string `json:"control"`
	GuardSHA       string `json:"guard_sha256"`
	ModelSHA       string `json:"model_sha256"`
	OriginSHA      string `json:"origin_sha256"`
	BootID         string `json:"boot_id"`
	NetNS          uint64 `json:"netns"`
	Unit           string `json:"unit"`
	Cgroup         string `json:"cgroup"`
	OldPID         uint32 `json:"old_pid"`
	OldStart       uint64 `json:"old_start_ticks"`
	OldInvocation  string `json:"old_invocation_id"`
	IssuedBoottime int64  `json:"issued_boottime_ns"`
	Deadline       int64  `json:"deadline_boottime_ns"`
}

func intrusionStartupHandoffIdentity(g intrusionBackendGuard, guard []byte, modelSHA, originSHA string) intrusionStartupHandoffScope {
	p, protect := g.Startup, g.Protection
	pid, _ := strconv.ParseUint(p.Manager.PID, 10, 32)
	start, _ := strconv.ParseUint(p.Manager.Start, 10, 64)
	return intrusionStartupHandoffScope{
		Job: g.ID, Attempt: g.Attempt, Control: protect.Control, GuardSHA: hardeningJournalDigest(guard),
		ModelSHA: modelSHA, OriginSHA: originSHA, BootID: p.BootID, NetNS: protect.NetNS,
		Unit: p.Manager.Unit, Cgroup: p.Manager.ControlGroup, OldPID: uint32(pid), OldStart: start,
		OldInvocation: p.Manager.InvocationID, IssuedBoottime: protect.IssuedBoottimeNS,
		Deadline: protect.RecoveryDeadlineBoottimeNS,
	}
}

type intrusionStartupHandoffRow struct {
	IP       string  `json:"ip"`
	Start    float64 `json:"start"`
	End      float64 `json:"end"`
	Duration int64   `json:"duration"`
	Count    uint64  `json:"bancount"`
}

type intrusionStartupBoundHandoffRow struct {
	intrusionStartupHandoffRow
	DataSHA string `json:"data_sha256"`
}

type intrusionStartupHandoffCapsule struct {
	Format     int                               `json:"format"`
	Scope      intrusionStartupHandoffScope      `json:"scope"`
	CapturedAt float64                           `json:"captured_at"`
	Rows       []intrusionStartupBoundHandoffRow `json:"rows"`
}

// Run against the original stock DB only. Check SQLite's named inputs through
// the trusted directory before and after binding. An active writer can change
// bytes; it cannot replace the original database or introduce an unsafe link.
const intrusionStartupHandoffBind = `
import sys
request = json.loads(sys.argv[1])
_validate_handoff_scope(request["scope"])
directory = _handoff_dir("/var/lib/fail2ban")
leaf = "fail2ban.sqlite3"

def checked_database_file(name, optional=False):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        if optional:
            return None
        raise
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o7022:
        raise ValueError("original Fail2ban database file is not trusted")
    return (info.st_dev, info.st_ino)

try:
    before = checked_database_file(leaf)
    for suffix in ("-wal", "-shm", "-journal"):
        checked_database_file(leaf + suffix, optional=True)
    uri = "file:/proc/self/fd/" + str(directory) + "/" + leaf + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=1)
    try:
        connection.execute("PRAGMA query_only=ON")
        rows = bind_exact_ticket_handoff(connection, request["rows"], request["captured_at"])
    finally:
        connection.close()
    after = _handoff_dir("/var/lib/fail2ban")
    try:
        if not os.path.samestat(os.fstat(directory), os.fstat(after)) or checked_database_file(leaf) != before:
            raise ValueError("original Fail2ban database identity changed")
        for suffix in ("-wal", "-shm", "-journal"):
            checked_database_file(leaf + suffix, optional=True)
    finally:
        os.close(after)
finally:
    os.close(directory)
sys.stdout.buffer.write(_handoff_encode(dict(format=1, scope=request["scope"], captured_at=request["captured_at"], rows=rows)))
`

func intrusionStartupReadHandoffCapsule(raw []byte, g intrusionBackendGuard, guard []byte) (out intrusionStartupHandoffCapsule, err error) {
	if g.Startup == nil || !g.Startup.usesHandoff() || g.Protection == nil ||
		len(raw) > intrusionStartupHandoffLimit ||
		intrusionCurrentExactJSON(raw, &out, "format", "scope", "captured_at", "rows") != nil ||
		out.Format != 1 || out.CapturedAt <= 0 || out.CapturedAt >= 1<<53 || len(out.Rows) > 512 ||
		out.Scope.OldPID == 0 || out.Scope.OldStart == 0 ||
		!intrusionBackendDigestValid(out.Scope.ModelSHA) || !intrusionBackendDigestValid(out.Scope.OriginSHA) ||
		out.Scope != intrusionStartupHandoffIdentity(g, guard, out.Scope.ModelSHA, out.Scope.OriginSHA) {
		return out, errors.New("启动交接数据未绑定同一守卫、封禁模型、内核确认或原服务")
	}
	for _, row := range out.Rows {
		if !intrusionBackendDigestValid(row.DataSHA) {
			return out, errors.New("启动交接缺原数据库票据摘要")
		}
	}
	return out, nil
}

func intrusionStartupHandoffIntent(scope intrusionStartupHandoffScope, capsule []byte) ([]byte, error) {
	// The Python launcher compares this exact sorted, compact encoding. Keep
	// raw integer tokens when sorting so large namespace/clock values stay exact.
	rawScope, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(rawScope, &fields); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(map[string]any{"format": 1, "scope": fields, "capsule_sha256": hardeningJournalDigest(capsule)})
	return append(raw, '\n'), err
}

func (l *intrusionStartupLease) publishStartupHandoff(ctx context.Context, root *os.Root, proof *intrusionStartupPublicationProof) (string, error) {
	if l.s.Config.SystemRoot != "/" || l.s.Config.SecurityDir != l.g.Startup.HandoffRoot || l.s.Config.Inspect == nil {
		return "", errors.New("启动交接账簿与运行目录不符")
	}
	raw, pin, err := intrusionRejoinRead(l.record, "snapshot.json", "snapshot.json", 256<<10)
	var capture intrusionStartupCapture
	if err != nil || !pin.Exists || pin != l.pins["snapshot.json"] || !bytes.Equal(raw, l.expected["snapshot.json"]) ||
		decodeIntrusionV2JSON(raw, &capture) != nil {
		return "", errors.New("启动交接缺同一活租期原捕获")
	}
	at, err := time.Parse(time.RFC3339Nano, capture.At)
	if err != nil {
		return "", err
	}
	// Publication proof has already matched this immutable capture against
	// the original protection model and validated its current kernel origin.
	scope := intrusionStartupHandoffIdentity(l.g, l.guard, proof.modelPin.SHA256, proof.nativePins[1].SHA256)
	rows := make([]intrusionStartupHandoffRow, 0, len(proof.model.Frame.Rows))
	for _, row := range proof.model.Frame.Rows {
		rows = append(rows, intrusionStartupHandoffRow{row.IP, row.Start, row.End, row.Duration, row.BanCount})
	}
	capturedAt := float64(at.Unix()) + float64(at.Nanosecond())/1e9
	request, err := json.Marshal(map[string]any{"scope": scope, "rows": rows, "captured_at": capturedAt})
	if err != nil {
		return "", err
	}
	body := intrusionStartupTicketHandoffScript + "\n\n" + intrusionStartupHandoffLaunchScript + "\n\n" + intrusionStartupHandoffBind
	reply, err := l.s.Config.Inspect(ctx, "/usr/bin/python3.11", "-I", "-B", "-c", body, string(request))
	if err != nil {
		return "", err
	}
	capsule := []byte(reply)
	bound, err := intrusionStartupReadHandoffCapsule(capsule, l.g, l.guard)
	if err != nil || bound.Scope != scope || bound.CapturedAt != capturedAt || len(bound.Rows) != len(rows) {
		return "", errors.New("启动交接数据库观察与原捕获不符")
	}
	for i, row := range bound.Rows {
		if row.intrusionStartupHandoffRow != rows[i] {
			return "", errors.New("启动交接数据库观察改变原票据")
		}
	}
	if err = l.requireFreshLifetime(); err != nil {
		return "", err
	}
	handoff, created, err := intrusionBackendOpenPrivate(root, intrusionStartupHandoffDirectory, true)
	if err != nil {
		return "", err
	}
	defer handoff.Close()
	if !created {
		return "", errors.New("已有原启动交接账簿，未重新发布")
	}
	intent, err := intrusionStartupHandoffIntent(scope, capsule)
	if err != nil {
		return "", err
	}
	if err = intrusionBackendExclusiveWrite(handoff, "intent.json", intent); err != nil {
		return "", err
	}
	if err = intrusionBackendExclusiveWrite(handoff, "capsule.json", capsule); err != nil {
		return "", err
	}
	return hardeningJournalDigest(capsule), nil
}

// A restart intent or claim must be handled by replacement-aware recovery.
// The original pre-dispatch recovery must stop before touching native rules
// or withdrawing the launcher if either record exists, even if incomplete.
func (c *intrusionStartupFileControl) readStartupHandoff(root *os.Root, loadIntent bool) (string, error) {
	if c.g.Startup.HandoffRoot != c.s.Config.SecurityDir {
		return "", errors.New("启动交接账簿与恢复目录不符")
	}
	handoff, _, err := intrusionBackendOpenPrivate(root, intrusionStartupHandoffDirectory, false)
	if errors.Is(err, os.ErrNotExist) && !loadIntent {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer handoff.Close()
	inventory, err := handoff.Open(".")
	if err != nil {
		return "", err
	}
	entries, err := inventory.ReadDir(3)
	inventory.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	for _, entry := range entries {
		if !slices.Contains([]string{"intent.json", "capsule.json"}, entry.Name()) {
			return "", errors.New("启动交接已有派发、接收或未知记录，保留原保护")
		}
	}
	intent, ip, err := intrusionRejoinRead(handoff, "intent.json", "intent.json", intrusionStartupHandoffLimit)
	if err != nil || ip.Exists && ip.Mode != 0600 {
		return "", errors.New("启动交接原意图文件类型或权限异常")
	}
	capsule, cp, err := intrusionRejoinRead(handoff, "capsule.json", "capsule.json", intrusionStartupHandoffLimit)
	if err != nil || cp.Exists && cp.Mode != 0600 {
		return "", errors.New("启动交接原数据文件类型或权限异常")
	}
	if !loadIntent {
		return "", nil // No dispatch; preserve even a partial private publication.
	}
	bound, err := intrusionStartupReadHandoffCapsule(capsule, c.g, c.guard)
	if err != nil {
		return "", err
	}
	want, err := intrusionStartupHandoffIntent(bound.Scope, capsule)
	if err != nil || !bytes.Equal(want, intent) {
		return "", errors.New("启动交接原数据与排他发布意图不同")
	}
	return cp.SHA256, nil
}

func (s *Service) requireStartupHandoffCredentials(ctx context.Context, owner string, plan *intrusionStartupPlan, kind string) error {
	if !plan.usesHandoff() {
		return nil
	}
	bad := errors.New("systemd启动凭据与原单元或确切交接路径不符")
	if s.Config.Run == nil || !intrusionStartupBusOwnerPattern.MatchString(owner) || kind != "stock" && kind != "owned" {
		return bad
	}
	want := [][]string{}
	if kind == "owned" {
		want = append(want, []string{intrusionStartupHandoffCredential, path.Join(plan.handoffDirectory(), "capsule.json")})
		if plan.Format == 4 {
			want = append(want, []string{intrusionStartupTargetCredential, path.Join(path.Dir(plan.handoffDirectory()), intrusionStartupTargetDirectory, intrusionStartupTargetDecisionLeaf)})
		}
	}
	// busctl writes one typed JSON line per requested property, in order.
	// All four observations share one process and the pinned bus owner.
	raw, err := s.Config.Run(ctx, "/usr/bin/busctl", "--system", "--json=short", "get-property", owner,
		intrusionStartupSystemdUnit, intrusionStartupSystemd+".Service",
		"LoadCredential", "LoadCredentialEncrypted", "SetCredential", "SetCredentialEncrypted")
	if err != nil {
		return err
	}
	signatures := [...]string{"a(ss)", "a(ss)", "a(say)", "a(say)"}
	if len(raw) > 4096 || strings.ContainsAny(raw, "\x00\r") || ctx.Err() != nil {
		return bad
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(lines) != len(signatures) {
		return bad
	}
	for i, line := range lines {
		var property struct {
			Type string     `json:"type"`
			Data [][]string `json:"data"`
		}
		expected := [][]string{}
		if i == 0 {
			expected = want
		}
		if decodeIntrusionV2JSON([]byte(line), &property) != nil || property.Type != signatures[i] || property.Data == nil {
			return bad
		}
		if i == 0 && plan.Format == 4 && kind == "owned" {
			if len(property.Data) != 2 {
				return bad
			}
			for _, pair := range property.Data {
				if len(pair) != 2 {
					return bad
				}
			}
			expected = slices.Clone(expected)
			less := func(a, b []string) int { return strings.Compare(a[0], b[0]) }
			slices.SortFunc(expected, less)
			slices.SortFunc(property.Data, less)
		}
		if !slices.EqualFunc(property.Data, expected, slices.Equal[[]string]) {
			return bad
		}
	}
	return nil
}
