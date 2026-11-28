//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIntrusionTicketActionRendersOnlyOriginalClosedGuard(t *testing.T) {
	_, _, g := intrusionBackendGuardFixture(t)
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	source, err := renderIntrusionTicketAction(g, raw)
	if err != nil || !bytes.Contains(source, []byte("Actions.ActionInfo(ticket, self._jail)")) {
		t.Fatal("closed actual-ticket module", err)
	}
	cmd := exec.Command("python3", "-I", "-B", "-c", "import ast,sys;ast.parse(sys.stdin.read())")
	cmd.Stdin = bytes.NewReader(source)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("rendered Python syntax", err, string(out))
	}
	for _, field := range []string{"id", "attempt", "guard_sha256", "boot", "pid", "start", "version", "legacy", "target", "bans"} {
		if !bytes.Contains(source[:bytes.Index(source, []byte("\n\"\"\""))], []byte(field)) {
			t.Fatal("missing original binding", field)
		}
	}
	changed := g
	changed.Attempt = strings.Repeat("e", 32)
	if _, err = renderIntrusionTicketAction(changed, raw); err == nil {
		t.Fatal("another attempt borrowed original guard")
	}
	if _, err = renderIntrusionTicketAction(g, append(bytes.Clone(raw), ' ')); err == nil {
		t.Fatal("partial/noncanonical original accepted")
	}
	// Independently inspect the generated data, not a caller command/recipe.
	line := bytes.SplitN(source, []byte("\n"), 3)[1]
	var text string
	if json.Unmarshal(line[len("_PANEL = json.loads("):len(line)-1], &text) != nil {
		t.Fatal("binding literal")
	}
	var sealed struct {
		Target map[string]string `json:"target"`
		Bans   []string          `json:"bans"`
	}
	if json.Unmarshal([]byte(text), &sealed) != nil || !reflect.DeepEqual(sealed.Bans, g.Kernel.CurrentTiming.Bans) || sealed.Target["nftables"] != "nft" || sealed.Target["actionreban"] != "" || sealed.Target["banEpoch"] != "0" {
		t.Fatal("not closed compiled/current data")
	}
}

func TestIntrusionTicketActionOrphanEvidenceBlocksChangesAndUpgrade(t *testing.T) {
	for _, kind := range []string{"directory", "partial", "empty", "fifo", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := intrusionBackendGuardFixture(t)
			path := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory)
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			case "dangling":
				err = os.Symlink(filepath.Join(s.Config.SecurityDir, "absent"), path)
			default:
				data := []byte("original partial result")
				if kind == "empty" {
					data = nil
				}
				err = os.WriteFile(path, data, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.Lstat(path)
			if s.intrusionPendingAdmission() == nil || s.intrusionJournalRequireClosed() == nil {
				t.Fatal("orphan ticket evidence ignored when pending absent")
			}
			after, _ := os.Lstat(path)
			if !intrusionUpgradeSame(before, after) {
				t.Fatal("original evidence changed")
			}
			anchor := s.systemPath("/etc/panel/security-apps")
			if os.MkdirAll(anchor, 0700) != nil || os.WriteFile(filepath.Join(anchor, intrusionBackendTicketDirectory), []byte("original"), 0600) != nil {
				t.Fatal("upgrade fixture")
			}
			if checkIntrusionUpgradeBarrier(context.Background(), s.Config.SystemRoot) == nil {
				t.Fatal("upgrade ignored original ticket evidence")
			}
		})
	}
}

func TestIntrusionTicketActionPreservesBoundedOriginalCause(t *testing.T) {
	// Execute the actual pure helper AST with stdlib only. This does not stub
	// Fail2ban or claim any native action/failure qualification.
	script := `import ast,errno,hashlib,json,sys
tree=ast.parse(sys.stdin.read());nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='_panel_exception'];assert len(nodes)==1
env={'hashlib':hashlib};exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-cause-helper','exec'),env)
capture=env['_panel_exception'];error=PermissionError(errno.EACCES,'Permission denied','/owned/guard.json');got=capture(error)
raw=str(error).encode();assert got=={'type':'builtins.PermissionError','message':str(error),'message_bytes':len(raw),'message_sha256':hashlib.sha256(raw).hexdigest(),'message_truncated':False,'errno':13}
message='原始异常😀'*4096;raw=message.encode();got=capture(RuntimeError(message));assert got['type']=='builtins.RuntimeError'and got['errno']is None and got['message_truncated']and got['message_bytes']==len(raw)and got['message_sha256']==hashlib.sha256(raw).hexdigest()and len(got['message'].encode())<=8192 and message.startswith(got['message'])
class BrokenMessage(Exception):
 def __str__(self):raise RuntimeError('secondary formatting failure')
got=capture(BrokenMessage());assert got=={'type':'__main__.BrokenMessage','message_unavailable':True}
print(json.dumps({'cause_cases':3,'passed':True}))`
	cmd := exec.Command("python3", "-I", "-B", "-c", script)
	cmd.Stdin = strings.NewReader(intrusionTicketActionBody)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("actual cause helper", err, string(out))
	}
}
