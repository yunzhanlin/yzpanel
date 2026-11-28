//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An owned QA target service, independent of the product's single rehearsal
// slot. The actual candidate still uses the unmodified admission protocol.
// Nothing here is linked into either production executable.
func ownedRollbackNativeSource(t *testing.T, ctx context.Context, registry string, in mysqlRehearsalRequest, item map[string]any, safe *bool, save func()) (mysqlRehearsalPlan, func(string) (string, error), func(string, []string, io.Reader, io.Writer) error) {
	t.Helper()
	p, e := planMySQLRehearsal(in)
	if e != nil {
		t.Fatal(e)
	}
	old := p.Name
	p.Name = "panel-m464-target-" + in.AttemptID
	p.Unit = p.Name + ".service"
	p.State = "/var/lib/" + p.Name
	p.Socket = "/run/" + p.Name + "/mysql.sock"
	for i := range p.Initialize {
		p.Initialize[i] = strings.ReplaceAll(p.Initialize[i], old, p.Name)
	}
	for i := range p.Run {
		p.Run[i] = strings.ReplaceAll(p.Run[i], old, p.Name)
	}
	for i := range p.Properties {
		p.Properties[i] = strings.ReplaceAll(p.Properties[i], old, p.Name)
	}
	if _, e = LoadRuntime(in.Server.ReleaseID); e != nil {
		t.Fatal(e)
	}
	// mysqld exceeds the CLI reconciliation reader's 256MiB ceiling. Use the
	// existing bounded streaming native reader, without changing product limits.
	binarySHA, e := wafNativeFileSHA(ctx, p.Binary, 1<<30)
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{p.State, "/var/lib/private/" + p.Name, filepath.Dir(p.Socket)} {
		if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("new QA source path already exists", path, e)
		}
	}
	unitProp := func() map[string]string {
		b, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "-p", "LoadState,MainPID,ControlPID,ControlGroup,ActiveState,InvocationID,Result,ExecMainStatus").Output()
		if e != nil {
			t.Fatal(e)
		}
		v := map[string]string{}
		for _, s := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			k, value, ok := strings.Cut(s, "=")
			if ok {
				v[k] = value
			}
		}
		return v
	}
	if unitProp()["LoadState"] != "not-found" {
		t.Fatal("QA source unit already exists")
	}
	dir := filepath.Join(registry, in.AttemptID)
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	config := "[client]\nprotocol=SOCKET\nuser=root\nsocket=" + p.Socket + "\n"
	if e = atomicWrite(filepath.Join(dir, "root.cnf"), []byte(config), 0600); e != nil {
		t.Fatal(e)
	}
	intent := map[string]any{"format": 1, "kind": "owned_QA_target_not_product_rehearsal", "unit": p.Unit, "state": p.State, "socket": p.Socket, "program_SHA256": binarySHA, "created_at": core.Now(), "one_submission": true, "fresh_initialize_once": true, "properties": p.Properties}
	if e = writeJSON(filepath.Join(dir, "source-intent.json"), intent); e != nil {
		t.Fatal(e)
	}
	sealed, e := rehearsalPrivateBytes(dir, "source-intent.json", 64<<10)
	if e != nil {
		t.Fatal(e)
	}
	item["source_intent_SHA256"] = core.Hash(string(sealed))
	item["source_intent"], item["source_mode"] = intent, "owned_target_service_not_rehearsal"
	save()
	t.Cleanup(func() {
		if !*safe {
			item["left_original_owned_target_running_for_observation"] = true
			save()
			return
		}
		before := unitProp()
		if before["LoadState"] == "not-found" {
			item["source_never_started"] = true
			save()
			return
		}
		if e := exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", p.Unit).Run(); e != nil {
			t.Error("owned source stop", e)
			save()
			return
		}
		after := unitProp()
		if after["MainPID"] != "0" || after["ControlPID"] != "0" || after["ControlGroup"] != "" {
			t.Error("owned source cgroup not empty")
			save()
			return
		}
		// Retain the claimed private state for independent inspection. It is not
		// a product rehearsal cleanup or a five-path deletion claim.
		item["source_stop_receipt"] = after
		item["source_cleanup_phase"] = "stopped_state_retained"
		save()
	})
	r, _ := runtimecatalog.Find(in.Server.ReleaseID)
	args := []string{"--quiet", "--no-ask-password", "--unit=" + p.Unit, "--description=panel owned M464 QA target " + in.AttemptID}
	for _, v := range p.Properties {
		args = append(args, "--property="+v)
	}
	for _, v := range mysqlEnv(r) {
		args = append(args, "--setenv="+v)
	}
	args = append(args, p.Binary)
	args = append(args, p.Run...)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	again, e := rehearsalPrivateBytes(dir, "source-intent.json", 64<<10)
	if e != nil || string(again) != string(sealed) {
		t.Fatal("owned source intent changed before start", e)
	}
	startErr := cmd.Run() // Exactly once; ambiguous result is observed, not retried.
	query := func(sql string) (string, error) {
		cmd := exec.CommandContext(ctx, r.CLI(), "--defaults-extra-file="+filepath.Join(dir, "root.cnf"), "--batch", "--skip-column-names", "--raw", "--binary-mode", "--local-infile=0", "--connect-timeout=2")
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "LANG=C", "MYSQL_HISTFILE=/dev/null"}, mysqlEnv(r)...)
		cmd.Stdin = strings.NewReader("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';" + sql)
		out := &boundedBuffer{max: 256 << 10}
		stderr := &boundedBuffer{max: 4096}
		cmd.Stdout, cmd.Stderr = out, stderr
		cmd.WaitDelay = time.Second
		e := cmd.Run()
		if e != nil {
			return "", errors.New("owned target query failed: " + stderr.String())
		}
		if out.truncated {
			return "", errors.New("owned target result exceeds complete bound")
		}
		return strings.TrimSpace(out.String()), nil
	}
	deadline := time.Now().Add(150 * time.Second)
	for {
		props := unitProp()
		uuid, e := query("SELECT @@server_uuid;")
		if e == nil && len(uuid) == 36 && props["ActiveState"] == "active" && props["InvocationID"] != "" && props["MainPID"] != "0" {
			exe := filepath.Join("/proc", props["MainPID"], "exe")
			link, le := os.Readlink(exe)
			actual, ae := os.Stat(exe)
			fixed, fe := os.Lstat(p.Binary)
			after := unitProp()
			if le != nil || ae != nil || fe != nil || link != p.Binary || !os.SameFile(actual, fixed) || after["MainPID"] != props["MainPID"] || after["InvocationID"] != props["InvocationID"] {
				t.Fatal("owned target actual binary/unit differs", le, ae, fe)
			}
			item["source_live"], item["source_UUID"], item["budget"] = props, uuid, builtinNativeBudget(t, ctx, p)
			save()
			break
		}
		if time.Now().After(deadline) || props["ActiveState"] == "failed" {
			t.Fatal("same original owned target did not start", startErr, e, props)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	command := func(tool string, args []string, input io.Reader, out io.Writer) error {
		if tool != "mysql" && tool != "mysqldump" {
			return errors.New("foreign owned target tool")
		}
		cmd := exec.CommandContext(ctx, filepath.Join(r.Prefix(), "bin", tool), append([]string{"--defaults-extra-file=" + filepath.Join(dir, "root.cnf")}, args...)...)
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "LANG=C", "MYSQL_HISTFILE=/dev/null"}, mysqlEnv(r)...)
		cmd.Stdin, cmd.Stdout = input, out
		stderr := &boundedBuffer{max: 4096}
		cmd.Stderr = stderr
		cmd.WaitDelay = time.Second
		if e := cmd.Run(); e != nil {
			return errors.New("owned target command failed: " + stderr.String())
		}
		return nil
	}
	return p, query, command
}
