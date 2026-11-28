//go:build linux

package executor

import (
	"bufio"
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Authenticate first, then lock the account and kill every other connection.
// Streaming continues over this existing, individually identified connection.
// No new temporary DEFINER or privileged uploaded-SQL client is introduced.
type mariaDBOverwriteSession struct {
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	done         chan struct{}
	connectionID uint64
	closed       bool
	result       error
	database     string
}

func (c *mariaDBImportClient) startOverwriteSession(ctx context.Context) (*mariaDBOverwriteSession, error) {
	cmd := c.command(ctx, nil)
	// Schema privileges can be cached at USE time. Select the database only
	// after EVENT has been withheld, never at initial authentication.
	args := cmd.Args[:0]
	for _, arg := range cmd.Args {
		if !strings.HasPrefix(arg, "--database=") {
			args = append(args, arg)
		}
	}
	cmd.Args = args
	cmd.Args = append(cmd.Args, "--unbuffered")
	return startMariaDBOverwriteSession(ctx, cmd, c.database)
}

func startMariaDBOverwriteSession(ctx context.Context, cmd *exec.Cmd, database string) (*mariaDBOverwriteSession, error) {
	stdin, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		stdin.Close()
		return nil, e
	}
	cmd.Stderr = &boundedBuffer{max: 4096}
	if e = cmd.Start(); e != nil {
		stdin.Close()
		return nil, errors.New("MariaDB 维护连接启动失败")
	}
	s := &mariaDBOverwriteSession{cmd: cmd, stdin: stdin, done: make(chan struct{}), database: database}
	ready := make(chan uint64, 1)
	go func() {
		reader := bufio.NewReaderSize(stdout, 4096)
		line, er := reader.ReadString('\n')
		var id uint64
		if er == nil && len(line) < 4096 && strings.HasPrefix(line, "panel-overwrite:") {
			id, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "panel-overwrite:")), 10, 64)
		}
		ready <- id
		_, _ = io.Copy(io.Discard, reader)
		close(s.done)
	}()
	if _, e = io.WriteString(stdin, "SELECT CONCAT('panel-overwrite:', CONNECTION_ID());\n"); e == nil {
		select {
		case id := <-ready:
			if id > 0 {
				s.connectionID = id
				return s, nil
			}
		case <-ctx.Done():
		case <-time.After(12 * time.Second):
		}
	}
	s.stop()
	return nil, errors.New("MariaDB 原应用凭据未通过维护连接认证，数据库未改变")
}

func (s *mariaDBOverwriteSession) finish(input io.Reader) error {
	if s.closed {
		return errors.New("MariaDB 维护连接已关闭")
	}
	var copyErr error
	if s.database != "" {
		_, copyErr = io.WriteString(s.stdin, "USE `"+s.database+"`;\n")
	}
	if copyErr == nil {
		_, copyErr = io.Copy(s.stdin, input)
	}
	_ = s.stdin.Close()
	s.result = s.cmd.Wait()
	s.closed = true
	<-s.done
	if copyErr != nil || s.result != nil {
		return errors.New("MariaDB SQL 导入失败，维护连接已关闭")
	}
	return nil
}

// This client consumes only typed panel commands and a verified held backup.
// Uploaded SQL always stays on the non-root application connection.
func startMariaDBRootOverwriteSession(ctx context.Context, i core.MariaDBInstance) (*mariaDBOverwriteSession, error) {
	r, ok := runtimecatalog.Find(i.ReleaseID)
	if !ok || r.Family != "mariadb" {
		return nil, errors.New("MariaDB 恢复版本无效")
	}
	cmd := exec.CommandContext(ctx, r.Prefix()+"/bin/mariadb", "--no-defaults", "--socket=/run/panel-mariadb-"+i.ID+"/mariadb.sock", "--user=root", "--binary-mode", "--batch", "--skip-column-names", "--unbuffered")
	cmd.Env = mariadbEnv(r)
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return startMariaDBOverwriteSession(ctx, cmd, "")
}

func (s *mariaDBOverwriteSession) stop() {
	if s == nil || s.closed {
		return
	}
	_ = s.cmd.Process.Kill()
	_ = s.stdin.Close()
	s.result = s.cmd.Wait()
	s.closed = true
	<-s.done
}
