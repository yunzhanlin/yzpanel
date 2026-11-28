//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os/exec"
	"strings"
	"time"
)

// Management statements can contain newly generated passwords. Feed them via
// stdin, never -e/--execute, and never include server diagnostics in API errors.
func mariaDBManagementCommand(ctx context.Context, i core.MariaDBInstance, query string, raw bool) (*exec.Cmd, error) {
	r, ok := runtimecatalog.Find(i.ReleaseID)
	if !ok || r.Family != "mariadb" || !core.ValidID(i.ID) || len(query) == 0 || len(query) > 65536 || strings.ContainsRune(query, 0) {
		return nil, errors.New("MariaDB 管理查询参数无效")
	}
	args := []string{"--no-defaults", "--socket=/run/panel-mariadb-" + i.ID + "/mariadb.sock", "--user=root", "--batch", "--skip-column-names", "--binary-mode", "--sandbox", "--local-infile=0", "--skip-reconnect"}
	if raw {
		args = append(args, "--raw")
	}
	cmd := exec.CommandContext(ctx, r.Prefix()+"/bin/mariadb", args...)
	cmd.Env = mariadbEnv(r)
	cmd.Stdin = strings.NewReader(query)
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

func mariaDBManagementError(stderr string) error {
	code := ""
	for _, line := range strings.Split(stderr, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "ERROR" {
			continue
		}
		n := fields[1]
		if len(n) < 1 || len(n) > 5 {
			continue
		}
		valid := true
		for _, digit := range n {
			if digit < '0' || digit > '9' {
				valid = false
			}
		}
		if valid {
			code = " (MariaDB " + n + ")"
			break
		}
	}
	return errors.New("MariaDB 管理查询失败" + code + "；请检查实例日志和数据库权限")
}

func runMariaDBManagementCommand(cmd *exec.Cmd, limit int) (string, error) {
	out, stderr := &boundedBuffer{max: limit}, &boundedBuffer{max: 4096}
	cmd.Stdout, cmd.Stderr = out, stderr
	if e := cmd.Run(); e != nil {
		return "", mariaDBManagementError(stderr.String())
	}
	if out.truncated {
		return "", fmt.Errorf("MariaDB 查询输出超过 %d 字节核对限制", limit)
	}
	return strings.TrimSpace(out.String()), nil
}
