//go:build linux

package executor

import (
	"context"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMariaDBManagementSQLStdin(t *testing.T) {
	i := core.MariaDBInstance{ID: core.ID(), ReleaseID: "mariadb-11.4.13"}
	secret := strings.Repeat("c", 64)
	query := "ALTER USER 'owned'@'localhost' IDENTIFIED BY '" + secret + "'; SELECT SLEEP(0.1);"
	for _, raw := range []bool{false, true} {
		cmd, e := mariaDBManagementCommand(context.Background(), i, query, raw)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(strings.Join(cmd.Args, " "), secret) || strings.Contains(strings.Join(cmd.Env, " "), secret) || slices.Contains(cmd.Args, "-e") {
			t.Fatal("SQL in process arguments or environment")
		}
		for _, flag := range []string{"--no-defaults", "--binary-mode", "--sandbox", "--local-infile=0", "--skip-reconnect"} {
			if !slices.Contains(cmd.Args, flag) {
				t.Fatal("missing client boundary")
			}
		}
		if slices.Contains(cmd.Args, "--raw") != raw {
			t.Fatal("raw option lost")
		}
		data, e := io.ReadAll(cmd.Stdin)
		if e != nil || string(data) != query {
			t.Fatal("SQL not delivered via stdin")
		}
	}
	for _, bad := range []string{"", strings.Repeat("x", 65537), "SELECT 1;\x00"} {
		if _, e := mariaDBManagementCommand(context.Background(), i, bad, false); e == nil {
			t.Fatal("unbounded or invalid SQL accepted")
		}
	}
}

func TestMariaDBManagementErrorsBoundedAndSanitized(t *testing.T) {
	for _, tc := range []struct{ name, stderr, want string }{
		{"numeric", "ERROR 1064 (42000): private uploaded SQL", "1064"},
		{"malicious_code", "ERROR private-secret (42000): password", ""},
		{"oversized_code", "ERROR 123456789: password", ""},
		{"not_error", "password and private uploaded SQL", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mariaDBManagementError(tc.stderr).Error()
			if strings.Contains(s, "password") || strings.Contains(s, "private") || strings.Contains(s, "uploaded") {
				t.Fatal("SQL or credential echoed")
			}
			if tc.want != "" && !strings.Contains(s, tc.want) {
				t.Fatal("numeric code lost")
			}
		})
	}
	for _, mode := range []string{"normal", "output_limit", "stderr_limit"} {
		t.Run(mode, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "owned-client")
			body := "#!/bin/sh\ncat >/dev/null\nprintf '1\\n'\n"
			if mode == "output_limit" {
				body = "#!/bin/sh\ncat >/dev/null\nprintf '1234567890'\n"
			}
			if mode == "stderr_limit" {
				body = "#!/bin/sh\ncat >/dev/null\nprintf 'ERROR 1064 (42000): secret SQL\\n' >&2\nhead -c 100000 /dev/zero >&2\nexit 1\n"
			}
			if e := os.WriteFile(file, []byte(body), 0700); e != nil {
				t.Fatal(e)
			}
			cmd := exec.CommandContext(context.Background(), file)
			cmd.Stdin = strings.NewReader("SELECT private_test;")
			out, e := runMariaDBManagementCommand(cmd, 8)
			if (e == nil) != (mode == "normal") {
				t.Fatal("command limit boundary")
			}
			if mode == "normal" && out != "1" {
				t.Fatal("normal output changed")
			}
			if e != nil && strings.Contains(e.Error(), "secret SQL") {
				t.Fatal("stderr echoed")
			}
		})
	}
}
