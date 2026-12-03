//go:build linux

package executor

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise the production policy with a real compiler and the unprivileged
// build runner. An inherited compiler/flag override must not disable optimizer
// support or redirect the command. Full fileinfo peak-memory acceptance uses
// the retained real translation unit and the actual PHP installation job.
func TestPHPCompilerPolicyRealOptimizedBuildIgnoresInheritedOverrides(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated Linux root compiler acceptance")
	}
	account, err := user.Lookup("panel-build")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/var/tmp", "panel-php-compiler-policy-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chown(dir, os.Geteuid(), os.Getegid()); _ = os.RemoveAll(dir) }()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}

	logDirectory := privateFixtureDir(t)
	source := filepath.Join(dir, "optimized.c")
	if err := os.WriteFile(source, []byte("#ifndef __GNUC__\n#error fixed GNU compiler required\n#endif\n#ifndef __OPTIMIZE__\n#error optimizer was disabled\n#endif\nint main(void) { return 17; }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Match the production source tree ownership, including a strict root
	// umask that may create this fixture as 0600 before it is handed over.
	if err := os.Chown(source, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}

	for name, value := range map[string]string{"CC": "/untrusted/compiler", "CXX": "/untrusted/compiler", "CFLAGS": "-O0 -fplugin=/untrusted/module.so", "CXXFLAGS": "-O0", "MAKEFLAGS": "-j9999"} {
		t.Setenv(name, value)
	}
	policy := map[string]string{}
	for _, argument := range phpCompilerConfigureArgs() {
		key, value, ok := strings.Cut(argument, "=")
		if !ok {
			t.Fatal("invalid configure assignment")
		}
		policy[key] = value
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	object := filepath.Join(dir, "optimized.o")
	args := append(strings.Fields(policy["CFLAGS"]), "-c", source, "-o", object)
	if err := buildCommand(ctx, dir, filepath.Join(logDirectory, "build.log"), policy["CC"], args...); err != nil {
		output, _ := os.ReadFile(filepath.Join(logDirectory, "build.log"))
		t.Fatalf("%v\n%s", err, output)
	}
	data, err := os.ReadFile(object)
	if err != nil || len(data) < 4 || string(data[:4]) != string([]byte{127, 'E', 'L', 'F'}) {
		t.Fatal("real optimized object was not produced", err)
	}
	if err := buildCommand(ctx, dir, filepath.Join(logDirectory, "params.log"), policy["CC"], append(strings.Fields(policy["CFLAGS"]), "-Q", "--help=params")...); err != nil {
		t.Fatal(err)
	}
	parameters, err := os.ReadFile(filepath.Join(logDirectory, "params.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"ggc-min-expand", "ggc-min-heapsize"} {
		if !strings.Contains(string(parameters), expected) {
			t.Fatal("GNU compiler did not expose the configured memory policy", expected)
		}
	}
}
