//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"sort"
	"time"

	"local/panel/internal/core"
)

func inspectPhpMyAdminPHP(ctx context.Context, id string) *core.PhpMyAdminRuntime {
	if !core.ValidDockerContainerID(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	const report = `echo json_encode(["version"=>PHP_VERSION,"extensions"=>array_values(array_unique(array_merge(get_loaded_extensions(),get_loaded_extensions(true))))], JSON_THROW_ON_ERROR);`
	command := exec.CommandContext(ctx, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "exec", "--user", "33:33", id,
		"/usr/local/bin/php", "-r", report)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	output := &boundedBuffer{max: 16 << 10}
	command.Stdout, command.WaitDelay = output, time.Second
	if command.Run() != nil || output.truncated {
		return nil
	}
	return decodePhpMyAdminPHP(output.Bytes())
}

func decodePhpMyAdminPHP(raw []byte) *core.PhpMyAdminRuntime {
	if memcachedDaemonJSON(raw) != nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var state core.PhpMyAdminRuntime
	if decoder.Decode(&state) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil
	}
	sort.Strings(state.Extensions)
	if !core.ValidPhpMyAdminRuntime(state) {
		return nil
	}
	return &state
}
