package executor

import (
	"bytes"
	"context"
	"errors"
	"local/panel/internal/core"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const extensionMount = "exec,nosuid,nodev,mode=0755,size=160m"

// The command can be generated only from this release's bundled PHP sources.
// The writable site volume never supplies build inputs or configuration.
func legacyExtensionScript(template string, modules []string) (string, error) {
	if len(modules) == 0 {
		return "", nil
	}
	allowed := core.LegacyExtensionOptions(template)
	var patterns []string
	for i, m := range modules {
		if !slices.Contains(allowed, m) || i > 0 && modules[i-1] >= m {
			return "", errors.New("当前模板不支持所选扩展")
		}
		patterns = append(patterns, "'*/ext/"+m+"/*'")
	}
	return `set -eu
(
umask 022
cd /opt/yz-modules
export TMPDIR=/opt/yz-modules
mkdir sources
tar --no-same-owner -xJf /usr/src/php.tar.xz --strip-components=2 -C sources --wildcards ` + strings.Join(patterns, " ") + `
for mod in ` + strings.Join(modules, " ") + `; do
 (cd sources/"$mod"; phpize; ./configure --enable-"$mod" --with-"$mod"; make -j1) >build.log 2>&1
 cp "sources/$mod/modules/$mod.so" .
 php -n -d "extension=/opt/yz-modules/$mod.so" -r 'exit(extension_loaded($argv[1]) ? 0 : 1);' "$mod"
 printf 'extension=/opt/yz-modules/%s.so\n' "$mod" >> /tmp/cloudstack-ini/zy-yz-modules.ini
done
)
`, nil
}

func legacyExtensionSource(m composeMetadata, modules []string) (string, string, error) {
	base, e := core.LegacyPHPTemplate(m.TemplateID, m.HostPort)
	if e != nil {
		return "", "", e
	}
	script, e := legacyExtensionScript(m.TemplateID, modules)
	if e != nil {
		return "", "", e
	}
	start := core.LegacyPHPBootstrapForTemplate(m.TemplateID)
	if script == "" {
		return base, start, nil
	}
	const anchor = "cp /usr/local/etc/php/conf.d/*.ini /tmp/cloudstack-ini/\n"
	quote := func(s string) string { return strconv.Quote(strings.ReplaceAll(s, "$", "$$")) }
	if strings.Count(start, anchor) != 1 || strings.Count(base, quote(start)) != 1 {
		return "", "", errors.New("PHP 启动模板不匹配")
	}
	base = strings.Replace(base, "tmpfs: [/tmp, /var/run]", "tmpfs: [/tmp, /var/run, "+strconv.Quote("/opt/yz-modules:"+extensionMount)+"]", 1)
	modified := strings.Replace(start, anchor, anchor+script, 1)
	return strings.Replace(base, quote(start), quote(modified), 1), modified, nil
}

func identifyLegacySource(m composeMetadata, raw []byte) ([]string, string, bool) {
	options := core.LegacyExtensionOptions(m.TemplateID)
	for mask := 0; mask < 1<<len(options); mask++ {
		modules := []string{}
		for i, name := range options {
			if mask&(1<<i) != 0 {
				modules = append(modules, name)
			}
		}
		source, cmd, e := legacyExtensionSource(m, modules)
		if e == nil && source != "" && string(raw) == source {
			return modules, cmd, true
		}
	}
	return nil, "", false
}
func applyLegacyExtensions(ctx context.Context, op composeProjectRequest, report func(string)) error {
	a, e := openLegacySyncAuthority(dockerProjects, op.ProjectID)
	if e != nil {
		return e
	}
	defer a.directory.Close()
	m := a.metadata
	in := op.Extensions
	if in == nil || !in.Valid() || len(core.LegacyExtensionOptions(m.TemplateID)) == 0 || m.Name != in.Name || in.Expected != core.Hash(string(a.source)) || a.check(ctx, legacySyncDockerRead) != nil {
		return errors.New("项目身份或配置已变化，请刷新后重试")
	}
	candidate, _, e := legacyExtensionSource(m, in.Modules)
	if e != nil {
		return e
	}
	if candidate == string(a.source) {
		return errors.New("扩展未变化")
	}
	if len(in.Modules) > 0 {
		report("在断网临时容器中预编译扩展")
		script, _ := legacyExtensionScript(m.TemplateID, in.Modules)
		image, _ := core.LegacyPHPImage(m.TemplateID)
		verify, cancel := context.WithTimeout(ctx, 150*time.Second)
		defer cancel()
		cmd := exec.CommandContext(verify, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "run", "--rm", "--pull", "never", "--read-only", "--network", "none", "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--memory", "256m", "--pids-limit", "96", "--tmpfs", "/tmp", "--tmpfs", "/opt/yz-modules:"+extensionMount, "--entrypoint", "/bin/sh", image, "-ec", "mkdir /tmp/cloudstack-ini\n"+script)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		if cmd.Run() != nil {
			return errors.New("固定镜像预编译失败，原项目未改动")
		}
	}
	if a.check(ctx, legacySyncDockerRead) != nil {
		return errLegacySyncAuthority
	}
	dir := filepath.Join(dockerProjects, m.ID)
	path := filepath.Join(dir, "compose.yaml")
	rebuild := func(expected string, modules []string) bool {
		if !a.directory.current() {
			return false
		}
		source, _, err := a.directory.read("compose.yaml", 48<<10)
		if err != nil || string(source) != expected {
			return false
		}
		if _, err = composeCommand(ctx, composeArgs(m, dir, "up", "-d", "--no-build", "--pull", "never", "--force-recreate", "--wait", "--wait-timeout", "150")...); err != nil {
			return false
		}
		live, err := readLegacyPHP8Runtime(ctx, m.ID, false)
		if err != nil || live.ConfigurationSHA != core.Hash(expected) || !slices.Equal(live.ManagedModules, modules) {
			return false
		}
		for _, name := range core.LegacyExtensionOptions(m.TemplateID) {
			if slices.Contains(live.Runtime.Extensions, name) != slices.Contains(modules, name) {
				return false
			}
		}
		return true
	}
	report("保留站点卷，重建隔离服务并检查扩展")
	if err := atomicWrite(path, []byte(candidate), 0600); err != nil {
		return errors.New("扩展配置保存失败，请核对项目")
	}
	if rebuild(candidate, in.Modules) {
		return nil
	}
	report("健康检查未通过，正在恢复原配置")
	now, _, err := a.directory.read("compose.yaml", 48<<10)
	meta, _, me := a.directory.read("metadata.json", 16<<10)
	if err != nil || me != nil || !bytes.Equal(a.metadataRaw, meta) || string(now) != candidate {
		return errors.New("项目发生其他变更，停止覆盖，请人工核对")
	}
	if atomicWrite(path, a.source, 0600) != nil || !rebuild(string(a.source), a.modules) {
		return errors.New("原项目恢复未确认，请核对服务及站点卷")
	}
	return errors.New("扩展应用失败，已恢复原项目并验证健康")
}
