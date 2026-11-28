//go:build linux

package executor

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

func (s *Service) buildImportPrecheck(ctx context.Context, id, stage, password string) (core.RecoveryImportPrecheck, error) {
	out := core.RecoveryImportPrecheck{ID: id, State: "complete", UpdatedAt: core.Now(), TargetArchitecture: runtime.GOARCH, Phases: []string{"核对目标与原集合身份", "安装来源要求的精确运行版本", "重建 MySQL 与 MariaDB 实例及 SQL", "恢复网站 public 数据、独立用户与 Web/PHP 绑定", "原子接入控制数据库与凭据主密钥", "接回证书、备份档案和受管配置", "注册原生 WAF 引擎、网站策略与历史日志", "应用服务意图并接入原随机安全入口", "重新登录并验证网站、SQL、TLS、WAF 和历史查询"}, Limitations: []string{"当前只生成预检结果，未应用数据；跨阶段恢复执行协调器尚待完成。", "网站 public 以外文件、Redis、Docker、Node.js 业务数据及已归档网站尚未纳入此集合。", "各组件来自独立备份时间点，不代表跨组件事务一致性。", "预检是当前目标的只读快照，后续执行必须重新核对目标、材料和运行版本。"}}
	v, m, err := loadRecoveryArchiveInputsPassword(ctx, stage, password)
	if err != nil {
		return out, err
	}
	inventory, candidates, err := recoveryScopeInventory(ctx, v, m.Scope)
	if err != nil {
		return out, err
	}
	out.CollectionID, out.SnapshotSHA256, out.SourceSchema, out.SourceArchitecture = m.ID, v.digest, v.manifest.Schema, v.manifest.Arch
	out.Runtimes = inventory.Runtimes
	for _, c := range candidates {
		item := c.item
		item.Status = "verified"
		item.Detail = "已认证暂存归档的身份、大小与 SHA-256 和控制快照一致"
		out.Components = append(out.Components, item)
	}
	add := func(code, status, detail string) {
		out.Checks = append(out.Checks, core.RecoveryImportCheck{Code: code, Status: status, Detail: detail})
	}
	architectureOK := v.manifest.Arch == runtime.GOARCH
	if architectureOK {
		add("architecture", "pass", "来源与目标处理器架构相同")
	} else {
		add("architecture", "blocked", "来源与目标架构不同，禁止直接重建运行程序")
	}
	if m.Scope != recoverySetScope {
		add("collection_scope", "blocked", "历史补充集合不能代替运行中业务的恢复集合")
	} else {
		add("collection_scope", "pass", "集合包含当前受管业务与控制元数据")
	}
	if v.manifest.Schema < 53 {
		add("schema", "blocked", "组件恢复要求 schema 53 或更新的快照")
	} else {
		add("schema", "pass", fmt.Sprintf("来源控制快照 schema %d", v.manifest.Schema))
	}
	if architectureOK {
		if _, err = buildRecoveryMySQLPlan(ctx, v, m); err != nil {
			add("mysql_plan", "blocked", "MySQL 实例、凭据、版本或 SQL 成员未满足恢复条件")
		} else {
			add("mysql_plan", "pass", "MySQL 实例与 SQL 备份关联符合恢复条件")
		}
		if _, err = buildRecoveryMariaDBPlan(v, m); err != nil {
			add("mariadb_plan", "blocked", "MariaDB 实例、凭据、版本或 SQL 成员未满足恢复条件")
		} else {
			add("mariadb_plan", "pass", "MariaDB 实例与 SQL 备份关联符合恢复条件")
		}
		if _, err = buildRecoveryWebPlan(ctx, v, m); err != nil {
			add("website_plan", "blocked", "网站、精确 PHP 版本、证书或 public 归档未满足恢复条件")
		} else {
			add("website_plan", "pass", "网站及 Web/PHP 绑定符合恢复条件")
		}
	}
	osID, version, pretty, e := s.importPrecheckOS()
	out.TargetOS = pretty
	if e != nil {
		out.TargetOS = "无法核对目标系统"
		add("target_os", "blocked", "目标系统信息无法核对")
	} else if osID != "debian" {
		add("target_os", "blocked", "当前恢复验收只覆盖 Debian，需独立适配目标系统")
	} else if version == "12" {
		add("target_os", "pass", "Debian 12 是当前实际验收的系统版本")
	} else if version == "13" {
		add("target_os", "warning", "Debian 13 的独立恢复验收尚待完成")
	} else {
		add("target_os", "blocked", "此 Debian 版本尚未完成适配与恢复验收")
	}
	raw, e := s.importPrecheckTarget(ctx)
	if e != nil {
		add("target_database", "blocked", "目标控制数据库无法建立包含已提交 WAL 的只读快照")
	} else {
		db, e := openRecoverySnapshot(ctx, raw)
		if e != nil {
			add("target_database", "blocked", "目标控制数据库格式无法核对")
		} else {
			defer db.Close()
			s.importPrecheckTargetInventory(ctx, db, v.manifest.Schema, add)
		}
	}
	// Registry presence alone is never evidence of an exact runnable version.
	missing := 0
	for _, r := range out.Runtimes {
		if s.Config.SystemRoot != "/" {
			missing++
			continue
		}
		if r.ID == "nginx-system" {
			if verifyRecoverySystemNginx(ctx, r, RunCommand) != nil {
				missing++
			}
			continue
		}
		actual, e := LoadRuntime(r.ID)
		if e != nil || actual.Release.Family != r.Family || actual.Release.Version != r.Version || actual.Architecture != r.Architecture || verifyRuntimeVersion(ctx, actual.Release) != nil {
			missing++
		}
	}
	if missing > 0 {
		add("runtime_versions", "blocked", fmt.Sprintf("有 %d 个来源运行版本尚未在目标核验，须安装并重新预检", missing))
	} else {
		add("runtime_versions", "pass", "已登记的来源运行版本在目标核验通过")
	}
	if s.recoveryExecutionAvailable(ctx) {
		add("restore_coordinator", "pass", "已核对当前安装版独立恢复进程及启动保护；执行时再次认证并核对目标")
	} else {
		add("restore_coordinator", "blocked", "当前安装版独立恢复进程或启动保护未满足条件；请完成安装后重新预检")
	}
	out.Limitations[0] = "预检不会停止服务或应用数据；执行会接入原服务器账户与配置，须保留原集合和进度链接。"
	out.ReadyToApply = core.RecoveryImportChecksPassed(out)
	out.TargetCheckedAt = core.Now()
	out.UpdatedAt = core.Now()
	sort.Slice(out.Components, func(i, j int) bool {
		a, b := out.Components[i], out.Components[j]
		return a.Kind+a.TargetID < b.Kind+b.TargetID
	})
	if !core.ValidRecoveryImportPrecheck(out) {
		return out, fmt.Errorf("invalid precheck projection")
	}
	return out, nil
}

func (s *Service) importPrecheckOS() (string, string, string, error) {
	root, err := os.OpenRoot(s.Config.SystemRoot)
	if err != nil {
		return "", "", "", err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, "etc/os-release", os.O_RDONLY, 0)
	if err != nil {
		f, err = openRootPathNoLinks(root, "usr/lib/os-release", os.O_RDONLY, 0)
	}
	if err != nil {
		return "", "", "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return "", "", "", fmt.Errorf("invalid os-release")
	}
	raw := make([]byte, info.Size())
	if _, err = f.ReadAt(raw, 0); err != nil {
		return "", "", "", err
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = strings.Trim(v, `"`)
		}
	}
	pretty := values["PRETTY_NAME"]
	if len(pretty) == 0 || len(pretty) > 180 {
		return "", "", "", fmt.Errorf("invalid os name")
	}
	return values["ID"], values["VERSION_ID"], pretty, nil
}
func (s *Service) importPrecheckTarget(ctx context.Context) ([]byte, error) {
	dir := filepath.Join(s.Config.SystemRoot, "var/lib/panel")
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("linked panel directory")
	}
	// Rooted QA uses the fixture owner; production must use the real panel UID.
	owner, err := importPrecheckPanelOwner(s.Config.SystemRoot, st)
	if err != nil {
		return nil, err
	}
	return readRecoveryTargetSQLite(ctx, dir, owner)
}
func (s *Service) importPrecheckTargetInventory(ctx context.Context, db *sql.DB, sourceSchema int, add func(string, string, string)) {
	var schema int
	var integrity string
	if db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity) != nil || integrity != "ok" || db.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&schema) != nil {
		add("target_database", "blocked", "目标数据库完整性或 schema 无法核对")
		return
	}
	add("target_database", "pass", "目标控制数据库及已提交 WAL 的只读快照完整")
	if sourceSchema > schema {
		add("target_schema", "blocked", "来源 schema 高于当前目标，请先升级目标面板版本")
	} else {
		add("target_schema", "pass", "来源 schema 未超出当前目标版本")
	}
	resources := []string{"sites", "mysql_servers", "mysql_databases", "mysql_accounts"}
	count := 0
	for _, table := range resources {
		var n int
		if db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n) != nil {
			add("target_empty", "blocked", "目标业务登记无法完整核对")
			return
		}
		count += n
	}
	root, err := os.OpenRoot(s.Config.SystemRoot)
	if err != nil {
		add("target_empty", "blocked", "目标受管目录无法核对")
		return
	}
	defer root.Close()
	for _, relative := range []string{"etc/panel/mariadb", "etc/panel/redis", "etc/panel/node", "etc/panel/compose", "www/sites"} {
		dir, e := openRootPathNoLinks(root, relative, os.O_RDONLY|syscall.O_DIRECTORY, 0)
		if e != nil && !os.IsNotExist(e) {
			add("target_empty", "blocked", "目标受管实例目录无法核对")
			return
		}
		if dir != nil {
			entries, e := dir.ReadDir(1001)
			dir.Close()
			if e != nil && e != io.EOF {
				add("target_empty", "blocked", "目标受管实例目录无法读取")
				return
			}
			count += len(entries)
		}
	}
	if count > 0 {
		add("target_empty", "blocked", "目标已有业务或受管实例，禁止用集合覆盖；请选择干净目标")
	} else {
		add("target_empty", "pass", "当前已核对的业务登记和受管实例目录为空")
	}
	pending := 0
	for _, table := range []string{"jobs", "runtime_jobs", "mysql_jobs", "system_remote_copies", "mariadb_backup_jobs", "backup_collections", "recovery_exports"} {
		var n int
		if db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE state IN ('queued','pending','running','reserved','interrupted','needs_attention')").Scan(&n) != nil {
			add("target_jobs", "blocked", "目标任务登记无法完整核对")
			return
		}
		pending += n
	}
	if pending > 0 {
		add("target_jobs", "blocked", strconv.Itoa(pending)+" 个目标任务仍待处理")
	} else {
		add("target_jobs", "pass", "当前已核对的目标任务没有待处理项")
	}
}

func importPrecheckPanelOwner(root string, st os.FileInfo) (uint32, error) {
	if root != "/" {
		return st.Sys().(*syscall.Stat_t).Uid, nil
	}
	account, e := user.Lookup("panel")
	if e != nil {
		return 0, e
	}
	id, e := strconv.ParseUint(account.Uid, 10, 32)
	if e != nil || id == 0 {
		return 0, fmt.Errorf("invalid panel owner")
	}
	return uint32(id), nil
}

func verifyRecoverySystemNginx(ctx context.Context, r core.RecoveryRuntime, run Command) error {
	if r.ID != "nginx-system" || r.Family != "nginx" || r.Architecture != runtime.GOARCH || len(r.Version) < 1 || len(r.Version) > 100 {
		return fmt.Errorf("invalid system Nginx identity")
	}
	installed, e := run(ctx, "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}\t${Version}", "nginx")
	if e != nil || strings.TrimSpace(installed) != "installed\t"+r.Version {
		return fmt.Errorf("system Nginx package version differs")
	}
	upstream := strings.SplitN(r.Version, "-", 2)[0]
	if _, value, ok := strings.Cut(upstream, ":"); ok {
		upstream = value
	}
	parts := strings.Split(upstream, ".")
	if len(parts) != 3 {
		return fmt.Errorf("invalid system Nginx upstream version")
	}
	for _, part := range parts {
		if n, e := strconv.Atoi(part); e != nil || n < 0 || part == "" {
			return fmt.Errorf("invalid Nginx version")
		}
	}
	version, e := run(ctx, "/usr/sbin/nginx", "-v")
	if e != nil || strings.TrimSpace(version) != "nginx version: nginx/"+upstream {
		return fmt.Errorf("system Nginx executable version differs")
	}
	return nil
}
