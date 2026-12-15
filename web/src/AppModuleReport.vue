<script setup lang="ts">
import { computed, ref, watch } from "vue";
import {remoteConnectionRow} from "./remoteSync";
import ThreatIDSReport from "./ThreatIDSReport.vue";
import AnalyticsLatencyReport from "./AnalyticsLatencyReport.vue";
import AnalyticsGeographyReport from "./AnalyticsGeographyReport.vue";
import DailyReportSummary from "./DailyReportSummary.vue";
import PlatformHealthReport from "./PlatformHealthReport.vue";
import {dailySnapshot} from "./dailyReportView";
import { probeStatus } from './balanceNodes';
import { loadBalanceEntryRow, loadBalanceNodeSummary, loadBalanceTransitions } from "./loadBalanceReport";
import {monitorEventText} from "./fileMonitorKernel";
import {taskProcessColumns,taskProcessRows,taskSampleTime,taskSnapshotExport} from './taskManager';
import {statisticsHistoryNotice} from './statisticsHistory';
import StatisticsHistoryCoverage from './StatisticsHistoryCoverage.vue';
import StatisticsArchiveInventory from './StatisticsArchiveInventory.vue';
import {diskDirectorySelection,diskFileSelection,diskValueNotice} from './diskUsage';
import {mobileArtifactURL} from './mobileDelivery';
import PHPFindingsReport from "./PHPFindingsReport.vue";
import type { PHPScanFindingIdentity } from "./phpSecurity";
import SiteDiagnosisBatch from './SiteDiagnosisBatch.vue';
import SiteDiagnosisFileScan from "./SiteDiagnosisFileScan.vue";
import {siteDiagnosisCheckLabels} from "./siteDiagnosisReport";
import {formatPanelDateTime} from "./panelTime";
const props = defineProps<{
  id: string;
  report: Record<string, any>;
  sites?: { id: string; name: string; domain: string; settings?: { load_balance_domain?: string } }[];
  policyControls?: boolean;
  phpExceptionControls?: boolean;
  busy?: boolean;
}>();
const monitorSiteNames = computed(() => new Map(props.sites?.map(site => [site.id, `${site.name} · ${site.domain}`])));
const reportSearch = ref<Record<string, string>>({});
const searchFields: Record<string, string[]> = {
  "pm2-manager": ["id", "entry", "port", "state", "site_id"],
  "nfs-manager": ["id", "source", "path", "clients", "state", "port"],
  "files-sync": ["id", "remote_target_id", "site_id", "target_site_id", "watcher_state", "last_state"],
  "file-monitor": ["site_id", "watcher_state", "last_state"],
  "enterprise-tamper-proof": ["site_id", "path", "watcher_state", "last_state"],
  "website-tamper-proof": ["site_id", "path", "watcher_state", "last_state"],
};
function searchableFields(values: any[], key: string) {
  const fields = searchFields[props.id];
  if (!Array.isArray(fields) || !key || Object.hasOwn(Object.prototype, key)) return [];
  const visible = columns(values, key);
  return fields.filter(field => visible.includes(field));
}
watch(() => props.id, () => { reportSearch.value = {}; });
const ftpAccountQuery = ref("");
const ftpAccountPage = ref(1);
const ftpAccountsPerPage = 25;
const matchingFTPAccounts = computed(() => {
  if (props.id !== "pure-ftpd" || !Array.isArray(props.report.users)) return [];
  const query = ftpAccountQuery.value.trim().toLocaleLowerCase();
  return props.report.users.filter((row: Record<string, unknown>) => {
    if (!row || typeof row.username !== "string") return false;
    const site = typeof row.site_id === "string" ? monitorSiteNames.value.get(row.site_id) : undefined;
    return [row.username, site].some(value => value?.toLocaleLowerCase().includes(query));
  });
});
watch(ftpAccountQuery, () => { ftpAccountPage.value = 1; });
watch(() => matchingFTPAccounts.value.length, count => {
  ftpAccountPage.value = Math.min(ftpAccountPage.value, Math.max(1, Math.ceil(count / ftpAccountsPerPage)));
});
const checks = computed(() => {
  const entries = Object.entries((props.report.checks || {}) as Record<string, Record<string, any>>);
  const order: unknown = props.report.check_order;
  if (props.id !== "site-diagnosis" || !Array.isArray(order)) return entries;
  return entries.sort(([left], [right]) => order.indexOf(left) - order.indexOf(right));
});
const diagnosticVerdicts = {
  pass: { label: "通过", type: "success" },
  warn: { label: "需核对", type: "warning" },
  fail: { label: "失败", type: "danger" },
} as const;
const loadBalanceEntryQuery = ref("");
const entryFilter = ref("all");
const probeQuery = ref(""), probeFilter = ref("全部状态"), probeDetails = ref(false);
const probes = computed(() => {
  if (props.id !== "load-balance" || !Array.isArray(props.report.http_health)) return [];
  const query = probeQuery.value.trim().toLowerCase();
  return props.report.http_health.filter(row => row && typeof row === 'object' &&
    [row.domain,row.address,row.check_address].some(value => String(value ?? '').toLowerCase().includes(query)) &&
    (probeFilter.value === '全部状态' || (probeFilter.value === '已摘除' ? row.traffic_excluded === true : probeFilter.value === probeStatus(row))));
});
const loadBalanceSites = computed(() => {
  const bindings = new Map<string, string[]>();
  if (props.id !== "load-balance") return bindings;
  for (const site of props.sites ?? []) {
    const entryDomain = site.settings?.load_balance_domain;
    if (!entryDomain) continue;
    const sites = bindings.get(entryDomain) ?? [];
    sites.push(site.name === site.domain ? site.domain : `${site.name} · ${site.domain}`);
    bindings.set(entryDomain, sites);
  }
  return bindings;
});
const matchingLoadBalanceEntries = computed(() => {
  const entries = props.report.entries;
  if (props.id !== "load-balance" || !Array.isArray(entries)) return [];
  const query = loadBalanceEntryQuery.value.trim().toLowerCase();
  return entries.filter(entry => {
    if (!entry || typeof entry.domain !== 'string') return false;
    if (entryFilter.value === 'tls' && !entry.backend_tls ||
        entryFilter.value === 'health' && !entry.health_check ||
        entryFilter.value === 'down' && !entry.routing?.down?.length ||
        entryFilter.value === 'backup' && !entry.nodes?.some((node:any)=>node.backup)) return false;
    return !query || entry.domain.toLowerCase().includes(query) || String(entry.port ?? "").includes(query) ||
      entry.nodes?.some((node:any) => String(node.address).toLowerCase().includes(query)) ||
      loadBalanceSites.value.get(entry.domain)?.some(site => site.toLowerCase().includes(query));
  });
});
const taskQuery=ref(''),taskManagedOnly=ref(false);
const taskState = ref("");
const taskStates = computed(() => {
  if (props.id !== "task-manager") return [];
  const states = taskProcessRows(props.report?.processes).map(row => row.state);
  return [...new Set([...states, taskState.value].filter((s): s is string => typeof s === "string" && !!s))].sort();
});
const hiddenProcessColumns = ref<string[]>([]);
function toggleProcessColumn(column: string) {
  if (column === "name" || column === "pid" || column === "managed") return;
  const hidden = hiddenProcessColumns.value;
  hiddenProcessColumns.value = hidden.includes(column) ? hidden.filter(key => key !== column) : [...hidden, column];
}
const taskSample = computed(() => props.id === 'task-manager' ? taskSampleTime(props.report) : undefined);
const taskExport = computed(() => props.id === "task-manager"
  ? taskSnapshotExport(props.report, taskQuery.value, taskManagedOnly.value, taskState.value)
  : undefined);
function downloadTaskSnapshot() {
  if (!taskExport.value?.exported_processes) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(taskExport.value, null, 2) + "\n"], { type: "application/json;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "task-manager-process-snapshot.json";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const emit = defineEmits<{
  select: [row: Record<string, any>];
  changePolicy: [row: Record<string, any>];
  phpException: [finding: PHPScanFindingIdentity];
}>();
const names: Record<string, string> = {
  version: "应用版本",
  delivery_model: "应用类型",
  session_model: "登录与权限",
  pm2_version: "PM2 版本",
  configuration_transactions: "配置更新与恢复记录",
  configuration_transaction: "本次配置更新回执",
  configuration_state: "配置提交状态",
  configuration_inventory_complete: "原配置事务库存已完整核对",
  configuration_error: "配置事务读取异常",
  projects_readonly: "只读项目观察",
  configuration_not_inspected: "配置事务未在本次读取中检查",
  history_or_report_written: "本次读取是否写入历史或报告",
  project_page_complete: "当前页项目完整核对",
  unreadable_projects: "无法核对的项目",
  original_project_sha256: "原项目内容摘要",
  observed_at: "实际观察时间",
  service_outcome_verified: "服务停止及开机状态已核对",
  configuration_preserved: "原项目配置已保留",
  configuration_or_deployment_replayed: "已重放配置或部署",
  history_persisted: "执行历史已持久保存",
  last_report_persisted: "当前报告已持久保存",
  persistence_warning: "记录保存状态",
  pm2_operation_id: "原配置操作标识",
  previous_revision: "原修订号",
  next_revision: "候选修订号",
  previous_running: "更新前运行中",
  previous_boot_enabled: "更新前开机启动",
  max_retained_intents: "原配置事务保留上限",
  page_complete: "当前已显示最后一页",
  next_offset: "下一页起点",
  automatic_replay: "自动重放原操作",
  signal_accepted:"信号发送已接受",
  exit_verified:"退出已核对",
  connections:"连接明细",
  connections_available:"连接数据可核对",
  cpu_available:"CPU 速率可核对",
  io_available:"I/O 速率可核对",
  sample_limit:"进程采样上限",
  display_limit:"进程展示上限",
  sampled_processes:"已采样进程数",
  displayed_processes:"本次展示进程数",
  display_limited:"展示限制已触发",
  load_transactions:"实际配置事务",
  transaction_state:"事务状态",
  transaction_format:"事务格式",
  transaction_files:"完整恢复文件数",
  transaction_sha256:"完整事务文件 SHA-256",
  transaction_bytes:"事务文件大小",
  transaction_archived:"已保留归档",
  transaction_archivable:"当前允许归档",
  transaction_active_count:"活动事务记录数",
  transaction_archive_count:"归档事务记录数",
  transaction_active_bytes:"活动事务逻辑字节",
  transaction_archive_bytes:"归档事务逻辑字节",
  transaction_archive_ready:"归档维护前提已满足",
  transaction_archive_blocked:"归档暂停原因",
  configuration_changed:"修改入口配置",
  requests: "请求数",
  history_persistent: "已持久化保存",
  history_retention_days: "历史保留天数",
  history_row_limit: "全站历史行数上限",
  history_backlog_bytes: "尚未读取的日志",
  history_blocked_sources: "进度冲突或缺失来源",
  history_compressed_sources: "尚未完成或无法导入的压缩归档",
  history_unsupported_rotation_sources: "尚不能核对的轮转来源",
  history_verified_compressed_sources: "完整校验过的压缩来源",
  history_deferred_compressed_sources: "校验超时后延后重试的压缩来源",
  history_gzip_read_timeout_seconds: "每个压缩来源校验时间上限（秒）",
  history_gzip_scheduler_site_limit: "压缩轮询网站身份上限",
  history_request_ids_enabled: "请求标识去重已启用",
  history_duplicate_requests: "本次识别并跳过的重复请求",
  history_request_receipt_limit: "全站去重身份记录上限",
  history_gzip_import_enabled: "压缩归档导入已启用",
  history_gzip_scan_limit_per_pass: "每次完整校验的压缩归档上限",
  history_gzip_legacy_missing_id_policy: "旧压缩行标识策略",
  history_compressed_source_limit_bytes: "单个压缩来源校验字节上限",
  history_compressed_expansion_limit_bytes: "单个归档解压字节上限",
  history_missing_log: "当前无可读访问日志",
  history_invalid_lines: "历史采集无效行",
  history_evicted_rows: "因行数上限退役的历史",
  history_expired_streams: "本次退役的过期已读文件进度",
  history_before_retention: "查询开始早于保留窗口",
  history_checked_at: "本次增量核对（UTC）",
  history_first_request: "最早保留请求（UTC）",
  history_last_request: "最近保留请求（UTC）",
  history_raw_user_agents_stored: "保存原始 User-Agent",
  history_query_strings_stored: "保存查询参数",
  history_worker_checked_at: "后台采集最近核对（UTC）",
  history_worker_error: "后台采集告警",
  history_worker_fresh: "后台采集状态新鲜",
  unique_ips: "独立 IP",
  bytes: "流量 / 大小",
  errors: "错误请求",
  bots: "爬虫请求",
  slow_count: "慢请求",
  slow_threshold_seconds: "慢请求阈值（秒）",
  cardinality_limited: "统计维度已达上限",
  average_seconds: "平均响应（秒）",
  max_seconds: "最大响应（秒）",
  qps_last_minute: "最近一分钟 QPS",
  total_bytes: "总占用",
  unique_logical_bytes: "去重后的逻辑大小",
  allocated_bytes: "已分配块大小（范围内 inode 去重）",
  allocated_file_bytes: "该 inode 已分配块大小",
  unique_files: "唯一普通文件数",
  hardlink_entries: "重复硬链接路径数",
  sparse_candidates: "稀疏或压缩候选数（inode 去重）",
  ignored_links: "跳过的符号链接",
  ignored_special: "跳过的特殊文件",
  foreign_filesystems_skipped: "跳过的其他挂载入口",
  directory_cycles_skipped: "跳过的重复目录身份",
  entries_scanned: "已检查目录项",
  entry_limited: "目录项达到上限",
  depth_limited: "目录深度达到上限",
  classification_limited: "分类或路径展示已达上限",
  scan_complete: "扫描范围已遍历完整",
  read_batch_size: "每批读取目录项数",
  allocation_basis: "分配块计算方式",
  snapshot_consistent: "原子一致性快照",
  filesystem_available: "文件系统容量可核对",
  filesystem_inodes_available: "文件系统 inode 容量可核对",
  filesystem_error: "文件系统容量读取错误",
  filesystem_capacity_bytes: "所在文件系统总容量（非本站占用）",
  filesystem_used_bytes: "所在文件系统已使用",
  filesystem_available_bytes: "所在文件系统普通用户可用",
  filesystem_reserved_bytes: "文件系统保留空间",
  filesystem_total_inodes: "所在文件系统 inode 总数",
  filesystem_free_inodes: "所在文件系统可用 inode",
  filesystem_used_inodes: "所在文件系统已用 inode",
  link_count: "inode 硬链接总数",
  allocation_below_logical: "分配块少于逻辑大小（不单独证明稀疏区）",
  files: "文件数",
  scanned_php: "扫描 PHP 文件",
  pid: "PID",
  threads: "线程",
  effective_uid: "有效 UID",
  tcp_established: "已建立 TCP",
  tcp_sample_count: "采样连接",
  tcp_upload: "上行",
  tcp_download: "下行",
  name: "名称",
  cpu_percent: "CPU %",
  memory: "内存",
  read_rate: "读取 / 秒",
  write_rate: "写入 / 秒",
  state: "状态",
  managed: "受管",
  can_terminate: "允许终止",
  start_time: "进程身份",
  path: "路径",
  line: "行号",
  rule: "风险规则",
  severity: "风险等级",
  evidence: "代码命中",
  time: "时间",
  ip: "IP",
  method: "方法",
  status: "状态码",
  seconds: "耗时（秒）",
  browser: "浏览器",
  device: "设备",
  domain: "域名",
  port: "端口",
  entry: "程序入口",
  environment_keys: "已设置变量名称",
  bind_address: "监听 IP",
  passive_address: "NAT / 被动通告地址",
  passive_start: "被动起始端口",
  passive_end: "被动结束端口",
  certificate_id: "证书标识",
  max_clients: "最大并发连接",
  max_per_ip: "每 IP 连接上限",
  idle_minutes: "空闲超时（分钟）",
  service_active: "服务正在运行",
  boot_enabled: "开机启动",
	state_known: "运行状态已核对",
	runtime_validated: "本次已验证入口运行",
	preserved_stopped: "已保留停止状态",
  data_tls_required: "数据通道强制加密",
  tls_required: "控制通道强制加密",
  tls_verified: "实际 TLS 探测通过",
  certificate: "域名证书",
  certificate_error: "证书告警",
  recovery_pending: "存在待恢复配置",
  runtime_binary: "实际独立运行时",
  runtime_error: "运行时完整性告警",
  account_limits_ready: "受管账户限制已就绪",
  restart_verified: "切换后 TLS 已验证",
  firewall_changed: "自动修改防火墙",
  credentials_sent: "健康探测发送凭据",
  config: "实际服务配置",
  exposure_approved: "已确认非回环暴露",
  fingerprint: "证书摘要",
  trusted: "系统信任链有效",
  backup_id: "私有恢复备份标识",
  package_sha256: "清单摘要",
  lock_sha256: "锁定文件摘要",
  service_state: "部署进程状态",
  backup_path: "原依赖保留位置",
  allow_install_scripts: "网站用户安装脚本",
  archived: "已归档记录数",
  records_retained: "记录可恢复",
  dependency_directories_retained: "依赖备份未删除",
  id: "标识",
  site_id: "网站 ID",
  username: "用户名",
	quota_mb: "容量限制 MiB（0 不限）",
	quota_files: "数量限制（0 不限）",
	upload_kb: "上传 KiB/s（0 不限）",
	download_kb: "下载 KiB/s（0 不限）",
	max_sessions: "会话数（0 不限）",
	client_allow: "允许客户端 IP",
	client_deny: "拒绝客户端 IP",
	quota_usage_files: "已统计文件与目录",
	quota_usage_bytes: "已统计容量（字节）",
	quota_usage_known: "容量计数已知",
	soft_quota: "FTP 软配额（非磁盘硬配额）",
	shared_home_counter: "同目录账户共享容量计数",
	new_connections_only: "变更用于后续新连接",
  role: "角色",
  site_ids: "网站范围",
  menu_ids: "菜单授权",
  full_admin: "完整权限管理员",
  sessions: "有效会话",
  totp_enabled: "两步验证",
  source: "源 / 导出路径",
  read_only: "只读",
  address: "节点地址",
  sticky: "IP 会话粘滞",
  stale: "结果已过期或未产生",
  reason: "检查原因",
  scheme: "检查协议",
  tls_verification: "TLS 验证方式",
  check_address: "实际检查地址",
  pending: "存在待恢复事务",
  count: "实际记录数",
  healthy: "健康",
  weight: "权重",
  backup: "备用节点",
  kind: "变更类型",
  before: "基线摘要",
  after: "当前摘要",
  created_at: "创建时间",
  ok: "成功",
  url: "HTTPS 地址",
  total_seconds: "总响应时间",
  not_before: "生效时间",
  not_after: "到期时间",
  tls_version: "协商协议",
  reason_code: "诊断代码",
  redirect_status: "初始 HTTP 状态",
  response_protocol: "最终响应协议",
  issuer: "签发者",
  checked_at: "检查时间（UTC）",
  site_count: "网站数",
  invalid_lines: "跳过无效日志",
  partial: "结果不完整",
  copied: "已复制",
  skipped: "未变化",
  conflicts: "目标冲突",
  preview: "仅预览（未写入目标）",
  preview_plan_id: "预览计划",
  preview_plan_revision: "预览计划修订号",
  deletes: "删除目标文件",
  checkpoint: "同步检查点",
  restored: "已恢复",
  findings: "风险命中",
  quarantine: "PHP 隔离记录",
  sha256: "文件 SHA-256",
  backup_verified: "独立备份摘要验证",
  backup_error: "备份或目录告警",
  source_present: "原位置存在文件",
  quarantined_count: "已隔离记录",
  pending_transactions: "待修复事务",
  backup_bytes: "原始备份容量",
  backup_budget_bytes: "备份容量预算",
  interpretation: "结果说明",
  updated_at: "最近状态变化",
  mode: "原文件权限",
  independent_backup_retained: "独立备份保留",
  runtime_processes_changed: "自动改变运行进程",
  processes: "真实进程",
  users: "账户",
  apps: "PM2 项目",
  mounts: "NFS 挂载",
  nfs_read_count: "读 / 写次数",
  nfs_retry_count: "读 / 写重传",
  nfs_queue_ms: "累计排队（读 / 写，毫秒）",
  nfs_total_ms: "累计耗时（读 / 写，毫秒）",
  nfs_average_ms: "平均耗时（读 / 写，毫秒）",
  actual_mounted: "真实挂载已验证",
  kernel_mount_present: "内核仍有挂载",
  mount_error: "挂载状态告警",
  exports: "NFS 网站目录导出",
  clients: "允许客户端 IP/CIDR",
  export_id: "NFS 原生导出编号",
  uid: "网站用户 UID",
  gid: "网站用户组 GID",
  encrypted: "传输加密",
  client_identity: "客户端文件身份",
  runtime_ready: "独立运行时就绪",
  runtime_format: "运行时格式",
  private_client_ready: "独立挂载工具就绪",
  actual_nfs_v4_rpc: "真实 NFSv4 RPC 检查通过",
  export_error: "导出目录告警",
  hosts: "主机",
  tokens: "本机只读授权",
  token_id: "授权标识（非访问令牌）",
  telemetry_complete: "CPU / 内存 / 磁盘指标均可用",
  nodes: "上游节点",
  entries: "负载均衡入口",
  configured_sites: "已保存关联站点",
  http_health: "网站节点监控",
  http_health_enabled: "持续 HTTP 检查已启用",
  backend_protocol: "后端转发协议",
  http_transitions: "最近 HTTP 状态转换（界面最多 200 条）",
  health_check: "HTTP 检查策略",
  automatic_traffic_changes: "自动修改流量",
  traffic_excluded: "已从新请求流量摘除",
  routing_sequence: "实际流量运行序号",
  excluded_nodes: "实际摘除节点",
  completed_at: "完成时间（UTC）",
  recovered: "本次为显式恢复",
  last_success: "最近一次检查通过",
  http_status: "HTTP 响应状态",
  latency_ms: "耗时（毫秒）",
  failures: "连续失败次数",
  successes: "连续成功次数",
  worker_error: "后台检查错误",
  transitions: "最近状态转换",
  sequence: "转换序号",
  from: "原状态",
  to: "当前状态",
  at: "发生时间（UTC）",
  transport: "转发范围",
  active_health_checks: "主动应用健康检查",
  active_application_health_checks: "主动应用健康检查",
  entry_fingerprint_verified: "入口配置生效指纹已验证",
  transaction_id: "持久事务标识",
  website_files_deleted: "删除网站文件",
  changes: "文件变化",
  largest_files: "最大文件",
  directories: "目录占用",
  children: "一级目录 / 文件占用",
  extensions: "扩展名占用",
  paths: "访问页面",
  status_codes: "状态码",
  hours: "小时趋势（UTC）",
  referers: "访问来源",
  browsers: "浏览器",
  devices: "设备",
  methods: "HTTP 方法",
  spiders: "爬虫",
  visitors: "访客 IP",
  access_requests: "访问请求明细（最近 100 条）",
  unit_usage: "服务负载",
  error_requests: "错误请求明细",
  slow_requests: "慢请求明细",
  alerts: "网络变化",
  dns: "DNS 解析",
  http: "HTTP 入口",
  nginx: "Nginx 配置",
  apache_config: "Apache 站点配置",
  apache_listener: "Apache 服务与监听",
  tls_certificate: "TLS 证书",
  enabled: "启用",
  valid: "有效",
  output: "检查输出",
  error: "错误",
  signal: "信号",
  sites: "网站数",
  running_sites: "运行网站",
  plans: "同步计划",
  remote_targets: "跨服务器 SFTP 连接",
  remote_jobs: "远端持久任务",
  remote_backups: "远端实际事务备份",
  remote_backup_archive:"远端保留备份归档",
  backup_snapshot_sha256:"完整备份内容摘要",
  backup_archive_state:"备份归档阶段",
  content_verified:"此次已核对完整文件内容",
  backup_transaction_id: "原事务标识",
  backup_files: "保留文件与容量",
  transaction_limit: "事务数量上限",
  byte_limit: "备份容量上限（字节）",
  transaction_slots_available: "剩余活动事务名额",
  bytes_available: "剩余备份容量",
  next_transaction_capacity_available: "活动备份配额可容纳下次交接",
  remote_filesystem_capacity_state: "备份文件系统检查",
  remote_filesystem_available_bytes: "远端文件系统可用空间",
  remote_filesystem_available_inodes: "远端文件系统可用 inode",
  pending_recovery: "存在待恢复交接",
  pending_archive_recovery: "存在待恢复备份归档（阻止新传输）",
  remote_plans: "远端实时与定时计划",
  change_sequence: "已持久接受的变化序号",
  consumed_sequence: "原任务已核对的变化序号",
  pending_sequence: "原预留任务捕获的变化序号",
  plan_revision: "计划修订号",
  excludes: "排除路径前缀",
  exclude_suffixes: "排除扩展名",
  suffix_matched_files: "扩展名匹配文件数",
  remote_target_revision: "绑定连接修订号",
  remote_plan_id: "定时计划标识",
  remote_plan_revision: "提交时计划修订号",
  pending_job_id: "原预留任务标识",
  last_job_id: "最近核对的原任务",
  remote_target_id: "远端连接标识",
  remote_request_id: "远端任务标识",
  job_archived: "任务已归档",
  job_sha256: "完整任务记录摘要",
  archive_bytes: "私有归档占用",
  remote_files_changed: "改变远端文件",
  remote_target: "连接与目录策略",
  root: "远端目标目录",
  backup_root: "公开目录之外的私有备份",
  auth_kind: "认证方式（不回显材料）",
  host_key_fingerprint: "固定 SSH 主机公钥指纹",
  ssh_host_key_verified: "主机公钥已核对",
  sftp_subsystem: "真实 SFTP 子系统已连接",
  job: "远端任务",
  queued: "已接受后台排队（尚未完成）",
  replayed: "读取原任务，未重复创建",
  cancel_requested: "已请求停止后续交接",
  skipped_count: "内容相同的文件数",
  started_at: "开始时间（UTC）",
  finished_at: "完成或停止时间（UTC）",
  policies: "监控策略",
  history: "执行历史",
  plan_errors: "计划记录错误",
  revision: "配置版本",
  realtime: "实时模式",
  watcher_state: "内核监听状态",
  monitor_event_mask: "实时记录类型",
  monitor_php_changes: "PHP 变更检测",
  watch_directories: "监听目录数",
  watch_overflows: "事件溢出次数",
  watch_error: "监听降级原因",
  last_trigger: "最近触发方式",
  last_check_at: "最近检查（UTC）",
  interval: "间隔（秒）",
  last_state: "最近执行状态",
  last_error: "最近错误",
  next_run_at: "下次执行（UTC）",
  last_started_at: "最近开始（UTC）",
  last_finished_at: "最近完成（UTC）",
  action: "操作",
  outcome: "结果",
  copied_count: "复制数",
  conflicts_count: "冲突数",
  changes_count: "变更数",
  restored_count: "恢复数",
  history_limited: "有界历史记录",
  total: "匹配记录数",
  retained_count: "已保留记录数",
  retention_days: "保留天数",
  record_limit: "记录安全上限",
  limit: "每页条数",
  offset: "分页起点",
  signature_verified: "签名通过",
  failure_count: "连续失败次数",
  target_site_id: "目标网站 ID",
  report_limited: "展示记录有上限",
  certificates_due_14_days: "14 天内到期证书",
  failed_site_jobs: "失败网站任务",
  failed_runtime_jobs: "失败运行时任务",
  audit_events_24h: "24 小时审计事件",
  score: "健康检查得分",
  passed_checks: "通过检查",
  total_checks: "检查总数",
  binding: "实际域名绑定",
  response_ms: "首部响应时间（毫秒）",
  recommendations: "处置建议",
  advice: "建议",
  check: "检查项",
  findings_count: "风险命中数",
  severity_counts: "风险级别分布",
  rule_counts: "扫描规则分布",
  reports: "历史日报目录",
  day: "报告日期",
  actor: "操作人",
  trigger: "触发方式",
  listener_details: "监听服务明细",
  addresses: "解析地址",
  addresses_truncated: "只显示前 32 个解析地址",
  dns_ms: "解析耗时（毫秒）",
  tls_peer: "证书校验使用的地址",
  diagnosis_symptom: "所选故障现象",
  listener_count: "监听服务数",
  public_listener_count: "公网监听数",
  new_public_listeners: "新增公网监听",
  connection_count: "TCP 连接数",
  protocol: "协议",
  endpoint: "监听地址",
  public: "非回环监听",
  process: "进程",
  baseline_present: "可信基线已保存",
  baseline_at: "基线时间",
};
const analytics = computed(() =>
  ["website-analytics", "website-statistics-v2"].includes(props.id),
);
function reportLabel(key:string):string {
  if (props.id === 'pm2-manager' && key === 'memory_mb') return '单进程内存重启阈值';
  if (props.id === 'file-monitor' && key === 'site_id') return '网站';
  if(props.id==='disk-analysis'&&key==='total_bytes')return '逻辑大小（按路径累计）';
  if(props.id==='disk-analysis'&&key==='directories')return '目录逻辑大小（含硬链接路径）';
  if(props.id==='disk-analysis'&&key==='extensions')return '扩展名逻辑大小（含硬链接路径）';
  if(props.id==='platform-ops'&&key==='healthy')return 'HTTPS 与健康协议通过';
  if(props.id==='platform-ops'&&key==='expected_sha')return '主机配置摘要（只读）';
  if(props.id==="files-sync" && props.report.preview===true) {
    const previewLabels:Record<string,string>={source_site_id:"已保存来源标识",target_site_id:"已保存目标标识",copied:"拟复制（尚未写入）",copied_count:"拟复制数",deletes:"拟删除（本模式不删除目标文件）"};
    if(previewLabels[key])return previewLabels[key];
  }
  return names[key] || key;
}
const metrics = computed(() =>
  Object.entries(props.report).filter(
    ([key, value]) =>
      typeof value === "number" &&
      [
        "requests",
        "unique_ips",
        "bytes",
        "errors",
        "bots",
        "slow_count",
        "average_seconds",
        "qps_last_minute",
        "total_bytes",
        "unique_logical_bytes",
        "allocated_bytes",
        "unique_files",
        "hardlink_entries",
        "sparse_candidates",
        "files",
        "scanned_php",
        "findings_count",
        "score",
        "passed_checks",
        "total_checks",
        "listener_count",
        "public_listener_count",
        "new_public_listeners",
        "connection_count",
        "sites",
        "running_sites",
        "certificates_due_14_days",
        "failed_site_jobs",
        "failed_runtime_jobs",
        "audit_events_24h",
      ].includes(key),
  ),
);
const groups = computed(() =>
  Object.entries({...props.report, ...(props.id==="files-sync" && props.report.job ? {remote_jobs:[props.report.job]} : {}), ...(props.id==="files-sync" && props.report.remote_plan ? {remote_plans:[props.report.remote_plan]} : {}), ...(props.id==="load-balance" && Array.isArray(props.report.http_health) ? {http_transitions:loadBalanceTransitions(props.report.http_health)} : {}), ...(props.id==='nfs-manager' && props.report.config ? {exports:props.report.config.exports} : {}), ...(props.report.deployment ? {deployments: [props.report.deployment]} : {})}).filter(
    ([key, value]) => Array.isArray(value) && !["site_ids", "mobile_downloads", "menu_catalog"].includes(key)
      && !(props.id === "site-diagnosis" && ["diagnoses", "check_order"].includes(key)),
  ),
);
const distributions = computed(() =>
  Object.entries(props.report).filter(
    ([key, value]) =>
      value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      Object.keys(value).length &&
      Object.values(value).every((v) => typeof v === "number") &&
      key !== "filters",
  ),
);
const info = computed(() =>
  Object.entries({...props.report, ...(props.id === 'nfs-manager' && props.report.config ? {bind_address:props.report.config.bind_address, port:props.report.config.port, revision:props.report.config.revision, exposure_approved:props.report.config.exposure_approved} : {})}).filter(
    ([key, value]) =>
      value !== null &&
      value !== undefined &&
      !["scope", "site_id", "filters", "token"].includes(key) &&
      !(props.id === "task-manager" && ["sampled_at", "sample_interval_ms"].includes(key)) &&
      !(props.id === "site-diagnosis" && key === "diagnosis_symptom" && value === "") &&
      !(props.id === "website-statistics-v2" && props.report.history_persistent === true && ["history_first_request", "history_last_request", "history_checked_at", "history_worker_checked_at", "history_backlog_bytes", "history_evicted_rows"].includes(key)) &&
      (props.id !== "mobile-pwa" || ["version", "delivery_model", "session_model"].includes(key)) &&
      typeof value !== "object" &&
      !metrics.value.some(([k]) => k === key),
  ),
);
function format(key: string, value: unknown, row?:Record<string,unknown>): string {
  if (props.id === 'file-monitor' && key === 'monitor_event_mask') return monitorEventText(value);
  if(props.id==='site-diagnosis' && key==='check' && typeof value==='string') return siteDiagnosisCheckLabels[value] || '未知检查项';
  if (props.id === 'pm2-manager' && key === 'memory_mb') {
    return typeof value === 'number' && Number.isFinite(value) && value > 0 ? String(value) + ' MiB' : '—';
  }
  if (props.id === 'pm2-manager' && key === 'configuration_state' && value == null && props.report.configuration_not_inspected === true) {
    return '本次未检查';
  }
	if(props.id==='pm2-manager'&&['state','configuration_state'].includes(key))return ({active:'运行中',inactive:'已停止',failed:'运行失败',unknown:'无法核对',needs_attention:'更新未确认，需核对恢复',committed:'配置已持久提交',rolled_back:'更新失败，已恢复旧配置',recovered_stopped:'已恢复旧配置并停止',cancelled_before_publication:'未发布配置，原请求已取消'} as Record<string,string>)[String(value)]||'未知状态';
  if(props.id==='disk-analysis'){const notice=diskValueNotice(props.report,key,value);if(notice)return notice;}
  if(props.id==='disk-analysis'&&key==='allocation_basis')return value==='st_blocks_512_inode_deduplicated'?'Linux 已分配块，按本次扫描范围内 inode 去重':'未知计算方式';
  if(props.id==='website-statistics-v2' && key==='history_request_receipt_limit' && props.report.history_request_ids_enabled!==true)return '未启用（旧版历史模式）';
  if(props.id==='website-statistics-v2' && key==='history_gzip_scan_limit_per_pass' && props.report.history_gzip_import_enabled!==true)return '未启用';
  if(props.id==='task-manager') {
    if (key === "tcp_upload" || key === "tcp_download") {
      if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return "—";
      return value >= 1048576 ? (value/1048576).toFixed(2)+" MiB/s" : value >= 1024 ? (value/1024).toFixed(1)+" KiB/s" : Math.round(value)+" B/s";
    }
    if(key==='state')return ({R:'运行中',S:'睡眠',D:'不可中断等待',I:'内核空闲',T:'已停止',t:'跟踪停止',Z:'僵尸',X:'已退出',x:'已退出'} as Record<string,string>)[String(value)]||'未知';
    if(key==='connections' && props.report.connections_available!==true)return '未取得，当前状态未知';
    if(['cpu_percent','read_rate','write_rate'].includes(key) && (typeof value!=='number' || !Number.isFinite(value) || value<0 || !row || row[key==='cpu_percent'?'cpu_available':'io_available']!==true))return '未知';
  }
  if(props.id==="load-balance" && key==="transaction_state")return ({committed:"变更已提交",recovered:"恢复已确认",applying:"变更未完成（不可归档）",restored:"原文件已恢复但原生确认未完成（不可归档）"} as Record<string,string>)[String(value)]||String(value??"—");
  if (props.id === "files-sync" && key === "remote_filesystem_capacity_state") {
    return ({available: "已查询", read_only: "文件系统只读", unsupported: "远端未提供容量查询", unavailable: "暂时无法核对"} as Record<string, string>)[String(value)] || "未知";
  }
  if(props.id==="files-sync" && key==="backup_archive_state")return ({reviewed:"内容已核对（未归档）",prepared:"原归档已持久预留（须显式恢复）",reserved:"原迁移已接受或回执待核对（须显式恢复）",committed:"归档已提交，证据保留"} as Record<string,string>)[String(value)]||String(value??"—");
  if(props.id==="files-sync" && key==="backup_files" && Array.isArray(value))return value.map(file=>`${file.name==='previous'?'原文件备份':file.name==='staged'?'保留暂存':file.name} · ${format('bytes',file.bytes)} · ${Number(file.mode).toString(8).padStart(3,'0')}`).join("；")||"空事务目录（仍保留身份）";
  if (props.id === "files-sync" && key === "outcome" && value === "staging-aborted") return "暂存交接已取消，原目标和暂存证据均保留";
  if(props.id==="files-sync" && key==="last_state")return ({pending:"等待下次定时补查",queueing:"已预留原任务，接受结果待核对",queued:"原任务已排队（未完成）",succeeded:"原任务已完整成功",paused:"已暂停",'paused-error':"异常暂停，需核对原任务",removed:"已移除（证据保留）"} as Record<string,string>)[String(value)]||String(value??"—");
  if(props.id==="files-sync" && key==="state")return ({queued:"已排队（未完成）",running:"后台执行中",succeeded:"本次同步已完成",conflicts:"已处理可同步文件，存在保留冲突",failed:"未全部完成或已取消",interrupted:"中断或无法确认，需核对恢复",recovered:"交接已恢复，剩余文件未重传"} as Record<string,string>)[String(value)]||String(value??"—");
  if(props.id==="files-sync" && key==="remote_target" && value && typeof value==="object") {const v=value as Record<string,any>;return `${v.address}:${v.port} · ${v.username} · ${v.root} · 私有备份 ${v.backup_root}`;}
  if (props.id==="load-balance" && ["state","from","to"].includes(key)) return ({unknown:"未达到判定阈值",healthy:"检查正常",unhealthy:"检查失败",stale:"结果已过期",inactive:"后台检查未运行"} as Record<string,string>)[String(value)] || String(value ?? "—");
  if (props.id==="load-balance" && key==="nodes" && Array.isArray(value)) return loadBalanceNodeSummary(value);
  if (props.id==="load-balance" && key==="reason") return ({ok:"状态与内容匹配",request_failed:"请求失败",timeout:"请求超时",status_mismatch:"状态码不匹配（不跟随跳转）",body_incomplete:"响应不完整",body_too_large:"响应超过 16 KiB",content_missing:"响应缺少指定内容",tls_validation_failed:"TLS 证书链、域名或有效期验证失败"} as Record<string,string>)[String(value)] || String(value ?? "—");
  if (props.id === "php-code-security" && key === "state") return ({prepared:"隔离准备中（待核对）",quarantined:"已隔离",conflict:"并发冲突（未覆盖）",restoring:"恢复中断（待核对）",restored:"已恢复",cancelled:"已取消（备份保留）"} as Record<string,string>)[String(value)] || String(value || "—");
  if (props.id === "file-monitor") {
    if (key === "watcher_state" && value === "disabled" && row?.enabled === true && row.realtime === false) {
      return "仅定时补查";
    }
    if (key === "last_state") {
      const states: Record<string, string> = {
        pending: "等待检查",
        succeeded: "检查完成",
        failed: "检查失败",
        paused: "已暂停",
        "paused-error": "异常暂停",
      };
      return value ? states[String(value)] || "未知" : "—";
    }
  }
  if (key === "watcher_state") return ({ active: "运行中", pending: "准备中", disabled: "未启用", stopped: "已停止", degraded: "已降级（保留补查）", unavailable: "不可用（保留补查）" } as Record<string, string>)[String(value)] || String(value || "—");
  if (typeof value === "boolean") return value ? "是" : "否";
  if (typeof value === "number") {
    if (/bytes|memory|rate/.test(key)) {
      const units = ["B", "KiB", "MiB", "GiB", "TiB"];
      let n = value,
        i = 0;
      while (n >= 1024 && i < 4) {
        n /= 1024;
        i++;
      }
      return `${n.toFixed(i ? 2 : 0)} ${units[i]}${key.endsWith("_rate") ? "/s" : ""}`;
    }
    return Number.isInteger(value) ? String(value) : value.toFixed(3);
  }
  if (Array.isArray(value)) return value.join(", ");
  return String(value ?? "—");
}
function rows(values: any[],key=''): Record<string, any>[] {
  let selected = values;
  if (props.id === "pure-ftpd" && key === "users") {
    const start = (ftpAccountPage.value - 1) * ftpAccountsPerPage;
    selected = matchingFTPAccounts.value.slice(start, start + ftpAccountsPerPage);
  }
  if (props.id === "load-balance" && key === "http_health") selected = probes.value;
  if (props.id === "load-balance" && key === "entries") selected = matchingLoadBalanceEntries.value;
  if (props.id === "task-manager" && key === "processes") selected = taskProcessRows(values, taskQuery.value, taskManagedOnly.value, taskState.value);
  const result: Record<string, any>[] = selected.slice(0, props.id==='task-manager' ? 500 : 200).map((v) => {
    if (v === null || typeof v !== "object") return { path: String(v) };
    return {
      ...(v.app || v.mount || {}),
      ...Object.fromEntries(
        Object.entries(v).filter(
          ([, value]) =>
            !value || typeof value !== "object" || Array.isArray(value),
        ),
      ),
      ...(props.id==="load-balance" && Array.isArray(v.nodes) ? loadBalanceEntryRow(v) : {}),
      ...(props.id === "load-balance" && key === "entries" ? { configured_sites: loadBalanceSites.value.get(v.domain)?.join('、') } : {}),
      ...(props.id==="files-sync" ? remoteConnectionRow(v) : {}),
      ...(props.id==="files-sync" && v.remote_target_revision ? {plan_revision:v.revision} : {}),
      ...(props.id === "pm2-manager" && key === "apps" ? {unit_usage: v.unit_usage} : {}),
      ...(props.id === "nfs-manager" && key === "mounts" && v.actual_mounted ? nfsCounters(v.mount_io) : {}),
      ...(props.id === "nfs-manager" && key === "mounts" && v.mount_error ? { can_drill: false } : {}),
    };
  });
  if (!key || props.id === "task-manager" || props.id === "pure-ftpd" || props.id === "load-balance") return result;
  if (!Object.hasOwn(reportSearch.value, key)) return result;
  const term = reportSearch.value[key]?.trim().toLocaleLowerCase();
  if (!term) return result;
  const fields = searchableFields(values, key);
  if (!fields.length) return result;
  return result.filter(row => fields.some(field => {
    const value = row[field];
    const name = field === "site_id" ? monitorSiteNames.value.get(value) : "";
    return String(value ?? "").toLocaleLowerCase().includes(term) || name?.toLocaleLowerCase().includes(term);
  }));
}
function nfsCounters(io?:Record<string,number>) {
  if(!io)return {};
  const metric=(n:number)=>Number.isSafeInteger(n)&&n>=0?n.toLocaleString("zh-CN"):"—";
  const average=(total:number,n:number)=>Number.isSafeInteger(total)&&total>=0&&Number.isSafeInteger(n)&&n>0?(total/n).toFixed(2):"—";
  return {
    nfs_read_count:metric(io.read)+" / "+metric(io.write),
    nfs_retry_count:metric(io.read_retries)+" / "+metric(io.write_retries),
    nfs_queue_ms:metric(io.read_queue_ms)+" / "+metric(io.write_queue_ms),
    nfs_total_ms:metric(io.read_ms)+" / "+metric(io.write_ms),
    nfs_average_ms:average(io.read_ms,io.read)+" / "+average(io.write_ms,io.write),
  }
}
function columns(values: any[], key: string) {
  if (props.id === "nfs-manager" && key === "mounts")
    return ["id", "source", "port", "path", "read_only", "actual_mounted", "state", "mount_error", "nfs_read_count", "nfs_retry_count", "nfs_queue_ms", "nfs_total_ms", "nfs_average_ms"];
  if (props.id === 'file-monitor' && key === 'policies' && props.policyControls !== undefined)
    return ['site_id', 'enabled', 'watcher_state', ...(values.some(row => row?.monitor_event_mask != null) ? ['monitor_event_mask'] : []), ...(values.some(row => typeof row?.monitor_php_changes === 'boolean') ? ['monitor_php_changes'] : []), 'interval', 'next_run_at', 'last_check_at', 'last_state', 'last_error'];
	if(props.id==='pm2-manager'&&values.some(value=>value&&typeof value==='object'&&value.pm2_operation_id))return ['resource_id','pm2_operation_id','state','previous_revision','next_revision','created_at','previous_running','previous_boot_enabled'];
	if(props.id==='pm2-manager'&&values.some(value=>value&&typeof value==='object'&&(value.app||'instances' in value)))return ['id','site_id','state','configuration_state','boot_enabled','state_known','entry','port','instances', ...(key==='apps' && props.report.projects_readonly===true ? ['unit_usage'] : []),'memory_mb','revision','environment_keys','error'];
  if(props.id==='task-manager'&&values.some(value=>value&&typeof value==='object'&&'pid' in value))return taskProcessColumns(values).filter(column => !hiddenProcessColumns.value.includes(column));
  if(props.id==="files-sync" && values.some(value=>value && value.backup_archive_state))return ["backup_transaction_id","remote_target_id","revision","backup_bytes","backup_archive_state","backup_snapshot_sha256","pending_recovery","content_verified"];
  if(props.id==="files-sync" && values.some(value=>value && value.backup_transaction_id))return ["backup_transaction_id","remote_target_id","revision","backup_bytes","backup_files","pending_recovery"];
  if(props.id==="files-sync" && values.some(value=>value && value.remote_target_revision))return ["id","remote_target_id","site_id","enabled","realtime","watcher_state","watch_directories","watch_overflows","watch_error","plan_revision","remote_target_revision","interval","next_run_at","last_trigger","change_sequence","consumed_sequence","pending_sequence","last_state","pending_job_id","last_job_id","last_finished_at","last_error","excludes"];
  if(props.id==="files-sync" && values.some(value=>value && value.remote_target))return ["remote_target_id","remote_target","auth_kind","enabled","revision","host_key_fingerprint"];
  if(props.id==="files-sync" && values.some(value=>value && value.remote_request_id))return ["remote_request_id","remote_target_id","remote_plan_id","remote_plan_revision","site_id","state","job_archived","copied_count","skipped_count","conflicts_count","created_at","started_at","finished_at","error"];
  if (props.id==="load-balance" && values.some(value=>value && Array.isArray(value.nodes)))
    return ["domain", ...(key === "entries" ? ["configured_sites"] : []), "port","revision","nodes","backend_protocol","sticky","http_health_enabled","automatic_traffic_changes","routing_sequence","excluded_nodes"];
  if (props.id==="load-balance" && values.some(value=>value && typeof value==="object" && "checked_at" in value && "last_success" in value))
    return ["domain","revision","address","scheme","check_address","state","stale","traffic_excluded","routing_sequence","last_success","http_status","reason","latency_ms","failures","successes","checked_at","tls_verification","worker_error"];
	if (props.id === "php-code-security" && values.some(value=>value && typeof value==='object' && 'state' in value)) return ["id","site_id","path","state","sha256","bytes","mode","source_present","backup_verified","backup_error","revision","created_at","updated_at"];
	if (props.id === "nfs-manager" && values.some(value=>value && typeof value==='object' && 'clients' in value)) return ["id","site_id","path","clients","read_only","export_id","uid","gid"];
	if (props.id === "pure-ftpd" && values.some(value => value && typeof value === "object" && "username" in value)) return ["username","site_id","quota_mb","quota_files","quota_usage_files","quota_usage_bytes","upload_kb","download_kb","max_sessions","client_allow","client_deny"];
  if (props.id === "files-sync" && values.some(value => value && typeof value === "object" && "watcher_state" in value))
    return ["id", "site_id", "target_site_id", "enabled", "realtime", "watcher_state", "watch_directories", "watch_overflows", "watch_error", "revision", "interval", "last_trigger", "last_state", "copied_count", "conflicts_count", "last_error", "excludes"];
  if (values.some(value => value && typeof value === "object" && "watcher_state" in value))
    return ["site_id", "enabled", "realtime", "watcher_state", "watch_directories", "watch_overflows", "watch_error", "revision", "interval", "last_check_at", "last_trigger", "last_state", "last_error", "auto_restore", "signature_verified", "files", "excludes"];
  return [...new Set(rows(values).flatMap((v) => Object.keys(v)))]
    .filter(
      (k) =>
        ![
          "password",
          "token",
          "start_time",
          "site_ids",
          "before",
          "after",
          "can_drill",
          "directory",
        ].includes(k),
    )
    .slice(0, 14);
}
function choose(row: Record<string, any>) {
  if(!row||typeof row!=='object'||Array.isArray(row))return;
  if ("can_terminate" in row && !row.can_terminate) return;
  if (props.id === "nfs-manager" && row.mount_error) return;
  if (props.id === "disk-analysis") {
    const selected=diskFileSelection(row);if(selected)emit("select",selected);
    return;
  }
  emit("select", { ...row, resource_id: row.resource_id || row.id, site_ids: row.site_ids });
}
function chartRows(values: any, key: string) {
  return Object.entries(values)
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) =>
      key === "hours"
        ? a.name.localeCompare(b.name)
        : Number(b.value) - Number(a.value),
    )
    .slice(0, 100);
}
function directory(name: string) {
  if(props.id!=='disk-analysis')return;
  const selected=diskDirectorySelection(props.report.path,name);if(selected)emit("select",selected);
}
function mobileDownloadURL(item: unknown): string | undefined {
  const originalLegacy = props.report.legacy_pwa_installation === true
    && ["1.0", "1.0-compat1", "1.1.0", "1.2.0", "1.3.0"].includes(props.report.version)
    && props.report.native_package_version === "1.3.2";
  const web140 = props.report.version === "1.4.0" && props.report.native_package_version === "1.3.3" && props.report.web_management === true;
  return mobileArtifactURL(originalLegacy ? "1.3.2" : web140 ? "1.3.3" : props.report.version, item);
}
</script>
<template>
  <ThreatIDSReport v-if="id === 'network-threat-detection' && report.capture_state" :report="report" />
  <DailyReportSummary v-else-if="id==='daily-report' && dailySnapshot(report)" :report="report" />
  <PlatformHealthReport v-else-if="id==='platform-ops' && report.hosts !== undefined" :report="report" @select="choose" />
  <PHPFindingsReport v-else-if="id === 'php-code-security' && report.findings !== undefined"
    :report="report" :sites="sites" :busy="busy" :exception-controls="phpExceptionControls"
    @review="choose" @exception="emit('phpException', $event)" />
  <div v-else class="functional-report">
    <el-alert v-if="id==='daily-report' && report.report_contents_verified===false" type="info" :closable="false" title="目录只核对日期、记录时间和字节数；未据此宣称报告内容完整。选择日期后再严格读取原报告。" />
    <el-alert
      v-if="report.partial"
      type="warning"
      :title="id==='task-manager' ? '进程列表达到采样或展示上限，属于部分结果，不能据此判断全部进程状态。' : '这是有界采样或扫描的部分结果，不能据此认定全部数据已核对。'"
      :closable="false"
    />
    <el-alert
      v-if="report.report_limited"
      type="info"
      title="明细展示有上限；完整复制、冲突、变更或恢复数量见计数，不代表扫描失败。"
      :closable="false"
    />
    <p v-if="report.scope" class="report-scope">{{ report.scope }}</p>
    <section v-if="id === 'files-sync' && report.backup_maintenance" class="diagnosis-check" aria-label="原备份归档与摘要核对">
      <h4>原备份归档与摘要核对</h4>
      <dl><template v-for="(value,key) in report.backup_maintenance" :key="key"><dt>{{ names[String(key)] || key }}</dt><dd>{{ format(String(key),value) }}</dd></template></dl>
    </section>
    <StatisticsHistoryCoverage v-if="id === 'website-statistics-v2'" :report="report" />
    <StatisticsArchiveInventory v-if="id === 'website-statistics-v2'" :report="report" />
    <el-alert v-if="id === 'website-statistics-v2' && statisticsHistoryNotice(report)"
      type="warning" :title="statisticsHistoryNotice(report)" :closable="false" />
    <el-alert v-if="id === 'website-statistics-v2' && (!report.history_worker_fresh || report.history_worker_error)"
      type="warning" :title="report.history_worker_error || '后台采集尚未核对或状态已过期；本次手动读取成功不代表后台正在持续采集。'" :closable="false" />
    <section v-if="id === 'mobile-pwa' && Array.isArray(report.mobile_downloads)" class="mobile-downloads">
      <p v-if="report.version==='1.4.0' && report.native_package_version==='1.3.3' && report.web_management===true" class="report-scope">原生客户端版本：1.3.3。网页工作区版本：1.4.0。</p>
      <article v-for="item in report.mobile_downloads" :key="item.filename" class="diagnosis-check">
        <h4>{{ item.name }} <el-tag>{{ item.platform }}</el-tag></h4>
        <p>{{ item.state }}</p>
        <p><code>SHA-256: {{ item.sha256 }}</code></p>
        <a v-if="mobileDownloadURL(item)" :href="mobileDownloadURL(item)" target="_blank" rel="noopener noreferrer" class="el-button el-button--primary" :aria-label="`下载${item.name}`">下载交付包</a>
        <p v-else role="status" class="report-scope">交付物与报告版本或内置发布清单不一致，下载入口已停用；请刷新报告或升级签名面板。</p>
      </article>
    </section>
    <div v-if="metrics.length" class="report-metrics">
      <div v-for="[key, value] in metrics" :key="key">
        <span>{{ reportLabel(key) }}</span
        ><strong>{{ format(key, value) }}</strong>
      </div>
    </div>
    <AnalyticsLatencyReport v-if="analytics && report.latency !== undefined" :report="report.latency" />
    <AnalyticsGeographyReport v-if="analytics && report.geography !== undefined" :report="report.geography" />
    <el-alert v-if="analytics && report.geography_error" type="warning" :closable="false" :title="String(report.geography_error)" />
    <SiteDiagnosisBatch v-if="id === 'site-diagnosis' && Object.hasOwn(report,'diagnoses')" :report="report">
      <template #default="{ report: siteReport }"><AppModuleReport id="site-diagnosis" :report="siteReport" /></template>
    </SiteDiagnosisBatch>
    <template v-if="report.checks">
      <section
        v-for="[key, value] in checks"
        :key="key"
        class="diagnosis-check"
      >
        <h4>
          {{ id === 'site-diagnosis' ? siteDiagnosisCheckLabels[String(key)] || '未知检查项' : names[String(key)] || key }}
          <el-tag v-if="id === 'site-diagnosis' && Object.hasOwn(diagnosticVerdicts, value.verdict)"
            :type="diagnosticVerdicts[value.verdict as keyof typeof diagnosticVerdicts].type"
          >{{ diagnosticVerdicts[value.verdict as keyof typeof diagnosticVerdicts].label }}</el-tag>
          <el-tag
            v-else-if="
              typeof value.ok === 'boolean' || typeof value.valid === 'boolean'
            "
            :type="(value.ok ?? value.valid) ? 'success' : 'danger'"
            >{{ (value.ok ?? value.valid) ? "通过" : "需处理" }}</el-tag
          >
        </h4>
        <p v-if="id === 'site-diagnosis' && value.detail">{{ value.detail }}</p>
        <dl>
          <template v-for="(v, k) in value" :key="k"
            ><template v-if="id !== 'site-diagnosis' || !['verdict','detail','ok','valid'].includes(String(k))">
              <dt>{{ id === 'site-diagnosis' && k === 'scan' ? '文件抽查明细' : names[String(k)] || k }}</dt>
              <dd><SiteDiagnosisFileScan v-if="id === 'site-diagnosis' && k === 'scan'" :value="v" :failed="value.verdict === 'fail'" /><template v-else>{{ format(String(k), v) }}</template></dd>
            </template></template>
        </dl>
      </section>
    </template>
    <el-tabs
      v-if="analytics || distributions.length"
      class="report-distributions"
    >
      <el-tab-pane
        v-for="[key, values] in distributions"
        :key="key"
        :label="reportLabel(key)"
      >
        <div v-if="id === 'disk-analysis'" class="disk-table-scroll" role="region" :aria-label="reportLabel(key)" tabindex="0">
          <table class="disk-report-table">
            <caption class="disk-table-caption">{{ reportLabel(key) }}（逻辑大小，按路径累计）</caption>
            <thead><tr><th scope="col">{{ key === 'directories' ? '目录（点击下钻）' : '项目' }}</th><th scope="col">逻辑大小</th></tr></thead>
            <tbody><tr v-for="row in chartRows(values, key)" :key="row.name">
              <td>
                <button v-if="key === 'directories' && diskDirectorySelection(report.path, row.name)" type="button" class="disk-path-button" @click="directory(row.name)">{{ row.name }}</button>
                <span v-else>{{ row.name }}</span>
                <el-tag v-if="key === 'directories' && !diskDirectorySelection(report.path, row.name)" type="info" size="small">仅统计，不能下钻</el-tag>
              </td>
              <td>{{ format('bytes', row.value) }}</td>
            </tr></tbody>
          </table>
        </div>
        <el-table
          v-else
          :data="chartRows(values, key)"
          max-height="340"
          stripe
          @row-click="
            (row: any) =>
              id === 'disk-analysis' && key === 'directories'
                ? directory(row.name)
                : undefined
          "
          ><el-table-column
            prop="name"
            :label="key === 'directories' ? '目录（点击下钻）' : '项目'"
            min-width="230"
          ><template #default="{row}"><span>{{row.name}}</span><el-tag v-if="id==='disk-analysis'&&key==='directories'&&!diskDirectorySelection(report.path,row.name)" type="info" size="small">仅统计，不能下钻</el-tag></template></el-table-column><el-table-column label="数量 / 大小" width="150"
            ><template #default="{ row }">{{
              format(id === "disk-analysis" ? "bytes" : "count", row.value)
            }}</template></el-table-column
          ></el-table
        >
      </el-tab-pane>
    </el-tabs>
    <section v-for="[key, values] in groups" :key="key" class="report-group">
      <h4>
        {{ reportLabel(key) }}
        <small
          >{{ values.length }} 项{{
            !(id === 'pure-ftpd' && key === 'users') && values.length > (id==='task-manager'?500:200) ? `，只展示前 ${id==='task-manager'?500:200} 项` : ""
          }}</small
        >
      </h4>
      <div v-if="values.length && searchableFields(values,key).length" class="load-balance-entry-filter">
        <el-input v-model="reportSearch[key]" maxlength="128" clearable aria-label="筛选当前清单"
          :placeholder="'筛选' + searchableFields(values,key).map(field => reportLabel(field)).join('、')" />
        <span role="status">{{ rows(values,key).length }} / {{ Math.min(values.length,200) }}</span>
      </div>
      <div v-if="id==='task-manager'&&key==='processes'" class="task-snapshot-filter" role="region" aria-label="筛选当前进程快照">
        <el-input v-model="taskQuery" aria-label="筛选当前快照的进程名称或 PID" placeholder="进程名称或 PID（当前快照）" maxlength="128" clearable />
        <el-select v-model="taskState" clearable aria-label="进程状态" placeholder="全部状态" style="width: 140px">
          <el-option v-for="state in taskStates" :key="state" :value="state" :label="state" />
        </el-select>
        <el-popover placement="bottom" trigger="click" :width="200">
          <template #reference><el-button>设置表头</el-button></template>
          <div v-for="field in taskProcessColumns(values)" :key="field">
            <el-checkbox :model-value="!hiddenProcessColumns.includes(field)" :disabled="['name','pid','managed'].includes(field)"
              @change="toggleProcessColumn(field)">{{ reportLabel(field) }}</el-checkbox>
          </div>
          <el-button link @click="hiddenProcessColumns = []">恢复全部列</el-button>
        </el-popover>
        <el-checkbox v-model="taskManagedOnly">仅云栈受管进程（包括不可终止项）</el-checkbox>
        <p v-if="values.some((item: any) => item?.tcp_established != null)">已建立 TCP 仅统计最后一次采样中归属唯一的连接。</p>
        <p v-if="values.some((item: any) => item?.tcp_sample_count)">上下行仅统计两次采样均存在且归属唯一的 TCP 连接。未匹配的连接不计入。</p>
        <p v-if="taskSample" aria-label="进程采样时间">采样时间 {{ formatPanelDateTime(taskSample.sampled_at) }} · 采样窗口 {{ taskSample.sample_interval_ms }} 毫秒</p>
        <el-button :disabled="!taskExport?.exported_processes" @click="downloadTaskSnapshot">下载筛选结果（JSON）</el-button>
        <p role="status">当前筛选 {{taskProcessRows(values,taskQuery,taskManagedOnly,taskState).length}} / {{Math.min(values.length,500)}} 条；仅筛选已返回快照，不重新采样，不代表全部进程。点击“刷新报告”核对最新状态。</p>
      </div>
      <div v-if="id==='load-balance' && key==='http_health' && values.length" class="load-balance-entry-filter">
        <el-input v-model="probeQuery" aria-label="搜索监控节点" placeholder="入口域名、节点或检查地址" clearable maxlength="253"/>
        <el-select v-model="probeFilter" aria-label="筛选节点状态" style="width:130px">
          <el-option v-for="label in ['全部状态','正常','异常','已过期','未运行','待核对','已摘除']" :key="label" :label="label" :value="label"/>
        </el-select>
        <el-checkbox v-model="probeDetails">检查明细</el-checkbox>
        <span role="status">{{probes.length}} / {{values.length}} 个节点</span>
      </div>
      <div v-if="id === 'load-balance' && key === 'entries' && values.length" class="load-balance-entry-filter">
        <el-input v-model="loadBalanceEntryQuery" aria-label="筛选负载均衡入口" placeholder="域名、端口、节点 IP 或关联站点" maxlength="253" clearable />
        <el-select v-model="entryFilter" aria-label="入口类型" style="width:145px">
          <el-option label="全部入口" value="all"/><el-option label="HTTPS 后端" value="tls"/>
          <el-option label="已开健康检查" value="health"/><el-option label="含摘除节点" value="down"/><el-option label="含备用节点" value="backup"/>
        </el-select>
        <span role="status">{{ matchingLoadBalanceEntries.length }} / {{ values.length }} 个入口</span>
      </div>
      <div v-if="id === 'pure-ftpd' && key === 'users' && values.length" class="load-balance-entry-filter">
        <el-input v-model="ftpAccountQuery" aria-label="筛选 FTP 账户" placeholder="按用户名、站点名称或域名搜索" maxlength="253" clearable />
        <span role="status">{{ matchingFTPAccounts.length }} / {{ values.length }} 个账户</span>
      </div>
      <p v-if="!values.length">暂无记录。</p>
      <template
        v-else-if="
          key === 'sites' && typeof values[0] === 'object' && values[0].changes
        "
        ><section v-for="site in values" :key="site.site_id">
          <p>网站 {{ site.site_id }}</p>
          <AppModuleReport
            :id="id"
            :report="{
              changes: site.changes,
              restored: site.restored || [],
              changes_count: site.changes_count,
              restored_count: site.restored_count,
              report_limited: site.report_limited,
            }"
            @select="(row) => emit('select', { ...row, site_id: site.site_id })"
          /></section
      ></template>
      <div v-else-if="id === 'disk-analysis' && key === 'largest_files'" class="disk-table-scroll" role="region" aria-label="大文件分析结果，可横向滚动" tabindex="0">
        <table class="disk-report-table disk-files-table">
          <caption class="disk-table-caption">大文件分析结果（仅扫描范围内）</caption>
          <thead><tr><th scope="col">文件路径 / 查看目录</th><th scope="col">逻辑大小</th><th scope="col">该文件已分配块</th><th scope="col">硬链接数</th></tr></thead>
          <tbody><tr v-for="(row, rowIndex) in rows(values, key)" :key="rowIndex" @click="choose(row)">
            <td><button v-if="diskFileSelection(row)" type="button" class="disk-path-button" @click.stop="choose(row)">{{ row.path }}</button><span v-else>{{ row.path }}</span><el-tag v-if="!diskFileSelection(row)" type="info" size="small">仅统计，不能下钻</el-tag></td>
            <td>{{ format('bytes', row.bytes, row) }}</td>
            <td>{{ format('allocated_file_bytes', row.allocated_file_bytes, row) }}</td>
            <td>{{ format('link_count', row.link_count, row) }}</td>
          </tr></tbody>
        </table>
      </div>
      <el-table v-else-if="id==='load-balance' && key==='http_health' && !probeDetails"
        :data="probes.slice(0,200)" class="balance-entries" max-height="370" empty-text="暂无匹配节点">
        <el-table-column label="节点 / 入口" min-width="165"><template #default="{row}"><code>{{row.address}}</code><br>{{row.domain}}</template></el-table-column>
        <el-table-column label="检查状态" min-width="100"><template #default="{row}">
          <el-tag :type="probeStatus(row)==='正常'?'success':probeStatus(row)==='异常'?'danger':'info'">{{probeStatus(row)}}</el-tag>
          <div v-if="row.worker_error">{{row.worker_error}}</div>
        </template></el-table-column>
        <el-table-column label="流量" width="88"><template #default="{row}">{{row.traffic_excluded===true?'已摘除':row.traffic_excluded===false?'未摘除':'待核对'}}</template></el-table-column>
        <el-table-column label="最近探测" min-width="124"><template #default="{row}">{{row.http_status ? 'HTTP '+row.http_status : '—'}}<br>{{row.checked_at && Number.isFinite(row.latency_ms) ? row.latency_ms+' ms' : '—'}}</template></el-table-column>
        <el-table-column label="检查时间" min-width="146"><template #default="{row}">{{row.checked_at ? format('checked_at',row.checked_at,row) : '—'}}</template></el-table-column>
        <el-table-column label="操作" width="76" fixed="right"><template #default="{row}"><el-button link type="primary" @click="choose(row)">管理</el-button></template></el-table-column>
      </el-table>
      <el-table v-else-if="id==='load-balance' && key==='entries'" :data="rows(values,key)" empty-text="当前筛选没有匹配的入口" class="balance-entries">
        <el-table-column type="expand">
          <template #default="{row}">
            <div class="balance-detail">
              <p>关联站点 {{ row.configured_sites || '—' }} · 配置修订 {{row.revision}} · 路由序号 {{row.routing_sequence}}</p>
              <p v-for="node in row.nodes" :key="node.address"><code>{{ node.address }}</code> · {{node.backup?'备用':'主节点'}} · 权重 {{node.weight}}</p>
              <p>已摘除 {{row.excluded_nodes}}</p>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="入口 / 监听" min-width="160"><template #default="{row}"><strong>{{row.domain}}</strong><br><code>127.0.0.1:{{row.port}}</code></template></el-table-column>
        <el-table-column label="后端 / 策略" min-width="132"><template #default="{row}">{{row.backend_protocol}}<br>{{row.sticky?'IP 粘滞':'加权轮询'}}</template></el-table-column>
        <el-table-column label="节点" min-width="96"><template #default="{row}">{{row.nodes?.length ?? '—'}} 个<br><el-tag v-if="row.excluded_nodes!=='无'" type="warning">有摘除</el-tag></template></el-table-column>
        <el-table-column label="健康检查" min-width="108"><template #default="{row}">{{row.http_health_enabled ? row.automatic_traffic_changes ? '自动摘除' : '仅检查' : '未启用'}}</template></el-table-column>
        <el-table-column label="操作" width="74" fixed="right"><template #default="{row}"><el-button link type="primary" @click="choose(row)">编辑</el-button></template></el-table-column>
      </el-table>
      <el-table
        v-else
        :data="rows(values,key)"
        :empty-text="id === 'pure-ftpd' && key === 'users' ? '当前筛选没有匹配的 FTP 账户' :
          id === 'load-balance' && key === 'entries' ? '当前筛选没有匹配的入口' : '暂无匹配记录'"
        stripe
        max-height="370"
        @row-click="choose"
      >
        <el-table-column
          v-for="column in columns(values, key)"
          :key="column"
          :prop="column"
          :label="reportLabel(column)"
          :sortable="
            (id === 'task-manager' && ['pid', 'name', 'state', 'threads', 'effective_uid', 'tcp_established', 'tcp_sample_count', 'tcp_upload', 'tcp_download'].includes(column)) || [
              'cpu_percent',
              'memory',
              'read_rate',
              'write_rate',
              'bytes',
              'requests',
              'seconds',
            ].includes(column)
          "
          :min-width="
            column.startsWith('nfs_') ? 170 : id==='task-manager'&&column==='name' ? 160 : ['path', 'evidence', 'url', 'source', 'unit_usage', 'configured_sites'].includes(column) ? 220 : 100
          "
          show-overflow-tooltip
          ><template v-if="id === 'nfs-manager' && key === 'mounts' && column === 'state'" #header>服务单元</template>
          <template #default="{ row }">{{
            id === 'nfs-manager' && key === 'mounts' && column === 'actual_mounted'
              ? row.actual_mounted === true ? '已验证' : row.mount_error ? '需核对' : '未挂载'
              : id === 'nfs-manager' && key === 'mounts' && column === 'port'
                ? row.port || 2049
                : ((id === 'file-monitor' && key === 'policies') || (id === 'pure-ftpd' && key === 'users')) && column === 'site_id'
              ? monitorSiteNames.get(row.site_id) || row.site_id
              : id === 'file-monitor' && key === 'policies' && column === 'enabled'
                ? row.enabled === true ? '启用' : row.enabled === false ? '暂停' : '待核对'
                : column === 'unit_usage' && row.unit_usage
                  ? [
                      'PID ' + row.unit_usage.main_pid,
                      row.unit_usage.uptime_seconds === undefined ? '' : '运行 ' + format('seconds',row.unit_usage.uptime_seconds) + ' 秒',
                      row.unit_usage.service_restarts === undefined ? '' : '服务自动重启 ' + row.unit_usage.service_restarts + ' 次',
                      row.unit_usage.tasks === undefined ? '' : row.unit_usage.tasks + ' 个任务',
                      row.unit_usage.memory_bytes === undefined ? '' : format('bytes', row.unit_usage.memory_bytes) + ' 内存',
                      row.unit_usage.cpu_seconds === undefined ? '' : format('seconds', row.unit_usage.cpu_seconds) + ' 秒 CPU 累计',
                    ].filter(Boolean).join(' · ')
                  : format(column, row[column], row)
          }}</template></el-table-column
        >
        <el-table-column
          v-if="
            [
              'processes',
              'users',
              'apps',
              'configuration_transactions',
              'mounts',
              'exports',
              'hosts',
              'tokens',
              'changes',
              'largest_files',
              'nodes',
              'plans',
              'remote_plans',
              'policies',
            ].includes(key)
          "
          label="选择操作"
          fixed="right"
          :width="id === 'file-monitor' && key === 'policies' && policyControls !== undefined ? 210 : 110"
          ><template #default="{ row }"
            ><el-button
              size="small"
              :disabled="
                (key === 'processes' && !row.can_terminate) ||
                row.can_drill === false
              "
              @click.stop="choose(row)"
              >{{
                key === "processes"
                  ? "选择终止"
                  : id === "nfs-manager" && key === "mounts"
                    ? "选择卸载"
                  : id === "disk-analysis"
                    ? "查看目录"
                    : id === "file-monitor" && key === "policies" ? "编辑设置" : "填入表单"
              }}</el-button>
            <el-button
              v-if="id === 'file-monitor' && key === 'policies' && policyControls !== undefined"
              size="small"
              :disabled="!policyControls || !Number.isSafeInteger(row.revision) || row.revision < 1 || typeof row.enabled !== 'boolean' || (!row.enabled && row.signature_verified !== true)"
              @click.stop="emit('changePolicy', row)"
            >{{ row.enabled ? '暂停监控' : '恢复监控' }}</el-button>
          </template
          ></el-table-column
        >
      </el-table>
      <el-pagination v-if="id === 'pure-ftpd' && key === 'users' && matchingFTPAccounts.length > ftpAccountsPerPage"
        v-model:current-page="ftpAccountPage" :page-size="ftpAccountsPerPage" :total="matchingFTPAccounts.length"
        layout="prev, pager, next" aria-label="FTP 账户分页" />
    </section>
    <dl v-if="info.length" class="report-info">
      <template v-for="[key, value] in info" :key="key"
        ><dt>{{ reportLabel(key) }}</dt>
        <dd>{{ format(key, value) }}</dd></template
      >
    </dl>
    <el-alert
      v-if="report.token"
      type="warning"
      title="只读令牌仅在生成时显示。请妥善保存，不要分享截图或报告。"
      :closable="false"
    />
    <el-input
      v-if="report.token"
      :model-value="report.token"
      type="password"
      show-password
      readonly
      aria-label="新生成的只读令牌"
    />
    <details v-if="!report.token">
      <summary>查看原始诊断数据</summary>
      <pre>{{ JSON.stringify(report, null, 2) }}</pre>
    </details>
  </div>
</template>
<style scoped>
.balance-detail {padding:0 16px;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.balance-entries {font-variant-numeric:tabular-nums}
.disk-table-scroll {
  max-width: 100%;
  max-height: 370px;
  overflow: auto;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
}
.disk-report-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 13px;
  color: #243247;
}
.disk-files-table { min-width: 700px; }
.disk-table-caption { padding: 10px; text-align: left; color: #657181; font-size: 12px; }
.disk-report-table th, .disk-report-table td { padding: 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
.disk-report-table th { background: #f8fafc; }
.disk-report-table tbody tr:nth-child(even) { background: #f8fafc; }
.disk-report-table td:first-child { min-width: 180px; overflow-wrap: anywhere; }
.disk-report-table td:not(:first-child) { white-space: nowrap; }
.disk-report-table .el-tag { margin: 4px; }
.disk-path-button { border: 0; background: none; padding: 0; color: #087f5b; text-align: left; overflow-wrap: anywhere; cursor: pointer; font: inherit; }
.disk-path-button:hover { text-decoration: underline; }
.disk-path-button:focus-visible, .disk-table-scroll:focus-visible { outline: 2px solid #087f5b; outline-offset: 2px; }
.report-metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 10px;
  margin: 14px 0;
}
.report-metrics > div {
  padding: 14px;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  background: #f8fafc;
}
.report-metrics span {
  display: block;
  color: #657181;
  font-size: 12px;
}
.report-metrics strong {
  display: block;
  margin-top: 6px;
  font-size: 20px;
  color: #243247;
}
.report-scope {
  font-size: 12px;
  color: #657181;
}
.report-group,
.diagnosis-check {
  margin-top: 18px;
}
.load-balance-entry-filter {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin-bottom: 12px;
}
.load-balance-entry-filter .el-input { width: min(100%, 300px); }
.report-group small {
  font-weight: normal;
  color: #758094;
}
h4 {
  font-size: 14px;
  margin: 12px 0;
}
.report-info,
dl {
  display: grid;
  grid-template-columns: 140px 1fr;
  gap: 6px;
  font-size: 12px;
}
dt {
  color: #657181;
}
dd {
  margin: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  max-height: 220px;
  overflow: auto;
}
details {
  margin-top: 20px;
  color: #657181;
  font-size: 12px;
}
pre {
  max-height: 300px;
  overflow: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #f5f7fa;
  padding: 12px;
}
.functional-report {
  min-width: 0;
}
.task-snapshot-filter {
  display: grid;
  gap: 8px;
  margin: 12px 0;
  max-width: 100%;
}
.task-snapshot-filter .el-input { max-width: 360px; }
.task-snapshot-filter .el-checkbox { height: auto; white-space: normal; }
.task-snapshot-filter p { margin: 0; font-size: 12px; color: #657181; overflow-wrap: anywhere; }
.report-distributions {
  max-width: 100%;
}
@media (max-width: 600px) {
  .report-info,
  dl {
    grid-template-columns: 1fr;
  }
  .report-metrics {
    grid-template-columns: 1fr 1fr;
  }
}
</style>
