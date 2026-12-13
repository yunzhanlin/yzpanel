<script setup lang="ts">
import {airy} from './appearance'

import { formatPanelDate, formatPanelDateTime } from "./panelTime";
import SSHConfigurationManager from "./SSHConfigurationManager.vue";
import PanelIcon from "./PanelIcon.vue";
import { securityReadSummary } from "./securityReadState";
import { rootLoginLabel, authenticationLabel, sshBanSummary, type SSHJailPolicy } from "./serverSummary";
import NetworkPolicyManager from "./NetworkPolicyManager.vue";
import FirewallRules from "./FirewallRules.vue";
import SSHAuthJournal from "./SSHAuthJournal.vue";
import { firstOverlap, ruleDiff, ruleProblem, type Rule } from "./firewallRules";
import { computed, nextTick, onMounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";

interface Config {
  enabled: boolean;
  default_action: "accept" | "drop";
  rules: Rule[];
  revision: number;
  updated_at: string;
}
interface Status {
  available: boolean;
  active: boolean;
  pending: boolean;
  change_id?: string;
  deadline?: number;
  detail: string;
}
interface Page {
  config: Config;
  status: Status;
}
interface SSH {
  available: boolean;
  active: boolean;
  enabled: boolean;
  ports: number[];
  password_authentication: string;
  permit_root_login: string;
  pubkey_authentication: string;
  max_auth_tries: number;
  x11_forwarding: string;
  allow_tcp_forwarding: string;
  warnings: string[];
  checked_at: string;
}
interface Apply {
  change_id: string;
  deadline: number;
  config: string;
}
interface Certificate {
  id: string;
  name: string;
  domains: string[];
  issuer: string;
  not_after: string;
  status: string;
  references: number;
}
interface LoginEvent {
  id: number;
  username: string;
  ip: string;
  result: string;
  created_at: string;
}
interface ScanFinding { path: string; rule: string; severity: string; description: string }
interface ScanSite { site_id: string; domain: string; status: string; error?: string; findings: ScanFinding[] }
interface ScanReport { scanned_at: string; partial: boolean; sites: ScanSite[] }
interface Fail2banJail extends SSHJailPolicy { currently_banned: number; total_banned: number; banned_ips: string[] }
interface Fail2banStatus { installed: boolean; active: boolean; jails: Fail2banJail[]; detail?: string }

const sshConfigurationManager=ref<InstanceType<typeof SSHConfigurationManager>>();
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  banPolicyLoading?: boolean;
}>();
const emit = defineEmits<{ navigate: [view: string]; "edit-ssh-ban-policy": [] }>();
const page = ref<Page | null>(null),
  ssh = ref<SSH | null>(null),
  certificates = ref<Certificate[]>([]),
  loginEvents = ref<LoginEvent[]>([]),
  certificatesReady = ref(false),
  loginEventsReady = ref(false),
  scanReady = ref(false),
  scanReadPending = ref(true),
  fail2banReady = ref(false),
  fail2banLoading = ref(false),
  sourceErrors = ref<string[]>([]),
  scanReport = ref<ScanReport>({ scanned_at: "", partial: false, sites: [] }),
  fail2ban = ref<Fail2banStatus>({ installed: false, active: false, jails: [] }),
  scanBusy = ref(false),
  scanOpen = ref(false),
  scanListOpen = ref(false),
  scanListPage = ref(1),
  banListOpen = ref(false),
  banListPage = ref(1),
  suggestionListOpen = ref(false),
  alertListOpen = ref(false),
  alertListPage = ref(1),
  loginLogOpen = ref(false),
  selectedScan = ref<ScanSite | null>(null);
let scanRevision = 0;
let scanReadInFlight = false;
const loading = ref(false),
  readSettled = ref(false),
  saving = ref(false),
  readError = ref(""),
  preview = ref(""),
  previewOpen = ref(false),
  editorOpen = ref(false),
  pending = ref<Apply | null>(null);
const draft = ref<Config>({
  enabled: false,
  default_action: "accept",
  rules: [],
  revision: 1,
  updated_at: "",
});
const hostAdmin = ref(false);
const section = ref("overview");
const sections = computed(() => [
  ["overview","安全概览"], ["firewall","系统防火墙"],
  ...(hostAdmin.value ? [["forward","端口转发"],["regions","地区封禁"]] : []), ["bans","IP 封禁"],
  ...(hostAdmin.value ? [["ssh","SSH 管理"]] : []), ["login","面板登录"], ["scan","网站扫描"],
]);
watch(sections, items => { if (!items.some(([key]) => key === section.value)) section.value = "overview"; });
const search = ref(""), category = ref("");
watch(section, () => { search.value = category.value = ""; });
const matches = (...values: string[]) => values.some(v => v.toLowerCase().includes(search.value.trim().toLowerCase()));
const loginRows = computed(() => loginEvents.value.filter(r => matches(r.ip, r.username) && (!category.value || category.value === r.result)));
const banRows = computed(() => allBannedAddresses.value.filter(r => matches(r.ip) && (!category.value || category.value === r.jail)));
const scanRows = computed(() => scanReport.value.sites.filter(r => matches(r.domain) && (!category.value || (category.value === "findings" ? r.findings.length : ["partial","unavailable"].includes(r.status)))));
const ruleList = ref<HTMLElement>();
const locked = computed(() => !!pending.value || !!page.value?.status.pending || saving.value);
const problem = computed(() => ruleProblem(draft.value.rules));
const overlap = computed(() => problem.value ? undefined : firstOverlap(draft.value.rules));
const changes = computed(() => {
  const base = committedFirewall.value, next = draft.value;
  const result = ruleDiff(base.rules, next.rules);
  if (base.default_action !== next.default_action) result.unshift("未匹配流量改为" + (next.default_action === "drop" ? "拒绝" : "允许"));
  if (base.enabled !== next.enabled) result.unshift(next.enabled ? "启用主机拦截" : "关闭主机拦截");
  return result;
});
const deadlineText = computed(() =>
  pending.value
    ? new Date(pending.value.deadline * 1000).toLocaleTimeString("zh-CN", {
        hour12: false,
      })
    : "",
);
const sshBan = computed(() => sshBanSummary(fail2ban.value, fail2banReady.value, fail2banLoading.value));
const committedFirewall = computed<Config>(() => page.value?.config || { enabled: false, default_action: "accept", rules: [], revision: 0, updated_at: "" });
const openRiskCount = computed(() => {
  const ranges: Record<"tcp" | "udp", Array<[number, number]>> = { tcp: [], udp: [] };
  for (const rule of committedFirewall.value.rules) {
    if (rule.enabled && rule.action === "accept" && ["0.0.0.0/0", "::/0"].includes(rule.source)
      && ["tcp", "udp"].includes(rule.protocol) && rule.port_from >= 1 && rule.port_to >= rule.port_from && rule.port_to <= 65535)
      ranges[rule.protocol].push([rule.port_from, rule.port_to]);
  }
  let count = 0;
  for (const protocol of ["tcp", "udp"] as const) {
    const sorted = ranges[protocol].sort((a, b) => a[0] - b[0]);
    let start = -1, end = -1;
    const add = () => {
      if (start < 0) return;
      count += end - start + 1;
      if (protocol === "tcp")
        count -= [22, 80, 443, ...(ssh.value?.ports || [])].filter((port, index, all) => all.indexOf(port) === index && port >= start && port <= end).length;
    };
    for (const [from, to] of sorted) {
      if (from > end + 1) { add(); start = from; end = to; }
      else end = Math.max(end, to);
    }
    add();
  }
  return count;
});
const attentionCerts = computed(() => certificates.value.filter((c) => c.status !== "valid").length);
const expiringCerts = computed(
  () =>
    certificates.value.filter(
      (c) => c.status === "expiring" || c.status === "expired",
    ).length,
);
const notYetValidCerts = computed(() => certificates.value.filter((c) => c.status === "not_yet_valid").length);
const unknownCerts = computed(() => certificates.value.filter((c) => !["valid", "expiring", "expired", "not_yet_valid"].includes(c.status)).length);
const scanRiskCount = computed(() => scanReport.value.sites.reduce((count, site) => count + site.findings.length, 0));
const totalBanned = computed(() => fail2ban.value.jails.reduce((count, jail) => count + jail.total_banned, 0));
const fail2banReadText = computed(() => fail2banLoading.value ? "读取中" : !fail2banReady.value ? (fail2ban.value.detail || "封禁状态暂不可用") : fail2ban.value.active ? (fail2ban.value.jails.length ? `${fail2ban.value.jails.length} 个 Jail 运行中` : "服务运行中 · 未启用 Jail") : (fail2ban.value.detail || "Fail2ban 未运行"));
const allBannedAddresses = computed(() => fail2ban.value.jails.flatMap((jail) => jail.banned_ips.map((ip) => ({ jail: jail.name, ip }))));
const bannedAddresses = computed(() => allBannedAddresses.value.slice(0, 5));
const pagedBannedAddresses = computed(() => allBannedAddresses.value.slice((banListPage.value - 1) * 20, banListPage.value * 20));
const pagedScanSites = computed(() => scanReport.value.sites.slice((scanListPage.value - 1) * 10, scanListPage.value * 10));
// These ports match the executor's fixed nftables rule, even when the
// configurable firewall policy is in allow mode.
const fixedFirewallRows = [
  { protocol: "TCP", port: "22", source: "任意来源", policy: "固定允许", note: "预留 SSH 端口" },
  { protocol: "TCP", port: "80", source: "任意来源", policy: "固定允许", note: "网站 HTTP" },
  { protocol: "TCP", port: "443", source: "任意来源", policy: "固定允许", note: "网站 HTTPS" },
  { protocol: "全部", port: "全部", source: "本机回环", policy: "固定允许", note: "面板管理与本机救援" },
];
const riskPortsAssessable = computed(() => !!page.value && committedFirewall.value.enabled && committedFirewall.value.default_action === "drop");
const suggestions = computed(() => {
  const rows: string[] = [];
  if (page.value && (!committedFirewall.value.enabled || committedFirewall.value.default_action === "accept"))
    rows.push("防火墙当前为允许模式，建议核对后启用基础拦截策略");
  if (openRiskCount.value)
    rows.push(`检测到 ${openRiskCount.value} 个公网开放的非常用端口`);
  if (ssh.value?.warnings?.length) rows.push(...ssh.value.warnings);
  if (expiringCerts.value)
    rows.push(`${expiringCerts.value} 张证书已过期或即将到期`);
  if (notYetValidCerts.value)
    rows.push(`${notYetValidCerts.value} 张证书尚未生效`);
  if (unknownCerts.value)
    rows.push(`${unknownCerts.value} 张证书状态需要核对`);
  if (scanRiskCount.value) rows.push(`${scanRiskCount.value} 项网站目录安全线索需要核对`);
  return rows;
});
const allSecurityAlerts = computed(() => {
  const denied = loginEvents.value.filter((item) => item.result !== "success").map((item) => ({
    title: item.result === "rate_limited" ? "面板登录触发限流" : "面板登录失败",
    detail: `${item.ip} · ${item.username}`,
    time: item.created_at,
    severity: "danger",
  }));
  const config = suggestions.value.map((item) => ({ title: item, detail: "当前配置", time: "", severity: "warning" }));
  return [...denied, ...config];
});
const securityAlerts = computed(() => allSecurityAlerts.value.slice(0, 5));
const unavailableSources = computed(() => !scanReady.value && !scanReadPending.value
  ? [...sourceErrors.value, "网站扫描"] : sourceErrors.value);
const error = computed(() => readError.value || (unavailableSources.value.length
  ? `部分安全数据暂不可用：${unavailableSources.value.join("、")}` : ""));
const securityReadGaps = computed(() => {
  const gaps = [...unavailableSources.value];
  if (scanReadPending.value && !scanReady.value) gaps.push("正在读取网站扫描记录");
  if (fail2banLoading.value) gaps.push("正在读取 Fail2ban");
  else if (!fail2banReady.value) gaps.push("Fail2ban");
  if (page.value && !page.value.status.available) gaps.push("防火墙运行状态暂不可用");
  if (ssh.value && !ssh.value.available) gaps.push("SSH 配置暂不可用");
  if (scanReady.value && !scanReport.value.scanned_at) gaps.push("网站尚未执行扫描");
  else if (scanReady.value && scanReport.value.partial) gaps.push("网站扫描结果未完成");
  return gaps;
});
const adviceRead = computed(() => securityReadSummary({ loading: loading.value, settled: readSettled.value, gaps: securityReadGaps.value, count: suggestions.value.length, kind: "advice" }));
const alertsRead = computed(() => securityReadSummary({ loading: loading.value, settled: readSettled.value, gaps: securityReadGaps.value, count: allSecurityAlerts.value.length, kind: "alerts" }));
const pagedSecurityAlerts = computed(() => allSecurityAlerts.value.slice((alertListPage.value - 1) * 20, alertListPage.value * 20));
function clone(v: Config) {
  draft.value = JSON.parse(JSON.stringify(v));
}
let focusIndex: number | undefined;
function openEditor(index?: number) {
  if (!page.value || locked.value) return;
  clone(page.value.config);
  focusIndex = index;
  editorOpen.value = true;
}
function locateRule(index?: number) {
  if (index === undefined) return;
  const row = ruleList.value?.querySelectorAll<HTMLElement>(".rule-row")[index];
  row?.scrollIntoView({block:"nearest"});
  row?.querySelector<HTMLInputElement>('input[aria-label="规则名称"]')?.focus({preventScroll:true});
}
function batchRules(indices: number[], enabled: boolean) {
  if (!page.value || locked.value) return;
  openEditor(indices[0]);
  for (const i of indices) if (draft.value.rules[i]) draft.value.rules[i].enabled = enabled;
}
function moveRule(index: number, offset: number) {
  const list = draft.value.rules;
  const to = index + offset;
  if (to < 0 || to >= list.length) return;
  list.splice(to,0,...list.splice(index,1));
  nextTick(() => locateRule(to));
}
function addRule() {
  if (draft.value.rules.length >= 100) return;
  draft.value.rules.push({
    id: "",
    name: "新规则",
    protocol: "tcp",
    source: "0.0.0.0/0",
    port_from: 8080,
    port_to: 8080,
    action: "accept",
    enabled: true,
  });
  focusIndex = draft.value.rules.length - 1;
  nextTick(() => locateRule(focusIndex));
}
function removeRule(index: number) {
  draft.value.rules.splice(index, 1);
}
async function refresh() {
  if (loading.value || editorOpen.value) return;
  loading.value = true;
  const banRead = refreshFail2ban();
  const scanRead = readSiteScan();
  readError.value = "";
  try {
    const [f, s, c, events, account] = await Promise.allSettled([
      props.api<Page>("/security/firewall"),
      props.api<SSH>("/security/ssh"),
      props.api<Certificate[]>("/certificates"),
      props.api<LoginEvent[]>("/security/login-events"),
      props.api<{host_admin?: boolean}>("/me"),
    ]);
    hostAdmin.value = account.status === "fulfilled" && account.value?.host_admin === true;
    const unavailable: string[] = [];
    if (f.status === "fulfilled" && f.value?.status && Array.isArray(f.value.config?.rules)) {
      page.value = f.value;
      clone(f.value.config);
      if (!f.value.status.pending || pending.value?.change_id !== f.value.status.change_id) pending.value = null;
    }
    else { page.value = null; unavailable.push("防火墙"); }
    if (s.status === "fulfilled") ssh.value = s.value;
    else { ssh.value = null; unavailable.push("SSH"); }
    certificatesReady.value = c.status === "fulfilled";
    certificates.value = c.status === "fulfilled" ? c.value : [];
    if (!certificatesReady.value) unavailable.push("证书");
    loginEventsReady.value = events.status === "fulfilled";
    loginEvents.value = events.status === "fulfilled" ? events.value : [];
    if (!loginEventsReady.value) unavailable.push("登录记录");
    sourceErrors.value = unavailable;
  } catch (e) {
    hostAdmin.value = false;
    page.value = null;
    ssh.value = null;
    certificatesReady.value = loginEventsReady.value = false;
    certificates.value = [];
    loginEvents.value = [];
    sourceErrors.value = ["防火墙", "SSH", "证书", "登录记录"];
    readError.value = (e as Error).message;
  } finally {
    readSettled.value = true;
    loading.value = false;
  }
  await Promise.all([banRead, scanRead]);
}
async function readSiteScan() {
  if (scanReadInFlight) return;
  const revision = ++scanRevision;
  scanReadInFlight = true;
  scanReadPending.value = true;
  try {
    const report = await props.api<ScanReport>("/security/site-scan");
    if (revision !== scanRevision) return;
    scanReport.value = report;
    scanReady.value = true;
  } catch {
    if (revision !== scanRevision) return;
    scanReady.value = false;
    scanReport.value = { scanned_at: "", partial: false, sites: [] };
  } finally {
    scanReadInFlight = false;
    if (revision === scanRevision) scanReadPending.value = false;
  }
}
async function refreshFail2ban() {
  if (fail2banLoading.value) return;
  fail2banLoading.value = true;
  try {
    fail2ban.value = await props.api<Fail2banStatus>("/security/fail2ban");
    fail2banReady.value = !(fail2ban.value.active && fail2ban.value.detail);
  } catch {
    fail2banReady.value = false;
    fail2ban.value = { installed: false, active: false, jails: [], detail: "封禁状态暂不可用" };
  } finally {
    fail2banLoading.value = false;
  }
}
async function scanNow() {
  if (scanBusy.value) return;
  scanBusy.value = true;
  try {
    const report = await props.api<ScanReport>("/security/site-scan", "POST", {});
    // An older read may still be on the wire when this scan finishes.
    scanRevision++;
    scanReadPending.value = false;
    scanReport.value = report;
    scanReady.value = true;
    ElMessage.success(`已检查 ${scanReport.value.sites.length} 个受管网站`);
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    scanBusy.value = false;
  }
}
function showScan(site: ScanSite) { scanListOpen.value = false; selectedScan.value = site; scanOpen.value = true; }
async function unban(jail: string, ip: string) {
  if (fail2banLoading.value || !fail2banReady.value) return;
  try {
    await ElMessageBox.confirm(`确认从 ${jail} 解封 ${ip}？`, "解除 IP 封禁", {
      confirmButtonText: "解除封禁", cancelButtonText: "取消", type: "warning",
    });
  } catch { return; }
  try {
    await props.api("/security/fail2ban/unban", "POST", { jail, ip });
    fail2ban.value = await props.api<Fail2banStatus>("/security/fail2ban");
    fail2banReady.value = !(fail2ban.value.active && fail2ban.value.detail);
    banListPage.value = Math.min(banListPage.value, Math.max(1, Math.ceil(allBannedAddresses.value.length / 20)));
    ElMessage.success(`${ip} 已解封`);
  } catch (e) { ElMessage.error((e as Error).message); }
}
async function showPreview() {
  if (problem.value || locked.value) return;
  const snapshot = JSON.stringify(draft.value);
  try {
    const r = await props.api<Apply>(
      "/security/firewall/preview",
      "POST",
      draft.value,
    );
    if (!editorOpen.value || snapshot !== JSON.stringify(draft.value)) return;
    preview.value = r.config;
    previewOpen.value = true;
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
async function apply() {
  if (locked.value || problem.value || !changes.value.length || !page.value?.status.available) return;
  const snapshot = JSON.stringify(draft.value);
  try {
    await ElMessageBox.confirm(
      "规则应用后有 45 秒确认时间。请保持当前页面打开，并从新连接确认可访问。",
      "应用防火墙规则",
      {
        confirmButtonText: "应用并开始计时",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
  } catch {
    return;
  }
  if (!editorOpen.value || locked.value || snapshot !== JSON.stringify(draft.value)) return;
  saving.value = true;
  try {
    pending.value = await props.api<Apply>(
      "/security/firewall",
      "PUT",
      draft.value,
    );
    editorOpen.value = false;
    ElMessage.warning("规则已加载，请立即确认新连接可访问");
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    saving.value = false;
  }
}
async function confirm() {
  if (!pending.value) return;
  saving.value = true;
  try {
    const updated = await props.api<Config>(
      "/security/firewall/confirm",
      "POST",
      { change_id: pending.value.change_id },
    );
    pending.value = null;
    clone(updated);
    await refresh();
    ElMessage.success("新连接验证成功，防火墙配置已提交");
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    saving.value = false;
  }
}
const date = (v: string) =>
  v ? formatPanelDateTime(v) : "—";
const shortDate = (v: string) =>
  v ? formatPanelDate(v) : "—";
defineExpose({ refresh, scanNow });
onMounted(refresh);
</script>

<template>
  <div class="security-page" v-loading="loading">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="pending" type="warning" :closable="false" show-icon>
      <template #title
        >防火墙规则等待新连接确认，{{
          deadlineText
        }}
        前未确认会自动恢复。</template
      >
      <el-button @click="refresh" :disabled="saving">重新核对状态</el-button>
      <el-button type="warning" :loading="saving" @click="confirm"
        >确认新连接可访问</el-button
      >
    </el-alert>

    <el-alert v-else-if="page?.status.pending && section!=='forward' && section!=='regions'" title="存在待确认的防火墙变更，请在原操作页面核对，或等待自动恢复后刷新。" type="warning" :closable="false"/>
    <nav class="security-nav panel-card" aria-label="安全功能">
      <button v-for="[key,label] in sections" :key="key" type="button" :aria-pressed="section===key" @click="section=key">{{label}}</button>
    </nav>
    <section v-if="section !== 'overview'" class="panel-card security-detail">
      <template v-if="section === 'firewall'">
        <FirewallRules v-if="page" :rules="committedFirewall.rules" :enabled="committedFirewall.enabled"
          :default-action="committedFirewall.default_action" :available="page.status.available" :active="page.status.active"
          :locked="locked" @edit="openEditor" @batch="batchRules" @add="openEditor(); addRule()"/>
        <p v-else>防火墙状态暂不可用</p>
      </template>
      <NetworkPolicyManager v-else-if="hostAdmin && (section==='forward' || section==='regions')" :key="section" :api="api" :kind="section" @changed="refresh"/>
      <template v-else-if="section === 'ssh' && hostAdmin">
        <div class="security-tools">
          <strong>SSH {{ ssh?.active ? '运行中' : ssh?.available ? '未运行' : '暂不可用' }}</strong>
          <span>端口 {{ssh?.ports.join(', ') || '—'}}</span>
          <el-button @click="sshConfigurationManager?.show()">编辑 SSH 配置</el-button>
          <el-button @click="section='bans'">查看封禁</el-button>
        </div>
        <h3>SSH 登录日志 · 最近 24 小时</h3>
        <SSHAuthJournal :api="api"/>
      </template>
      <template v-else>
        <div class="security-tools">
          <el-input v-model="search" clearable aria-label="安全记录搜索" :placeholder="section==='login'?'用户名或 IP 地址':section==='scan'?'网站域名':'封禁 IP 地址'"/>
          <el-select v-model="category" :placeholder="section==='bans'?'全部 Jail':section==='login'?'全部结果':'全部状态'" aria-label="安全记录筛选">
            <el-option label="全部" value=""/>
            <template v-if="section==='bans'"><el-option v-for="j in fail2ban.jails" :key="j.name" :value="j.name" :label="j.name"/></template>
            <template v-else-if="section==='login'">
              <el-option label="成功" value="success"/><el-option label="失败" value="failed"/><el-option label="限流" value="rate_limited"/>
            </template>
            <template v-else><el-option label="有发现项" value="findings"/><el-option label="未完整检查" value="partial"/></template>
          </el-select>
          <el-button @click="search=category=''">重置</el-button>
          <template v-if="section==='bans'">
            <el-button :loading="fail2banLoading" @click="refreshFail2ban">刷新封禁</el-button>
            <el-button v-if="hostAdmin" :loading="banPolicyLoading" @click="emit('edit-ssh-ban-policy')">SSH 封禁策略</el-button>
            <span>{{fail2banReadText}}</span>
          </template>
          <template v-if="section==='scan'"><el-button type="primary" :loading="scanBusy" @click="scanNow">立即扫描</el-button>
            <span>{{scanReport.scanned_at ? '上次扫描 '+date(scanReport.scanned_at) : '尚未扫描'}}</span></template>
        </div>
        <template v-if="section==='bans'">
          <el-table v-if="fail2banReady && !fail2banLoading" :data="banRows" max-height="520" empty-text="暂无匹配的封禁记录">
            <el-table-column label="封禁 IP" prop="ip" min-width="180"/><el-table-column label="Jail" prop="jail" min-width="120"/>
            <el-table-column label="操作" width="80" fixed="right"><template #default="{row}"><el-button link type="primary" @click="unban(row.jail,row.ip)">解封</el-button></template></el-table-column>
          </el-table>
        </template>
        <template v-else-if="section==='login'">
          <p>{{ loginEventsReady ? '最近 '+loginEvents.length+' 条面板登录记录，匹配 '+loginRows.length+' 条' : '登录记录暂不可用' }}</p>
          <el-table v-if="loginEventsReady" :data="loginRows" max-height="520" empty-text="暂无匹配的登录记录">
            <el-table-column label="时间" min-width="176"><template #default="{row}">{{date(row.created_at)}}</template></el-table-column>
            <el-table-column label="用户名" prop="username" min-width="132"/><el-table-column label="来源 IP" prop="ip" min-width="160"/>
            <el-table-column label="结果" width="86"><template #default="{row}">{{row.result==='success'?'成功':row.result==='rate_limited'?'限流':'失败'}}</template></el-table-column>
          </el-table>
        </template>
        <template v-else-if="section==='scan'">
          <p v-if="!scanReady">{{scanReadPending?'正在读取扫描结果':'扫描结果暂不可用'}}</p>
          <el-table v-else :data="scanRows" max-height="520" empty-text="暂无匹配的网站">
            <el-table-column label="网站" prop="domain" min-width="170"/>
            <el-table-column label="检查状态" min-width="120"><template #default="{row}">{{row.status==='safe'?'已检查':row.status==='partial'?'部分结果':row.status==='unavailable'?'不可用':'需核对'}}</template></el-table-column>
            <el-table-column label="发现项" width="90"><template #default="{row}">{{row.findings.length}}</template></el-table-column>
            <el-table-column label="操作" width="74" fixed="right"><template #default="{row}"><el-button link type="primary" @click="showScan(row)">详情</el-button></template></el-table-column>
          </el-table>
        </template>
      </template>
    </section>
    <div v-if="airy && section==='overview'" class="security-priority">
      <div><strong>{{adviceRead.title}}</strong><p>{{suggestions[0]||adviceRead.detail}}</p></div>
      <el-button @click="suggestionListOpen=true">{{adviceRead.header}}</el-button>
      <el-button type="primary" :loading="scanBusy" @click="scanNow">立即扫描</el-button>
    </div>
    <section v-show="section==='overview'" class="security-summary">
      <article class="panel-card summary-card" :class="page?.status.available && page.status.active && committedFirewall.enabled ? 'good' : 'neutral'">
        <span class="summary-icon"><PanelIcon name="firewall-status" /></span>
        <div>
          <small>防火墙状态</small
          ><strong>{{ page ? committedFirewall.enabled ? "已开启" : "允许模式" : "—" }}</strong>
          <p>{{ page?.status.available ? `内核规则表 ${page.status.active ? "已加载" : "未加载"}` : "防火墙状态暂不可用" }}</p>
        </div>
      </article>
      <article
        class="panel-card summary-card"
        :class="riskPortsAssessable ? (openRiskCount ? 'danger' : 'good') : 'neutral'"
      >
        <span class="summary-icon"><PanelIcon name="risk" /></span>
        <div>
          <small>风险端口</small><strong>{{ riskPortsAssessable ? openRiskCount : '—' }}</strong>
          <p>{{ !page ? '防火墙状态暂不可用' : riskPortsAssessable ? `共检查 ${committedFirewall.rules.length} 条自定义规则` : '允许模式，不能仅凭规则判断' }}</p>
        </div>
      </article>
      <article class="panel-card summary-card" :class="!certificatesReady || !certificates.length ? 'neutral' : attentionCerts ? 'danger' : 'good'">
        <span class="summary-icon"><PanelIcon name="certificate" /></span>
        <div>
        <small>SSL 证书</small><strong>{{ certificatesReady ? certificates.length : '—' }}</strong>
        <p>
          {{
              !certificatesReady ? "证书列表暂不可用" : attentionCerts ? `${attentionCerts} 张需要处理` : certificates.length ? "当前证书状态正常" : "尚未上传证书"
            }}
          </p>
        </div>
      </article>
      <article class="panel-card summary-card attack" :class="fail2ban.active ? 'good' : 'neutral'">
        <span class="summary-icon"><PanelIcon name="attack" /></span>
        <div>
          <small>攻击拦截</small><strong>{{ !fail2banLoading && fail2banReady && fail2ban.active ? totalBanned : "—" }}</strong>
          <p>{{ !fail2banLoading && fail2banReady && fail2ban.active ? `Fail2ban 累计封禁 · ${fail2ban.jails.length} 个 Jail` : fail2banReadText }}</p>
        </div>
      </article>
    </section>

    <section v-show="section==='overview'" class="security-dashboard">
      <article class="panel-card dashboard-card firewall-card">
        <header>
          <h2>防火墙规则</h2>
          <div class="security-header-actions"><button @click="section='firewall'">全部规则</button><button :disabled="!page || locked" @click="openEditor()">编辑配置 ›</button></div>
        </header>
        <table v-if="page" class="compact-table">
          <thead>
            <tr>
              <th>协议</th>
              <th>端口</th>
              <th>来源</th>
              <th>策略</th>
              <th>备注</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in fixedFirewallRows" :key="row.port + row.note">
              <td>{{ row.protocol }}</td>
              <td>{{ row.port }}</td>
              <td>{{ row.source }}</td>
              <td><b class="ok">{{ row.policy }}</b></td>
              <td>{{ row.note }}</td>
            </tr>
            <tr
              v-for="rule in committedFirewall.rules.slice(0, 4)"
              :key="rule.id || rule.name"
            >
              <td>{{ rule.protocol.toUpperCase() }}</td>
              <td>
                {{
                  rule.port_from === rule.port_to
                    ? rule.port_from
                    : `${rule.port_from}-${rule.port_to}`
                }}
              </td>
              <td>{{ rule.source }}</td>
              <td>
                <b :class="!rule.enabled ? '' : rule.action === 'accept' ? 'ok' : 'bad'">{{
                  !rule.enabled ? "已停用" : rule.action === "accept" ? "允许" : "拒绝"
                }}</b>
              </td>
              <td>{{ rule.name }}</td>
            </tr>
          </tbody>
        </table>
        <div v-else class="empty-panel"><b>防火墙规则暂不可用</b><p>其他安全数据仍可查看。</p></div>
      </article>

      <article class="panel-card dashboard-card">
        <header>
          <h2>IP 封禁（Fail2ban）</h2>
          <div class="security-header-actions"><span :class="!fail2banLoading && fail2banReady && fail2ban.active && fail2ban.jails.length ? 'ok' : 'warn'" role="status">{{ fail2banReadText }}</span><button v-if="!fail2banLoading && !fail2banReady" type="button" @click="refreshFail2ban">重试</button><button type="button" @click="banListPage = 1; banListOpen = true">查看全部 ›</button></div>
        </header>
        <table v-if="!fail2banLoading && fail2banReady && bannedAddresses.length" class="compact-table">
          <thead><tr><th>IP 地址</th><th>Jail</th><th>状态</th><th>操作</th></tr></thead>
          <tbody><tr v-for="row in bannedAddresses" :key="row.jail + row.ip"><td>{{ row.ip }}</td><td>{{ row.jail }}</td><td class="bad">封禁中</td><td><button class="scan-detail-button" @click="unban(row.jail, row.ip)">解封</button></td></tr></tbody>
        </table>
        <div v-else class="empty-panel">
          <b>{{ !fail2banLoading && fail2banReady && fail2ban.active ? '当前没有封禁 IP' : fail2banReadText }}</b>
          <p>{{ fail2banLoading || !fail2banReady ? '状态尚未确认，请等待或重试读取。' : fail2ban.active ? (fail2ban.jails.length ? `累计封禁 ${totalBanned} 次，防护服务运行中` : "Fail2ban 服务已启动，但尚无 Jail 提供防护") : '请在服务器安装并启用 Fail2ban' }}</p>
        </div>
      </article>

      <article class="panel-card dashboard-card">
        <header>
          <h2>SSH 安全设置</h2>
          <div class="security-header-actions"><span :class="ssh?.active ? 'ok' : 'bad'">{{ssh ? ssh.active ? '运行中' : '未运行' : '暂不可用'}}</span><button type="button" @click="sshConfigurationManager?.show()">编辑配置 ›</button></div>
        </header>
        <dl class="key-values ssh-values">
          <div>
            <dt>SSH 端口</dt>
            <dd><span>{{ ssh?.ports.join(", ") || "—" }}</span><button type="button" class="ssh-row-edit" aria-label="修改 SSH 端口" :disabled="loading || !ssh?.available" @click="sshConfigurationManager?.show('ports')">修改</button></dd>
          </div>
          <div>
            <dt>允许 root 登录</dt>
            <dd><span :title="ssh?.permit_root_login">{{ rootLoginLabel(ssh?.permit_root_login) }}</span><button type="button" class="ssh-row-edit" aria-label="修改允许 root 登录" :disabled="loading || !ssh?.available" @click="sshConfigurationManager?.show('permit_root_login')">修改</button></dd>
          </div>
          <div>
            <dt>密码登录</dt>
            <dd><span :class="ssh?.password_authentication === 'yes' ? 'ok' : ''">{{ authenticationLabel(ssh?.password_authentication) }}</span><button type="button" class="ssh-row-edit" aria-label="修改密码登录" :disabled="loading || !ssh?.available" @click="sshConfigurationManager?.show('password_authentication')">修改</button></dd>
          </div>
          <div>
            <dt>密钥登录</dt>
            <dd><span :class="ssh?.pubkey_authentication === 'yes' ? 'ok' : ''">{{ authenticationLabel(ssh?.pubkey_authentication) }}</span><button type="button" class="ssh-row-edit" aria-label="修改密钥登录" :disabled="loading || !ssh?.available" @click="sshConfigurationManager?.show('pubkey_authentication')">修改</button></dd>
          </div>
          <div>
            <dt title="SSHD MaxAuthTries：同一次 SSH 连接内的认证尝试上限，与 Fail2ban 的跨连接失败阈值不同">单连接尝试次数</dt>
            <dd><span>{{ ssh?.max_auth_tries || "—" }}</span><button type="button" class="ssh-row-edit" aria-label="修改单连接尝试次数" :disabled="loading || !ssh?.available" @click="sshConfigurationManager?.show('max_auth_tries')">修改</button></dd>
          </div>
          <div>
            <dt>失败后封禁时长</dt>
            <dd><span :title="sshBan.title">{{ sshBan.label }}</span><button type="button" class="ssh-row-edit" aria-label="修改失败后封禁时长" :disabled="fail2banLoading || !fail2banReady || props.banPolicyLoading" @click="emit('edit-ssh-ban-policy')">{{ props.banPolicyLoading ? '读取中' : '修改' }}</button></dd>
          </div>
        </dl>
      </article>

      <div class="security-scan-row">
      <article class="panel-card dashboard-card scan-summary-card">
        <header>
          <h2>网站安全扫描</h2>
          <time v-if="scanReport.scanned_at" class="scan-last-time" :datetime="scanReport.scanned_at" :title="date(scanReport.scanned_at)">上次扫描：{{ date(scanReport.scanned_at) }}</time>
          <span v-else class="scan-last-time">{{ scanReadPending ? '读取扫描记录中…' : scanReady ? '尚未扫描' : '扫描记录暂不可用' }}</span>
          <div class="security-header-actions"><button type="button" @click="scanListPage = 1; scanListOpen = true">查看全部 ›</button><button :disabled="scanBusy" @click="scanNow">{{ scanBusy ? '扫描中…' : '立即扫描' }}</button></div>
        </header>
        <div v-if="scanReport.sites.length" class="scan-table-scroll" role="region" aria-label="网站扫描列表，可左右滚动" tabindex="0"><table class="compact-table scan-summary-table"><colgroup><col /><col style="width:60px" /><col style="width:72px" /><col style="width:142px" /><col style="width:56px" /></colgroup><thead><tr><th>站点</th><th>发现项</th><th>状态</th><th>最后扫描时间</th><th>操作</th></tr></thead><tbody><tr v-for="site in scanReport.sites.slice(0,3)" :key="site.site_id"><td :title="site.domain">{{ site.domain }}</td><td :class="site.findings.length ? 'bad' : 'ok'">{{ site.findings.length }}</td><td>{{ site.status === 'safe' ? '已检查' : site.status === 'partial' ? '部分结果' : site.status === 'unavailable' ? '不可用' : '需核对' }}</td><td><time :datetime="scanReport.scanned_at" :title="date(scanReport.scanned_at)">{{ date(scanReport.scanned_at) }}</time></td><td><button class="scan-detail-button" @click="showScan(site)">查看</button></td></tr></tbody></table></div>
        <div v-else class="empty-panel"><b>{{ scanReadPending ? '正在读取扫描结果' : scanReady ? '尚无扫描结果' : '扫描结果暂不可用' }}</b><p>检查受管网站公开目录两级深度内的敏感文件、备份副本和权限。</p></div>
        <p v-if="scanReport.scanned_at" class="scan-note">两级深度、至多 24 个目录及 1200 条目；仅检查风险线索，不判定 CVE{{ scanReport.partial ? '；本次部分结果未完成' : '' }}</p>
      </article>

      <article class="panel-card dashboard-card">
        <header>
          <h2 title="证书有效期与网站关联情况；实际部署以网站管理核对为准">SSL 证书部署状态</h2>
          <button type="button" @click="emit('navigate', 'certificates')">查看全部 ›</button>
        </header>
        <table class="compact-table certificate-status-table">
          <colgroup><col style="width:32%" /><col /><col style="width:100px" /><col style="width:84px" /></colgroup>
          <thead>
            <tr>
              <th>域名</th>
              <th>签发机构</th>
              <th>到期时间</th>
              <th>状态</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="cert in certificates.slice(0, 4)" :key="cert.id">
              <td :title="cert.domains.join(', ') || cert.name">{{ cert.domains[0] || cert.name }}</td>
              <td :title="cert.issuer || '—'">{{ cert.issuer || "—" }}</td>
              <td>{{ shortDate(cert.not_after) }}</td>
              <td>
                <b :title="`网站关联：${Number.isInteger(cert.references) ? cert.references : '未核对'}；有效期：${shortDate(cert.not_after)}；证书状态：${cert.status}`" :class="cert.status === 'valid' && cert.references > 0 ? 'ok' : 'warn'">{{
                  !Number.isInteger(cert.references) || cert.references < 0 ? "未核对" : cert.references === 0 ? "未关联" : cert.status === "valid"
                    ? "正常"
                    : cert.status === "expiring"
                      ? "即将到期"
                      : cert.status === "expired"
                        ? "已过期"
                        : cert.status === "not_yet_valid"
                          ? "未生效"
                          : "需核对"
                }}</b>
              </td>
            </tr>
            <tr v-if="!certificates.length">
              <td colspan="4" class="empty-cell">{{ certificatesReady ? '尚未上传或签发证书' : '证书列表暂不可用' }}</td>
            </tr>
          </tbody>
        </table>
      </article>

      <article class="panel-card dashboard-card security-advice-preview">
        <header>
          <h2>安全建议</h2>
          <div class="security-header-actions"><button type="button" class="security-scope-status" :class="{ warn: adviceRead.incomplete }" :title="adviceRead.detail" :aria-label="adviceRead.detail" @click="suggestionListOpen = true">{{ adviceRead.header }}</button><button type="button" @click="suggestionListOpen = true">查看全部 ›</button></div>
        </header>
        <ul v-if="suggestions.length" class="suggestions">
          <li v-for="item in suggestions.slice(0, 4)" :key="item">
            <button type="button" :title="item" :aria-label="`查看安全建议：${item}`" @click="suggestionListOpen = true"><i aria-hidden="true">!</i><span>{{ item }}</span></button>
          </li>
        </ul>
        <div v-if="!suggestions.length" class="empty-panel">
          <b>{{ adviceRead.title }}</b>
          <p>{{ adviceRead.detail }}</p>
        </div>
      </article>
      </div>

      <div class="security-history-row">
      <article class="panel-card dashboard-card audit-card">
        <header>
          <h2>最近登录日志</h2>
          <button type="button" @click="loginLogOpen = true">查看全部 ›</button>
        </header>
        <table class="compact-table">
          <thead>
            <tr>
              <th>时间</th>
              <th>IP 地址</th>
              <th>用户名</th>
              <th>登录方式</th>
              <th>状态</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in loginEvents.slice(0, 5)" :key="row.id">
              <td>{{ date(row.created_at) }}</td>
              <td>{{ row.ip }}</td>
              <td>{{ row.username }}</td>
              <td>面板账户</td>
              <td>
                <b :class="row.result === 'success' ? 'ok' : 'warn'">{{
                  row.result === 'success' ? '成功' : row.result === 'rate_limited' ? '限流' : '失败'
                }}</b>
              </td>
            </tr>
            <tr v-if="!loginEvents.length">
              <td colspan="5" class="empty-cell">{{ loginEventsReady ? '暂无新版本登录记录' : '登录记录暂不可用' }}</td>
            </tr>
          </tbody>
        </table>
      </article>
      <article class="panel-card dashboard-card alerts-card">
        <header><h2>最近安全告警</h2><div class="security-header-actions"><button type="button" class="security-scope-status" :class="{ warn: alertsRead.incomplete }" :title="alertsRead.detail" :aria-label="alertsRead.detail" @click="alertListPage = 1; alertListOpen = true">{{ alertsRead.header }}</button><button type="button" @click="alertListPage = 1; alertListOpen = true">查看全部 ›</button></div></header>
        <table class="compact-table security-alert-table">
          <colgroup><col style="width:150px" /><col style="width:56px" /><col /><col style="width:62px" /></colgroup>
          <thead><tr><th scope="col">时间</th><th scope="col">类型</th><th scope="col">事件描述</th><th scope="col">操作</th></tr></thead>
          <tbody>
            <tr v-for="(item,index) in securityAlerts" :key="`${item.title}-${item.time}-${index}`">
              <td>{{ item.time ? date(item.time) : '当前配置' }}</td>
              <td><b class="security-alert-level" :class="item.severity === 'danger' ? 'bad' : 'warn'">{{ item.severity === 'danger' ? '告警' : '建议' }}</b></td>
              <td :title="`${item.title} · ${item.detail}`">{{ item.title }}</td>
              <td><button type="button" class="security-alert-open" :aria-label="`查看告警：${item.title}`" @click="alertListPage = 1; alertListOpen = true">查看</button></td>
            </tr>
            <tr v-if="!securityAlerts.length"><td colspan="4" class="empty-cell security-alert-empty"><b>{{ alertsRead.title }}</b><small>{{ alertsRead.detail }}</small></td></tr>
          </tbody>
        </table>
      </article>
      </div>
    </section>

    <el-dialog v-model="loginLogOpen" title="登录记录" width="min(700px, 94vw)">
      <p class="security-login-scope">{{ loginEventsReady ? `本次接口返回的最近 ${loginEvents.length} 条面板登录记录。` : '登录记录暂不可用。' }}</p>
      <div class="security-login-history">
        <article v-for="row in loginEvents" :key="row.id">
          <span><strong>{{ row.username }}</strong><small>{{ date(row.created_at) }} · {{ row.ip }}</small></span>
          <b :class="row.result === 'success' ? 'ok' : 'warn'">{{ row.result === 'success' ? '成功' : row.result === 'rate_limited' ? '限流' : '失败' }}</b>
        </article>
        <p v-if="!loginEvents.length" class="empty-cell">{{ loginEventsReady ? '暂无登录记录' : '登录记录暂不可用' }}</p>
      </div>
    </el-dialog>

    <el-dialog v-model="banListOpen" title="IP 封禁记录" width="min(760px, 94vw)">
      <p class="security-login-scope">{{ fail2banLoading || !fail2banReady ? fail2banReadText : `当前接口返回 ${allBannedAddresses.length} 个封禁 IP，来自 ${fail2ban.jails.length} 个 Jail；每页 20 条。` }}</p>
      <div v-if="!fail2banLoading && fail2banReady" class="security-complete-list">
        <article v-for="row in pagedBannedAddresses" :key="row.jail + row.ip"><span><strong>{{ row.ip }}</strong><small>{{ row.jail }} · 封禁中</small></span><button type="button" class="scan-detail-button" @click="unban(row.jail, row.ip)">解封</button></article>
        <p v-if="!allBannedAddresses.length" class="empty-cell">当前没有封禁 IP</p>
      </div>
      <el-pagination v-if="!fail2banLoading && fail2banReady && allBannedAddresses.length > 20" v-model:current-page="banListPage" :page-size="20" :total="allBannedAddresses.length" layout="prev, pager, next" background class="security-list-pagination" />
    </el-dialog>

    <el-dialog v-model="scanListOpen" title="网站安全扫描结果" width="min(760px, 94vw)">
      <p class="security-login-scope">{{ scanReady ? `上次扫描 ${scanReport.scanned_at ? date(scanReport.scanned_at) : '尚未执行'} · 本次接口返回 ${scanReport.sites.length} 个站点${scanReport.partial ? '，部分结果未完成' : ''}。` : scanReadPending ? '正在读取网站扫描结果。' : '网站扫描结果暂不可用。' }}</p>
      <div class="security-complete-list">
        <article v-for="site in pagedScanSites" :key="site.site_id"><span><strong>{{ site.domain }}</strong><small>{{ site.findings.length }} 项线索 · {{ site.status === 'safe' ? '已检查' : site.status === 'partial' ? '部分结果' : site.status === 'unavailable' ? '不可用' : '需核对' }}</small></span><button type="button" class="scan-detail-button" @click="showScan(site)">查看</button></article>
        <p v-if="!scanReport.sites.length && !scanReadPending" class="empty-cell">{{ scanReady ? '尚无扫描结果' : '扫描结果暂不可用' }}</p>
      </div>
      <el-pagination v-if="scanReport.sites.length > 10" v-model:current-page="scanListPage" :page-size="10" :total="scanReport.sites.length" layout="prev, pager, next" background class="security-list-pagination" />
    </el-dialog>

    <el-dialog v-model="suggestionListOpen" title="全部安全建议" width="min(700px, 94vw)">
      <p class="security-login-scope">{{ adviceRead.detail }} {{ adviceRead.header }}</p>
      <ul v-if="suggestions.length" class="suggestions security-all-suggestions"><li v-for="item in suggestions" :key="item"><i>!</i><span>{{ item }}</span></li></ul>
      <p v-else class="empty-cell">{{ adviceRead.title }}</p>
    </el-dialog>

    <el-dialog v-model="alertListOpen" title="安全告警记录" width="min(760px, 94vw)">
      <p class="security-login-scope">{{ alertsRead.detail }} {{ alertsRead.header }}；每页 20 条。</p>
      <div class="security-complete-list">
        <article v-for="(item, index) in pagedSecurityAlerts" :key="`${item.title}-${item.time}-${index}`"><span><strong>{{ item.title }}</strong><small>{{ item.detail }}{{ item.time ? ` · ${date(item.time)}` : '' }}</small></span></article>
        <p v-if="!allSecurityAlerts.length" class="empty-cell">{{ alertsRead.title }}</p>
      </div>
      <el-pagination v-if="allSecurityAlerts.length > 20" v-model:current-page="alertListPage" :page-size="20" :total="allSecurityAlerts.length" layout="prev, pager, next" background class="security-list-pagination" />
    </el-dialog>

    <el-dialog
      v-model="scanOpen"
      :title="'网站安全扫描 · ' + (selectedScan?.domain || '')"
      width="min(700px, 94vw)"
    ><p class="scan-dialog-note">此扫描检查受管网站公开目录两级深度内的文件名与权限，遇到符号链接不会进入。发现项表示需要核对访问策略，不能单独证明文件可从公网读取。</p><el-table :data="selectedScan?.findings || []" size="small"><el-table-column prop="path" label="路径" min-width="150" /><el-table-column prop="severity" label="级别" width="85" /><el-table-column prop="description" label="检查结果" min-width="290" /></el-table><el-empty v-if="!selectedScan?.findings.length" description="当前检查项未发现线索" :image-size="60" /></el-dialog>
    <el-dialog
      v-model="editorOpen"
      @opened="locateRule(focusIndex)"
      top="5vh"
      title="防火墙规则配置"
      width="min(1040px, 92vw)"
      destroy-on-close
    >
      <div class="security-heading">
        <p>
          规则写入独立的 inet panel 表。应用后 45 秒内未从新连接确认将自动恢复。
        </p>
        <el-switch
          v-model="draft.enabled"
          aria-label="启用主机防火墙"
          active-text="启用拦截"
        />
      </div>
      <el-alert
        title="本机回环（含面板入口）、已建立连接、ICMP 和网站端口始终允许。默认拒绝时会先读取并保留 SSH 实际端口。"
        type="info"
        :closable="false"
        show-icon
      />
      <div class="policy-row">
        <span>未匹配流量</span
        ><el-radio-group
          v-model="draft.default_action"
          :disabled="!draft.enabled"
          ><el-radio-button value="accept">允许</el-radio-button
          ><el-radio-button value="drop">拒绝</el-radio-button></el-radio-group
        ><el-button :disabled="draft.rules.length>=100" @click="addRule">添加规则</el-button>
      </div>
      <p class="security-login-scope">按顺序匹配，先匹配的规则优先。来源请填写 CIDR，如 192.0.2.0/24。共 {{draft.rules.length}} / 100 条。</p>
      <div class="rule-list" ref="ruleList">
        <div v-if="!draft.rules.length" class="empty-rules">
          暂无自定义规则，可先预览并启用安全的基础策略。
        </div>
        <article
          v-for="(rule, index) in draft.rules"
          :key="rule.id || index"
          class="rule-row"
        >
          <div class="rule-order">
            <span>#{{index+1}}</span><el-switch v-model="rule.enabled" aria-label="启用规则"/>
            <el-button link :disabled="!index" aria-label="上移规则" @click="moveRule(index,-1)">↑</el-button>
            <el-button link :disabled="index===draft.rules.length-1" aria-label="下移规则" @click="moveRule(index,1)">↓</el-button>
          </div><el-input
            v-model="rule.name"
            aria-label="规则名称"
          /><el-select v-model="rule.protocol" aria-label="规则协议"
            ><el-option label="TCP" value="tcp" /><el-option
              label="UDP"
              value="udp" /></el-select
          ><el-input v-model="rule.source" aria-label="来源网段" placeholder="来源 CIDR"/>
          <div class="port-range">
            <el-input-number
              v-model="rule.port_from" :controls="false" aria-label="起始端口"
              :min="1"
              :max="65535"
            /><span>—</span
            ><el-input-number v-model="rule.port_to" :controls="false" aria-label="结束端口" :min="1" :max="65535" />
          </div>
          <el-select v-model="rule.action" aria-label="规则策略"
            ><el-option label="允许" value="accept" /><el-option
              label="拒绝"
              value="drop" /></el-select
          ><el-button type="danger" plain @click="removeRule(index)"
            >删除</el-button
          >
        </article>
      </div>
      <el-alert v-if="problem" :title="problem" type="warning" :closable="false"/>
      <el-alert v-if="overlap" :closable="false" :type="overlap.conflict ? 'warning' : 'info'"
        :title="'第 '+overlap.first+'、'+overlap.later+' 条来源和协议相同，端口 '+overlap.from+(overlap.from===overlap.to?'':'–'+overlap.to)+' 重叠。'+(overlap.conflict?'策略不同，请核对匹配顺序。':'请核对是否重复。')"/>
      <details v-if="changes.length" class="security-diff" open>
        <summary>待应用变更 {{changes.length}} 项</summary>
        <p v-for="(line,i) in changes" :key="i">{{line}}</p>
      </details>
      <template #footer
        ><el-button @click="editorOpen = false">取消</el-button
        ><el-button :disabled="!!problem || locked" @click="showPreview">预览 nftables</el-button
        ><el-button
          type="primary"
          :disabled="!page?.status.available || !!problem || locked || !changes.length"
          :loading="saving"
          @click="apply"
          >应用规则</el-button
        ></template
      >
    </el-dialog>
    <el-dialog v-model="previewOpen" title="nftables 候选配置" width="min(760px, 94vw)"
      ><p class="preview-note">预览经过 nft -c 语法校验，不修改内核规则。</p>
      <pre class="security-preview">{{ preview }}</pre>
      <template #footer
        ><el-button type="primary" @click="previewOpen = false"
          >我已检查</el-button
        ></template
      ></el-dialog
    >
  </div>
  <SSHConfigurationManager ref="sshConfigurationManager" :api="props.api" @changed="refresh"/>
</template>

<style scoped>
.security-nav,.security-tools,.rule-order {display:flex;align-items:center;flex-wrap:wrap;gap:8px}
.security-nav {padding:4px 10px;gap:0}
.security-nav button {border:0;background:none;border-bottom:2px solid transparent;padding:12px 14px;color:var(--panel-text);font:inherit;cursor:pointer}
.security-nav button[aria-pressed=true] {border-bottom-color:currentColor;color:var(--el-color-primary);font-weight:600}
.security-detail {min-width:0;padding:16px;font-variant-numeric:tabular-nums}
.security-detail p,.security-tools span {font-size:13px;color:var(--panel-muted)}
.security-tools {margin-bottom:14px}
.security-tools .el-input {width:min(100%,240px)}
.security-tools .el-select {width:150px}
.security-tools .el-button,.rule-order .el-button {margin:0}
.rule-order {gap:4px;font-variant-numeric:tabular-nums}
.security-diff {max-height:132px;overflow:auto;padding:10px 0;font-size:13px;overflow-wrap:anywhere}
.security-diff summary {cursor:pointer;font-weight:600}
.security-diff p {margin:6px 0}
.security-page {
  min-width:0;
  grid-template-columns:minmax(0,1fr);
  display: grid;
  gap: 12px;
}
.security-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}
.summary-card {
  min-height: 126px;
  padding: 20px;
  display: flex;
  align-items: center;
  gap: 18px;
}
.summary-icon {
  display: grid;
  place-items: center;
  width: 64px;
  height: 64px;
  flex: 0 0 64px;
  border-radius: 14px;
  background: #edf2f6;
  color: #8191a2;
  font-size: 24px;
  font-weight: 800;
}
.summary-icon :deep(.panel-icon) { width: 36px; height: 36px; }
.summary-card.attack.good .summary-icon, .summary-card.attack.neutral .summary-icon { color: #1675dc; background: #e6f1ff; }
.summary-card.good .summary-icon {
  background: #dcf8e9;
  color: #08ad5b;
}
.summary-card.danger .summary-icon {
  background: #ffe8e5;
  color: #f04438;
}
.summary-card small {
  display: block;
  color: var(--el-text-color-regular);
  font-size: 14px;
}
.summary-card strong {
  display: block;
  margin: 5px 0 4px;
  font-size: 30px;
  line-height: 1;
  color: var(--panel-text);
}
.summary-card.good:first-child strong {
  font-size: 26px;
  color: #08a858;
}
.summary-card p {
  margin: 0;
  color: var(--panel-muted);
  font-size: 14px;
}
.security-dashboard {
  display: grid;
  grid-template-columns: 1.34fr 1.13fr 1fr;
  gap: 12px;
}
.security-scan-row { grid-column: 1 / -1; display: grid; grid-template-columns: 1.34fr 1.195fr .935fr; gap: 12px; min-width: 0; }
.dashboard-card {
  min-width: 0;
  overflow: hidden;
}
.dashboard-card header {
  height: 48px;
  padding: 0 16px;
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.dashboard-card header h2 {
  margin: 0;
  font-size: 18px;
  line-height: 24px;
  flex-shrink: 0;
  white-space: nowrap;
}
.dashboard-card header button {
  border: 0;
  background: none;
  color: #08a858;
  cursor: pointer;
}
.dashboard-card header span {
  color: var(--panel-muted);
  font-size: 12px;
}
.security-login-scope { margin: 0 0 12px; color: var(--panel-muted); font-size: 12px; }
.security-read-note { margin-top: 10px; color: #63748c; font-size: 12px; line-height: 1.6; }
.security-login-history { max-height: 430px; overflow: auto; border: 1px solid var(--panel-border); border-radius: 6px; }
.security-login-history article { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 9px 12px; border-bottom: 1px solid var(--panel-border); }
.security-login-history article:last-child { border-bottom: 0; }
.security-login-history article span { display: grid; min-width: 0; gap: 3px; }
.security-login-history article strong { color: var(--panel-text); font-size: 13px; }
.security-login-history article small { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--panel-muted); }
.security-login-history article b { flex: none; font-size: 12px; }
.security-header-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px 12px; min-width: 0; }
.security-header-actions > :is(span, button) { white-space: nowrap; }
.security-complete-list { max-height: 430px; overflow: auto; border: 1px solid var(--panel-border); border-radius: 6px; }
.security-complete-list article { display: flex; justify-content: space-between; align-items: center; gap: 14px; min-height: 48px; padding: 8px 12px; border-bottom: 1px solid var(--panel-border); }
.security-complete-list article:last-child { border-bottom: 0; }
.security-complete-list article span { display: grid; gap: 3px; min-width: 0; }
.security-complete-list article strong { white-space: normal; overflow-wrap: anywhere; color: var(--panel-text); font-size: 13px; }
.security-complete-list article small { white-space: normal; overflow-wrap: anywhere; color: var(--panel-muted); font-size: 12px; }
.security-list-pagination { justify-content: flex-end; margin-top: 12px; }
.security-all-suggestions { max-height: 430px; overflow: auto; margin: 0; padding: 0 8px; list-style: none; }
.security-history-row {
  grid-column: 1 / -1;
  display: grid;
  grid-template-columns: 1.07fr 1fr;
  gap: 12px;
  min-width: 0;
}
.security-history-row .audit-card { grid-column: auto; }
.security-scope-status { font-size: 12px; white-space: nowrap; }
.security-alert-table { table-layout: fixed; }
.security-alert-open { padding: 0; color: #08a858; font-size: 12px; line-height: 16px; }
.security-alert-level { display: inline-block; padding: 1px 5px; border-radius: 3px; background: #fff1dc; font-size: 11px; line-height: 16px; font-weight: 500; }
.security-alert-level.bad { background: #ffe8e5; }
.security-alert-level.warn { color: #a24b00 !important; }
.security-alert-level.bad { color: #b42318 !important; }
.security-alert-empty { padding: 12px !important; white-space: normal !important; }
.security-alert-empty small { display: block; margin-top: 6px; }
.scan-detail-button { border: 1px solid #d9e7df; border-radius: 4px; padding: 3px 9px; color: #079b4e; background: #fff; cursor: pointer; }
.scan-note { margin: 9px 12px; color: #8796a9; font-size: 10px; }
.scan-last-time { min-width: 0; color: var(--panel-muted); font-size: 12px; line-height: 18px; white-space: nowrap; }
.scan-summary-card header { gap: 8px; }
.scan-summary-card .security-header-actions { gap: 8px; }
.scan-summary-card .security-header-actions button { font-size: 12px; white-space: nowrap; }
.scan-table-scroll { min-width: 0; max-width: 100%; overflow-x: auto; overscroll-behavior-x: contain; }
.scan-summary-table { table-layout: fixed; min-width: 480px; }
.scan-summary-table.compact-table :is(th, td) { padding: 0 8px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scan-summary-table .scan-detail-button { padding: 3px 4px; }
.scan-summary-table time { white-space: normal; }
.scan-dialog-note { margin: 0 0 12px; color: #64758e; font-size: 12px; line-height: 1.5; }
.compact-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 14px;
}
.certificate-status-table { table-layout: fixed; min-width: 0 !important; }
.certificate-status-table :is(th, td) { max-width: none; }
.compact-table th {
  height: 34px;
  text-align: left;
  background: var(--el-fill-color-light);
  color: var(--panel-muted);
  font-weight: 600;
}
.compact-table th,
.compact-table td {
  padding: 0 12px;
  border-bottom: 1px solid var(--panel-border);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 190px;
}
.compact-table td {
  height: 37px;
  color: var(--el-text-color-regular);
}
.compact-table tr:last-child td {
  border-bottom: 0;
}
.certificate-status-table th { height: 26px; }
.certificate-status-table td { height: 31px; }
.ok {
  color: #08ad5b !important;
}
.bad {
  color: #f04438 !important;
}
.warn {
  color: #f79009 !important;
}
.empty-cell {
  text-align: center;
  color: var(--panel-muted) !important;
}
.empty-panel {
  height: 150px;
  display: grid;
  place-content: center;
  text-align: center;
  color: var(--panel-muted);
}
.empty-panel b {
  color: var(--el-text-color-regular);
}
.empty-panel p {
  margin: 7px 0 0;
  font-size: 12px;
}
.key-values {
  margin: 0;
  padding: 4px 16px 6px;
}
.key-values div {
  min-height: 30px;
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.key-values div:last-child {
  border: 0;
}
.key-values dt {
  color: var(--panel-muted);
}
.key-values dd {
  margin: 0;
  color: var(--panel-text);
  font-weight: 600;
  max-width: 62%;
  overflow-wrap: anywhere;
  text-align: right;
}
.ssh-values > div { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.15fr); gap: 12px; }
.ssh-values dd { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; max-width: none; text-align: left; font-weight: 400; }
.ssh-row-edit { border: 0; padding: 0; background: transparent; color: #08a858; font: inherit; font-size: 13px; cursor: pointer; white-space: nowrap; }
.ssh-row-edit:disabled { opacity: .45; cursor: not-allowed; }
.suggestions {
  list-style: none;
  margin: 0;
  padding: 4px 16px 10px;
}
.suggestions li {
  min-height: 32px;
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  align-items: center;
  gap: 9px;
  font-size: 12px;
}
.suggestions i {
  display: grid;
  place-items: center;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: #fff1dc;
  color: #f79009;
  font-style: normal;
  font-weight: 700;
}
.security-advice-preview .suggestions { padding: 4px 12px 10px; }
.security-advice-preview .suggestions li > button { display: flex; align-items: center; gap: 9px; min-width: 0; width: 100%; min-height: 38px; padding: 3px 0; text-align: left; }
.security-advice-preview .suggestions i { flex: none; }
.security-advice-preview .suggestions li span { display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; font-size: 14px; line-height: 20px; }
.security-history-row .compact-table { font-size: 12px; }
@media (min-width: 1281px) {
  .security-dashboard { grid-template-rows: 242px 200px auto; }
  .security-dashboard > .dashboard-card { height: 242px; overflow: auto; }
  .security-scan-row { height: 200px; align-items: start; }
  .security-scan-row > .dashboard-card { height: 200px; overflow: auto; }
  .security-scan-row > .security-advice-preview { height: 226px; }
  .security-history-row { align-items: start; }
  .security-history-row .audit-card { min-height: 184px; }
  .security-history-row .alerts-card { min-height: 158px; margin-top: 26px; }
  .security-history-row .dashboard-card header { height: 38px; }
  .security-history-row .compact-table th { height: 26px; }
  .security-history-row .compact-table td { height: 22px; }
  .security-history-row .alerts-card .compact-table th { height: 22px; line-height: 18px; }
  .security-history-row .alerts-card .compact-table td { height: 19px; line-height: 18px; }
  .security-dashboard > .dashboard-card header, .security-scan-row .dashboard-card header { position: sticky; top: 0; z-index: 1; background: var(--panel-surface, #fff); }
}
.security-heading {
  display: flex;
  justify-content: space-between;
  gap: 20px;
  align-items: center;
  margin-bottom: 14px;
}
.security-heading p {
  margin: 0;
  color: #68798c;
}
.policy-row {
  display: flex;
  gap: 16px;
  align-items: center;
  margin: 18px 0;
}
.policy-row > .el-button {
  margin-left: auto;
}
.rule-list {
  display: grid;
  gap: 10px;
  max-height: clamp(150px, 34vh, 460px);
  overflow: auto;
}
.empty-rules {
  padding: 28px;
  text-align: center;
  border: 1px dashed #cfdbd4;
  border-radius: 7px;
  color: #89958f;
}
.rule-row {
  display: grid;
  grid-template-columns:
    auto minmax(110px, 1fr) 90px minmax(140px, 1.2fr)
    minmax(220px, 1.4fr) 90px auto;
  align-items: center;
  gap: 9px;
  padding: 10px;
  background: var(--el-fill-color-light);
  border-radius: 7px;
}
.port-range {
  display: flex;
  align-items: center;
  gap: 6px;
}
.port-range :deep(.el-input-number) {
  width: 104px;
}
.preview-note {
  color: #75817c;
  font-size: 13px;
}
.security-preview {
  max-height: 55vh;
  overflow: auto;
  padding: 16px;
  border-radius: 7px;
  background: #13201c;
  color: #dce8e3;
  font:
    12px/1.65 ui-monospace,
    SFMono-Regular,
    Menlo,
    monospace;
  white-space: pre-wrap;
}
@media (max-width: 1280px) {
  .security-summary {
    grid-template-columns: 1fr 1fr;
  }
  .security-dashboard {
    grid-template-columns: 1fr 1fr;
  }
  .security-scan-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
  .audit-card {
    grid-column: span 2;
  }
}
@media (min-width:721px) and (max-width:1050px) {
  .rule-row {grid-template-columns: 1fr 1fr 1fr}
  .rule-row .port-range {grid-column:span 2}
}
@media (max-width: 720px) {
  .security-nav {display:grid;grid-template-columns:repeat(3,minmax(0,1fr));padding:4px}
  .security-nav button {padding:10px 2px;font-size:13px}
  .security-detail {padding:10px}
  .security-tools .el-input {width:100%}
  .scan-summary-card header { display: grid; grid-template-columns: minmax(0, 1fr) auto; }
  .scan-summary-card header h2 { grid-column: 1; grid-row: 1; }
  .scan-summary-card header .security-header-actions { grid-column: 2; grid-row: 1; }
  .scan-summary-card header .scan-last-time { grid-column: 1 / -1; grid-row: 2; white-space: normal; }
  .dashboard-card header { height: auto; min-height: 48px; padding: 10px 12px; flex-wrap: wrap; gap: 6px 10px; }
  .security-header-actions { flex-wrap: wrap; margin-left: auto; }
  .security-summary,
  .security-dashboard {
    grid-template-columns: 1fr;
  }
  .security-history-row, .security-scan-row { grid-template-columns: minmax(0, 1fr); }
  .audit-card {
    grid-column: auto;
  }
  .summary-card {
    min-height: 104px;
  }
  .security-heading {
    align-items: flex-start;
    flex-direction: column;
  }
  .policy-row {
    flex-wrap: wrap;
  }
  .policy-row > .el-button {
    margin-left: 0;
  }
  .rule-row {
    grid-template-columns: auto 1fr;
  }
  .rule-row > * {
    min-width:0;
    grid-column: 1 / -1;
  }
  .rule-row > .rule-order {
    grid-column: 1 / -1;
  }
  .port-range {
    flex-wrap: wrap;
  }
  .compact-table {
    min-width: 620px;
  }
  .dashboard-card {
    overflow: auto;
  }
}
</style>
