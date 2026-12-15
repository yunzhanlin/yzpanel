<script setup lang="ts">
import {airy} from './appearance'
import { csvRecords } from "./csvRecords";
import WafOperationLog from "./WafOperationLog.vue";
import WafRecoveredHistory from "./WafRecoveredHistory.vue";

import { installedNginxTargets, verifiedEngine, engineCompatibility, boundNginxProgram, parseWafBuildIntent, submitWafBuild, lookupWafBuild, type EngineStatus, type NginxTarget, type RuntimeInventory, type WafBuildIntent } from "./wafEngineTargets";

import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { formatPanelDateTime, panelTimeZone } from "./panelTime";
import { createRotationRefresh } from "./wafRotationRefresh";
import { bodyInventoryPresentation } from "./wafBodyInventory";
import { wafCapabilities } from "./wafCapabilities";
import { WAF_SHARED_VERSION, WAF_UPGRADE_NOTICE, wafSharedUpdateAvailable, readWafUpgradeIntent, ensureWafUpgradeJob, readWafUpgradeJob, completeWafUpgradeTracking, type WafUpgradeIntent } from "./wafAppUpgrade";
import WafBodyRetention from "./WafBodyRetention.vue";
import ApacheWafTransactions from "./ApacheWafTransactions.vue";
import ApacheBodyBuild from "./ApacheBodyBuild.vue";
import ApacheBodyEvents from "./ApacheBodyEvents.vue";
import ApacheNumericLogs from "./ApacheNumericLogs.vue";
import ApacheBodyPolicy from "./ApacheBodyPolicy.vue";
import ApacheCCEngine from "./ApacheCCEngine.vue";
import ApacheCCArchives from "./ApacheCCArchives.vue";
import WafConfigBackups from "./WafConfigBackups.vue";
import WafConfigurationInspection from "./WafConfigurationInspection.vue";
import WafApplyRecovery from "./WafApplyRecovery.vue";
import WafAttackReport from "./WafAttackReport.vue";
import WafRealtimeTraffic from "./WafRealtimeTraffic.vue";
import WafGeoMap from "./WafGeoMap.vue";
import WafOperationsPanel from "./WafOperationsPanel.vue";
import type { WafOperations } from "./wafOperations";
import WafCountryData from "./WafCountryData.vue";
import WafCountryPolicy from "./WafCountryPolicy.vue";
import {countryDraftFromOriginal,type CountryPolicy} from "./wafCountryPolicy";
import {isCountryWafVersion,type CountryDetail} from "./wafCountryIdentity";
import {wafRecoveredApplyTicket,type WafOriginalRequest} from "./wafApplyRecovery";
import { randomId } from "./randomId";
import { wafApplyTaskOutcome, wafQueuedApplyID, wafCommittedConfiguration, type WafApplyKind } from "./wafApplyTask";
import { readWafSites, type WafSiteChoice } from "./wafSites";
import { wafIPRange } from "./wafIPRange";
import { softwareInstallState } from "./softwareState";
import { wafConfigurationVersionMatches } from "./wafConfigurationVersion";
import { wafDraft, wafReportSearch, wafReportScope, wafReportShortcuts, wafReportPeriod, type WAFDraft, type WAFRange, type WAFReportPeriod } from "./wafReportScope";
type API = <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
interface Entry { id: string; value: string; site_id?: string }
interface Rule { id: string; name: string; site_id?: string; field: string; operator: string; value: string; action: string; enabled: boolean }
interface SitePolicy { site_id: string; mode: string; rate_per_second: number; burst: number; cc_enabled?: boolean; groups?: Record<string, boolean> }
interface CCRule { id: string; site_id?: string; path: string; prefix: boolean; rate_per_second: number; burst: number; enabled: boolean }
interface BodyPolicy { mode: string; paranoia_level: number; inbound_threshold: number; body_limit_kib: number; non_file_limit_kib: number; json_depth: number; argument_limit: number }
interface BodySite { site_id: string; policy: BodyPolicy }
interface Preview { http_config: string; server_config: string; settings: Config; changes?: {path: string; action: string}[]; body_rules?: {site_id: string; configuration: string}[] }
interface TrustedProxy { enabled: boolean; header: "X-Forwarded-For" | "X-Real-IP"; recursive: boolean; trusted_cidrs: string[]; acknowledge_header_control: boolean }
interface BodyLogRotation { enabled:boolean; rotate_mib:number; max_age_minutes:number }
interface BodyLogRetention {enabled:boolean;days:number;keep_latest:number;confirm_delete_completed_snapshots:boolean}
interface Config { operations?: WafOperations; apache_cc?: {engine_job_id:string}; profile: string; rate_per_second: number; country?:CountryPolicy; body?: {engine_job_id: string; sites: BodySite[]}; trusted_proxy?: TrustedProxy; body_log_rotation?:BodyLogRotation; body_log_retention?:BodyLogRetention; policy: { schema_version: number; revision: number; mode: string; cc_enabled: boolean; burst: number; groups: Record<string, boolean>; lists: Record<string, Entry[]>; rules: Rule[]; sites: SitePolicy[]; cc_rules: CCRule[] } }
interface Status { installed: boolean; healthy: boolean; enabled: boolean; state_unknown?: boolean; version?: string; detail: string }
type Site = WafSiteChoice;
interface Dimension { name: string; count: number }
interface Event { path_truncated?:boolean; country?: string; country_data?: string; time: string; site: string; site_id?: string; ip: string; peer?: string; path?: string; method: string; status: number; reason: string; action: string; rate?: string }
interface Report { metadata_best_effort?:boolean; cc_log_capacity_near_limit?:boolean; cc_log_tail_incomplete?:boolean; events: Event[]; total: number; blocked: number; observed: number; sources: number; partial: boolean; scanned: number; rules: Dimension[]; ips: Dimension[]; sites: Dimension[]; hours: Dimension[]; from: string; to: string }
interface BodyEvent { time: string; site_id: string; rule_id: number; phase: number; severity: number; disruptive_mark: boolean }
interface BodyReport { events: BodyEvent[]; rule_matches: number; available: boolean; partial: boolean; rejected_lines: number; scanned: number; counting_contract: string; log_bytes: number; max_bytes: number; capacity_exhausted: boolean; legacy_log: boolean; metadata_best_effort: boolean }
interface BodyArchive {id:string;captured_at:string;bytes:number;sha256:string;state:string}
interface BodyRecovery {archive:BodyArchive;index_sha256:string;snapshot_sha256:string;snapshot_bytes:number;snapshot_missing:boolean}
interface BodyRotationRecord { id:string; state:string; checked_at:string; window_started_at:string; last_rotation_at?:string; log_bytes:number; archive_count:number; policy_revision:number; history:{id:string;at:string;outcome:string;archive?:BodyArchive}[] }
interface BodyRotationStatus { available:boolean; enabled:boolean; stale:boolean; sha256?:string; record?:BodyRotationRecord; message?:string; history_limit:number; automatic_archive_deletion:boolean }
interface History { id: string; kind: string; state: string; error: string; created_at: string }
const props = defineProps<{ api: API; engine?: "nginx-waf" | "apache-waf"; initialNginxTarget?:string; onInstall: (id: string, settings: Record<string, unknown>) => Promise<string>; onJob?: (id: string) => Promise<void> 
actor?: string;
onSiteSettings?: (id: string) => void;
active?: boolean;
}>();
const engine = props.engine || "nginx-waf";
const apache = engine === "apache-waf";
const engineName = apache ? "Apache" : "Nginx";
const endpoint = (operation: string) => `/software/${engine}/${operation}`;
const groups = [ { id: "method", name: "危险请求方法", hint: "阻断 TRACE / TRACK" }, { id: "sql", name: "SQL 注入特征", hint: "URI / 查询参数中的常见注入特征" }, { id: "xss", name: "XSS 特征", hint: "脚本标签与危险协议特征" }, { id: "command", name: "命令执行特征", hint: "常见脚本执行与下载命令特征" }, { id: "traversal", name: "敏感路径访问", hint: "路径穿越、.git / .env 等暴露" }, { id: "scanner", name: "扫描器识别", hint: "已知扫描器 User-Agent 特征" }, { id: "cookie", name: "Cookie 特征检查", hint: "可选；匹配特征但不记录 Cookie 内容" } ];
const listKinds = [ { id: "ip_allow", name: "IP 白名单" }, { id: "ip_deny", name: "IP 黑名单" }, { id: "url_allow", name: "URL 白名单" }, { id: "url_deny", name: "URL 黑名单" }, { id: "ua_allow", name: "UA 白名单" }, { id: "ua_deny", name: "UA 黑名单" } ];
const fields = [{ id: "uri", name: "请求路径" }, { id: "args", name: "查询参数" }, { id: "user_agent", name: "User-Agent" }, { id: "method", name: "请求方法" }, { id: "cookie", name: "Cookie" }];
const modeLabel = (mode: string) => ({ block: "阻断", observe: "观察", off: "停用", inherit: "继承全局" }[mode] || mode);
const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const newID = () => randomId().replaceAll("-", "");
const cfg = ref<Config>(), applied = ref<Config>(), status = ref<Status>(), sites = ref<Site[]>([]), implementation = ref("");
const installedCapabilities = computed(() => wafCapabilities(status.value?.version, !!status.value?.installed, apache));

const installState = computed(() => softwareInstallState(status.value ? {id:engine,...status.value} : undefined));
const configurationVersionMatches = computed(() => installState.value !== "unknown" && wafConfigurationVersionMatches(engine, status.value!.installed, status.value?.version, implementation.value));
const apacheCCSupported = computed(() => apache && status.value?.installed === true && ["2.5.0","2.5.1"].includes(status.value.version || "") && implementation.value === status.value.version);
const ccObservationSupported = computed(() => apacheCCSupported.value || installedCapabilities.value.ccObservation);
const bodyRotationSupported = computed(() => installedCapabilities.value.bodyRotation);
const bodyRetentionSupported = computed(() => installedCapabilities.value.bodyRetention);
function useCountryDataset(detail:CountryDetail) {
  if(apache||busy.value||!cfg.value||!configurationVersionMatches.value||!props.actor||!isCountryWafVersion(status.value?.version))return;
  try {cfg.value.country=countryDraftFromOriginal(detail,props.actor);tab.value="country-policy";saved.value="已载入停用状态的地域草稿；选择规则并保存验证后才会生效。";}
  catch(cause){error.value=(cause as Error).message;}
}
const rateOutcome = (value?: string) => ({REJECTED:"已拒绝",REJECTED_DRY_RUN:"模拟拒绝（放行）",DELAYED_DRY_RUN:"模拟延迟（放行）",DELAYED:"已延迟",PASSED:"通过"}[value || ""] || "—");
const defaults = ref<Config>();
const tab = ref(props.initialNginxTarget&&!apache?"body":"overview"), busy = ref(false), reportBusy = ref(false), error = ref(""), saved = ref(""), preview = ref("");
const pendingApply = ref<{
    kind: WafApplyKind;
    key: string;
    settings: Record<string, unknown>;
    job?: string;
}>();

const recoveredApplyNote = ref("");
const countryAvailable = computed(() =>
  !!status.value?.installed && isCountryWafVersion(status.value.version) && !!props.actor,
);
const nginxNavigation = computed(() => [
  { label: "概览与监控", pages: [
    { id: "overview", label: "防护概览" }, { id: "attack-map", label: "攻击地图" }, { id: "attack-report", label: "拦截报表" },
  ] },
  { label: "站点防护列表", pages: [{ id: "sites", label: "站点列表" }, { id: "trusted-proxy", label: "可信代理" }] },
  { label: "全局防御规则", pages: [
    { id: "global", label: "防御模块" }, { id: "cc", label: "CC 限流" }, { id: "body", label: "请求体防护" },
    { id: "config", label: "配置与版本" }, { id: "config-backups", label: "配置备份" },
    { id: "history", label: "操作记录" }, { id: "request-recovery", label: "原任务恢复" },
  ] },
  { label: "黑白名单与地区限制", pages: [
    { id: "lists", label: "黑白名单" },
    ...(countryAvailable.value ? [
      { id: "country-policy", label: "地区策略" }, { id: "subnational", label: "省市限制" }, { id: "country", label: "网段数据" },
    ] : []),
  ] },
  { label: "自定义规则 / UA 过滤", pages: [{ id: "rules", label: "自定义规则" }, { id: "ua-presets", label: "UA 过滤" }] },
  { label: "拦截日志与封锁记录", pages: [{ id: "logs", label: "事件查询" }, { id: "temporary-bans", label: "临时封禁" }] },
]);
const operationsAvailable = computed(() => status.value?.installed === true && status.value.version === "2.7.0" && configurationVersionMatches.value);
const banPrefill = ref<{ ip: string; site: string }>();
const loadRegionCatalogue = () => props.api<{release: string; regions: {id: string; province: string; city?: string}[]}>("/software/nginx-waf/regions");
function prepareTemporaryBan(ip: string, site: string) {
  if (!operationsAvailable.value || !sites.value.some(item => item.id === site)) return;
  banPrefill.value = { ip, site };
  tab.value = "temporary-bans";
}
const nginxSection = computed(() => nginxNavigation.value.find(section =>
  section.pages.some(page => page.id === tab.value),
));
const nginxConfigurationPages = new Set([
  "global", "cc", "trusted-proxy", "body", "lists", "rules", "ua-presets", "config", "country-policy", "temporary-bans", "subnational",
]);
watch([countryAvailable, busy], ([available, loading]) => {
  if (!apache && !loading && status.value && !available && (["country", "country-policy", "subnational"].includes(tab.value))) {
    tab.value = "overview";
  }
});

const report = ref<Report>(), history = ref<History[]>([]), jsonInput = ref("");
const engines = ref<EngineStatus[]>([]), engineJob = ref<EngineStatus>(), engineBusy = ref(false), bodySite = ref("");
const engineJobKnown=ref(true);
const nginxTargets=ref<NginxTarget[]>([]), activeNginx=ref(""), engineTarget=ref(props.initialNginxTarget||"");
const runtimeKnown=ref(false), enginesKnown=ref(false), engineContextBusy=ref(false), engineContextError=ref(""), engineCheckedAt=ref("");
let engineTargetInitialized=!!props.initialNginxTarget;
const intentStorageKey=`panel-waf-engine-build:${window.location.origin}${window.location.pathname}`;
const pendingBuild=ref<WafBuildIntent>();const pendingNotFound=ref(false);
try{pendingBuild.value=parseWafBuildIntent(sessionStorage.getItem(intentStorageKey));}catch{/* Request identity remains in memory if storage is unavailable. */}
function keepBuildIntent(value:WafBuildIntent|undefined){pendingBuild.value=value;pendingNotFound.value=false;try{if(value)sessionStorage.setItem(intentStorageKey,JSON.stringify(value));else sessionStorage.removeItem(intentStorageKey);}catch{/* No credentials are stored. */}}
const activeBuild=computed(()=>!!engineJob.value&&(!engineJobKnown.value||["queued","running"].includes(engineJob.value.state))||engines.value.some(x=>["queued","running"].includes(x.state)));
const validBuildTarget=computed(()=>runtimeKnown.value&&nginxTargets.value.some(x=>x.id===engineTarget.value));
const canBuildEngine=computed(()=>validBuildTarget.value&&enginesKnown.value&&!activeBuild.value&&!engineBusy.value&&!busy.value&&!engineContextBusy.value&&!pendingBuild.value);
const compatible=(item:EngineStatus)=>engineCompatibility(item,nginxTargets.value,activeNginx.value,runtimeKnown.value&&enginesKnown.value);
const targetLabel=(id:string)=>nginxTargets.value.find(x=>x.id===id)?.label||id||"尚未选择";
const bodyReport = ref<BodyReport>(), bodyReportBusy = ref(false), bodyPage = ref(1), bodyFilter = ref({site_id:"",rule:"",phase:""});
const bodyArchives = ref<BodyArchive[]>([]), bodyLogBusy = ref(false);
const bodyInventoryKnown = ref(false);
const bodyInventoryView = computed(() => bodyInventoryPresentation(bodyInventoryKnown.value, bodyArchives.value.length));
const bodyRotation = ref<BodyRotationStatus>(), bodyRotationError = ref("");
const bodyRetentionSafety = ref({blocked:false,unverified:true,busy:false});
const bodyRetentionPreventRotation = computed(() => bodyRetentionSupported.value && (bodyRetentionSafety.value.blocked || bodyRetentionSafety.value.unverified || bodyRetentionSafety.value.busy));
let bodyRotationTimer: ReturnType<typeof setTimeout> | undefined;
const bodyRotationState = (v?:string) => ({idle:"等待触发",rotating:"轮转中，结果尚未确认",completed:"备份与轮转已核对",blocked:"暂停，历史保留",unknown:"结果未知，需核对",retained_unknown:"未知结果已保留，未宣称成功"}[v || ""] || "尚无调度记录");
function toggleBodyRotation(value: string | number | boolean) {
  if (!cfg.value || !bodyRotationSupported.value) return;
  cfg.value.body_log_rotation ||= {enabled:false,rotate_mib:16,max_age_minutes:60};
  cfg.value.body_log_rotation.enabled = value === true;
}
const refreshBodyRotation = createRotationRefresh<BodyRotationStatus>({
  supported: () => !disposed && !!bodyRotationSupported.value,
  readStatus: () => props.api<BodyRotationStatus>(endpoint("body-log/rotation")),
  applyStatus: value => { bodyRotation.value = value; },
  // The per-minute check time changes even when no rotation occurred. Do not
  // rescan up to 4 MiB merely because that clock advanced.
  fingerprint: value => JSON.stringify([value.available, value.record?.state,
    value.record?.archive_count, value.record?.last_rotation_at, value.record?.history]),
  refreshEvidence: async () => {
    if (disposed || bodyReportBusy.value || bodyLogBusy.value) {
      bodyRotationError.value = "库存与报表尚待刷新，将在下一次状态检查重试";
      return false;
    }
    const [reportRead] = await Promise.all([refreshBodyReport(true), refreshBodyArchives()]);
    if (!reportRead) throw new Error("规则报表尚未核验，库存与报表不能当成最新状态");
    return true;
  },
  clearError: () => { bodyRotationError.value = ""; },
  onError: e => { bodyRotationError.value = (e as Error).message; },
});
function scheduleBodyRotationStatus() {
  if(bodyRotationTimer)clearTimeout(bodyRotationTimer);
  if(disposed || props.active === false || tab.value!=="body" || !bodyRotationSupported.value)return;
  bodyRotationTimer=setTimeout(async()=>{await refreshBodyRotation();scheduleBodyRotationStatus();},30000);
}
async function retainAutomaticRotation() {
  if(bodyLogBusy.value || !bodyRotation.value?.sha256)return;
  bodyLogBusy.value=true;error.value="";
  try {await props.api(endpoint("body-log/rotation/retain"),"POST",{sha256:bodyRotation.value.sha256,acknowledge_unknown_rotation_not_repeated:true},newID());await refreshBodyRotation();saved.value="已按摘要保留未知轮转结果；当前日志与快照没有删除或再次截断。";}
  catch(e){error.value=(e as Error).message;}finally{bodyLogBusy.value=false;}
}
type BodyIndexStage = {id:string;bytes:number;sha256:string};
const bodyRecovery = ref<BodyRecovery[]>([]), bodyInventoryWarning = ref(""), bodyIndexStages = ref<BodyIndexStage[]>([]);
const bodyArchiveState = (state:string) => ({completed:"备份与轮转完成",prepared:"轮转未确认完成",copying:"复制未完成",removing:"删除未完成，可按原摘要重试",retained:"证据已保留，轮转结果未知","retained-incomplete":"不完整快照已保留","retained-missing":"快照缺失，仅保留原意图"}[state] || state);
const bodyBytes = (bytes:number) => bytes < 1024 ? `${bytes} 字节` : bytes < 1048576 ? `${(bytes/1024).toFixed(2)} KiB` : `${(bytes/1048576).toFixed(2)} MiB`;
const exportedBodyArchives = ref<string[]>([]);
const bodyRange = ref<[Date, Date]>();
let engineTimer: ReturnType<typeof setTimeout> | undefined;
let enginePollRevision=0;
let disposed = false;
const upgradeIntent = ref<WafUpgradeIntent>();
const upgradeTrackingBlocked = ref(false);
if (!apache) {
  try { upgradeIntent.value = readWafUpgradeIntent(sessionStorage); }
  catch (e) { upgradeTrackingBlocked.value = true; error.value = (e as Error).message; }
}
const sharedUpdateAvailable = computed(() => wafSharedUpdateAvailable(status.value?.version, implementation.value, !!status.value?.installed, apache));
const sharedUpdateRequired = computed(() => !apache && status.value?.installed && implementation.value === WAF_SHARED_VERSION && status.value.version !== WAF_SHARED_VERSION);

async function updateSharedRules() {
  if (apache || busy.value || upgradeTrackingBlocked.value || dirty.value || !upgradeIntent.value && (!sharedUpdateAvailable.value || !status.value?.healthy)) return;
  if (!upgradeIntent.value) {
    try { await ElMessageBox.confirm(WAF_UPGRADE_NOTICE, `更新 Nginx 防火墙至 ${WAF_SHARED_VERSION}`, { type: "warning", confirmButtonText: "更新并保留配置", cancelButtonText: "取消" }); }
    catch { return; }
  }
  busy.value = true; error.value = ""; saved.value = "";
  try {
    const intent = await ensureWafUpgradeJob(props.api, sessionStorage, newID);
    upgradeIntent.value = intent;
    if (intent.jobID && props.onJob) await props.onJob(intent.jobID);
    for (let n = 0; n < 900 && !disposed; n++) {
      const job = await readWafUpgradeJob(props.api, intent);
      if (disposed) return;
      if (job.state === "succeeded") {
        await loadConfig();
        if (status.value?.version !== WAF_SHARED_VERSION || !status.value.healthy) throw new Error("更新任务已完成，但当前防护状态尚未核实；原任务跟踪已保留，请继续核对。");
        completeWafUpgradeTracking(sessionStorage, intent); upgradeIntent.value = undefined;
        await refreshHistory(); saved.value = "防火墙更新完成，已核对当前生效版本和防护状态；原配置已保留。";
        return;
      }
      if (["failed", "needs_attention", "canceled", "cancelled"].includes(job.state)) throw new Error(job.error || "原更新任务尚未成功，请打开任务详情核对并明确重试。");
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    if (!disposed) error.value = "原更新任务仍待核对；跟踪记录已保留，继续核对不会新建更新。";
  } catch (e) {
    if (!disposed) {
      try { upgradeIntent.value = readWafUpgradeIntent(sessionStorage); }
      catch { upgradeTrackingBlocked.value = true; }
      error.value = (e as Error).message;
    }
  } finally { if (!disposed) busy.value = false; }
}
watch([tab,bodyRotationSupported,() => props.active],()=>scheduleBodyRotationStatus());
watch(() => props.initialNginxTarget, target => {
  if (apache || !target) return;
  tab.value = "body";
  if (!activeBuild.value && !pendingBuild.value) {
    engineTarget.value = target;
    engineTargetInitialized = true;
  }
});
const verifiedEngines = computed(() => engines.value.filter(x => compatible(x).selectable));
const bodyDefault = (): BodyPolicy => ({ mode: "observe", paranoia_level: 1, inbound_threshold: 5, body_limit_kib: 1024, non_file_limit_kib: 256, json_depth: 64, argument_limit: 256 });
const buildState = (s: string) => ({ queued:"排队", running:"构建中", ready:"程序已验证", succeeded:"构建任务完成", failed:"构建失败", needs_attention:"需要核对" }[s] || s);
const filter = ref({ site_id: "", ip: "", rule: "", action: "", keyword: "" }), range = ref<[Date, Date]>(), page = ref(1), limit = 50;
const logPeriods = [
  { value: "last-24-hours", label: "近 24 小时" },
  { value: "today", label: "今天" },
  { value: "yesterday", label: "昨天" },
] as const;
const reportPreset = ref<{ period: WAFReportPeriod; range: [Date, Date]; timeZone: string }>();
function reportPeriodSelected(period: WAFReportPeriod) {
  const selected = reportPreset.value;
  return selected?.period === period && selected.timeZone === panelTimeZone.value &&
    range.value?.[0]?.getTime() === selected.range[0].getTime() &&
    range.value?.[1]?.getTime() === selected.range[1].getTime();
}
function selectReportPeriod(period: WAFReportPeriod) {
  if (!status.value?.installed || reportBusy.value) return;
  const timeZone = panelTimeZone.value;
  const dates = wafReportPeriod(period, timeZone);
  reportPreset.value = { period, range: dates, timeZone };
  range.value = dates;
  void refreshReport(true);
}
const todayBlocked = ref<Report>();
const overviewPeriods = [
  { value: "hour", label: "近 1 小时" },
  { value: "today", label: "今日" },
  { value: "week", label: "近 7 天" },
] as const;
type OverviewPeriod = typeof overviewPeriods[number]["value"];
const overviewSelection = ref<{ period: OverviewPeriod; from: string; to: string }>();
function selectOverviewPeriod(period: OverviewPeriod) {
  if (!status.value?.installed || reportBusy.value) return;
  const end = new Date(Math.floor(Date.now() / 1000) * 1000);
  const dates = period === "today" ? wafReportPeriod("today", panelTimeZone.value, end) :
    [new Date(end.getTime() - (period === "hour" ? 1 : 168) * 3600_000), end] as [Date, Date];
  range.value = dates;
  const [from, to] = dates.map(date => date.toISOString().replace(".000Z", "Z"));
  overviewSelection.value = { period, from, to };
  void refreshReport(true);
}
const activeOverviewPeriod = computed(() => {
  const selected = overviewSelection.value;
  const result = report.value;
  if (!reportScopeChanged.value && result && selected?.from === result.from && selected.to === result.to) return selected.period;
});
const overviewTrend = computed(() => {
  const result = report.value;
  if (!result?.hours.length) return [];
  const start = Date.parse(result.from), end = Date.parse(result.to);
  const daily = end - start > 48 * 3600_000;
  const interval = (daily ? 24 : 1) * 3600_000;
  const counts = new Map<string, number>();
  for (const hour of result.hours) {
    const label = daily ? hour.name.slice(0, 10) : hour.name;
    counts.set(label, (counts.get(label) ?? 0) + hour.count);
  }
  const peak = Math.max(1, ...counts.values());
  const points = [];
  for (let time = Math.floor(start / interval) * interval; time <= end; time += interval) {
    const label = new Date(time).toISOString().slice(0, daily ? 10 : 16).replace("T", " ");
    const count = counts.get(label) ?? 0;
    points.push({ label, count, height: 100 * count / peak });
  }
  return points;
});
const overviewRankings = computed(() => [
  { id: "rule", label: "防护类型", items: report.value?.rules.slice(0, 5) ?? [] },
  { id: "site", label: "受保护站点 Top 5", items: report.value?.sites.slice(0, 5) ?? [] },
] as const);
function openOverviewRanking(kind: "rule" | "site", name: string) {
  const confirmed = confirmedReport.value;
  if (!confirmed || reportBusy.value || reportScopeChanged.value) return;
  const site = kind === "site" ? sites.value.find(item => item.domain === name) : undefined;
  if (kind === "site" && !site) return;
  const { site_id, ip, rule, action, keyword = "" } = confirmed.draft;
  filter.value = { site_id: site?.id ?? site_id, ip, rule: kind === "rule" ? name : rule, action, keyword };
  range.value = [new Date(confirmed.range.from), new Date(confirmed.range.to)];
  tab.value = "logs";
  void refreshReport(true);
}
const reportAutoRefresh = ref(false);
const measuredNow = ref(Date.now());
let reportInterval: ReturnType<typeof setInterval> | undefined;
let headlineController: AbortController | undefined;
const headlineMetrics = computed(() => {
  const read = todayBlocked.value;
  const temporary = applied.value?.operations?.temporary_bans ?? [];
  const activeBans = status.value?.healthy && applied.value?.policy.mode === "block"
    ? new Set(temporary.filter(row => !row.revoked && Date.parse(row.expires_at) > measuredNow.value &&
      !["off", "observe"].includes(applied.value?.policy.sites.find(site => site.site_id === row.site_id)?.mode || ""))
      .map(row => row.ip)).size : undefined;
  const ruled = (name: string) => read?.rules.find(row => row.name === name)?.count ??
    (read && read.rules.length < 20 ? 0 : undefined);
  return [
    { label: "今日拦截", value: read?.blocked, rule: "" },
    { label: "今日 CC 拦截", value: ruled("cc"), rule: "cc" },
    { label: "今日扫描器拦截", value: ruled("scanner"), rule: "scanner" },
    { label: "临时封禁 IP", value: activeBans, rule: "bans" },
  ];
});
const overviewMetrics = computed(() => [
  { label: "防护事件", count: report.value?.total },
  { label: "已阻断", count: report.value?.blocked },
  { label: "仅观察", count: report.value?.observed },
  { label: "来源 IP", count: report.value?.sources },
]);
async function readHeadlineEvents() {
  if (apache || status.value?.installed !== true || props.active === false || headlineController || disposed) return;
  const controller = new AbortController();
  headlineController = controller;
  const actor = props.actor;
  const [from, to] = wafReportPeriod("today", panelTimeZone.value);
  const draft = wafDraft({site_id: "", ip: "", rule: "", action: "block", keyword: ""}, [from, to]);
  try {
    const read = await props.api<Report>(reportURL(draft, 1, 50), "GET", undefined, undefined, controller.signal);
    if (!disposed && !controller.signal.aborted && actor === props.actor && headlineController === controller &&
        wafReportScope(read, draft, 1, 50)) todayBlocked.value = read;
  } catch {
    if (headlineController === controller) todayBlocked.value = undefined;
  } finally {
    if (headlineController === controller) headlineController = undefined;
  }
}
function openHeadlineEvents(rule: string) {
  if (!status.value?.installed || reportBusy.value) return;
  if (rule === "bans") { tab.value = "temporary-bans"; return; }
  filter.value = { site_id: "", ip: "", rule, action: "block", keyword: "" };
  tab.value = "logs";
  selectReportPeriod("today");
}
function setWafMode(mode: string) {
  if (!cfg.value || !configurationVersionMatches.value || pendingApply.value || busy.value || !["block", "observe", "off"].includes(mode)) return;
  cfg.value.policy.mode = mode;
  tab.value = "global";
}
const uaBots = ["GPTBot", "ClaudeBot", "Bytespider", "AhrefsBot", "SemrushBot", "MJ12bot", "Scrapy", "python-requests"];
const uaSelection = ref<string[]>([]);
const uaProbe = ref("");
const uaProbeSite = ref("");
const uaProbeSiteAvailable = computed(() => !uaProbeSite.value || sites.value.some(site => site.id === uaProbeSite.value));
const uaMatches = computed(() => {
  const config = cfg.value;
  const value = uaProbe.value.toLowerCase();
  if (!value.trim() || !config || !uaProbeSiteAvailable.value) return [];
  return (["ua_allow", "ua_deny"] as const).flatMap(kind =>
    (config.policy.lists[kind] || [])
      .filter(entry => (!entry.site_id || entry.site_id === uaProbeSite.value) && value.includes(entry.value.toLowerCase()))
      .map(entry => ({ value: entry.value, scope: siteName(entry.site_id), kind })));
});
const uaProbeResult = computed(() => {
  if (!uaProbeSiteAvailable.value) return "该站点已不在可用列表，请重新选择。";
  if (!uaProbe.value.trim()) return "";
  if (uaMatches.value.some(entry => entry.kind === "ua_allow")) return "UA 白名单命中";
  if (uaMatches.value.length) return "UA 黑名单命中";
  return "未命中 UA 名单";
});
function addUASelection() {
  if (!cfg.value || pendingApply.value || !configurationVersionMatches.value || busy.value) return;
  listKind.value = "ua_deny";
  if (appendList(uaSelection.value.filter(value => uaBots.includes(value)))) {
    uaSelection.value = [];
    tab.value = "lists";
  }
}
const eventDetail = ref<Event>();
watch([tab, () => props.actor, () => props.active], () => { eventDetail.value = undefined; });
function resetEventFilters() {
  if (reportBusy.value) return;
  filter.value = { site_id: "", ip: "", rule: "", action: "", keyword: "" };
  range.value = undefined;
  reportPreset.value = undefined;
  void refreshReport(true);
}
const confirmedReport=ref<{draft:WAFDraft;range:WAFRange}>();
const reportError=ref("");
const reportDraft=()=>wafDraft(filter.value,range.value);
const reportScopeChanged=computed(()=>{
  if(!confirmedReport.value)return false;
  try{return JSON.stringify(confirmedReport.value.draft)!==JSON.stringify(reportDraft());}
  catch{return true;}
});
const reportCanExport=computed(()=>!!report.value&&!!confirmedReport.value&&!reportScopeChanged.value&&!reportBusy.value&&status.value?.installed===true);
const reportEmptyLabel=computed(()=>report.value?'没有符合已返回范围的真实事件':reportBusy.value?'正在读取真实事件…':'尚未取得可核对的事件报告');
const reportScopeText=computed(()=>{
  if(!report.value||!confirmedReport.value)return "";
  const d=confirmedReport.value.draft;
  return [d.site_id?siteName(d.site_id):"全部站点",d.ip||"全部来源",d.rule?reasonName(d.rule):"全部规则",
    d.action==="block"?"已阻断":d.action==="observe"?"仅观察":"全部动作",
    d.keyword ? `关键词 ${d.keyword}` : ""].filter(Boolean).join(" · ");
});
let reportController:AbortController|undefined;
watch(()=>props.actor,()=>{
  reportController?.abort();reportController=undefined;reportBusy.value=false;
  report.value=undefined;confirmedReport.value=undefined;reportError.value="";page.value=1;
},{flush:"sync"});
const listKind = ref("ip_deny"), listScope = ref(""), listValue = ref(""), siteSearch = ref(""), selectedSite = ref("");
const ipEntryMode = ref("text");
const ipStart = ref(""), ipEnd = ref(""), listSearch = ref("");
const visibleList = computed(() => {
  const entries = cfg.value?.policy.lists[listKind.value] || [];
  const query = listSearch.value.trim().toLowerCase();
  return query ? entries.filter(entry => `${entry.value} ${siteName(entry.site_id)}`.toLowerCase().includes(query)) : entries;
});
watch(listKind, () => { listSearch.value = ""; });
const blankRule = (): Omit<Rule, "id"> => ({ name: "", site_id: "", field: "uri", operator: "contains", value: "", action: "block", enabled: true });
const newRule = ref(blankRule());
const customRulePane = ref(false);
const editedRuleID = ref("");
function openCustomRule(rule?: Rule) {
  if (!cfg.value || busy.value || pendingApply.value || !configurationVersionMatches.value) return;
  editedRuleID.value = rule?.id || "";
  newRule.value = rule ? clone(rule) : blankRule();
  customRulePane.value = true;
}
function moveCustomRule(id: string, step: -1 | 1) {
  if (!cfg.value || busy.value || pendingApply.value || !configurationVersionMatches.value) return;
  const rules = cfg.value.policy.rules;
  const index = rules.findIndex(rule => rule.id === id);
  const destination = index + step;
  if (index < 0 || destination < 0 || destination >= rules.length) return;
  const [item] = rules.splice(index, 1);
  rules.splice(destination, 0, item);
}
const newCC = ref<Omit<CCRule, "id">>({ site_id: "", path: "", prefix: false, rate_per_second: 5, burst: 10, enabled: true });
const dirty = computed(() => !!cfg.value && JSON.stringify(cfg.value) !== JSON.stringify(applied.value));
const disabledTrustedProxy = (): TrustedProxy => ({ enabled:false, header:"X-Forwarded-For", recursive:apache, trusted_cidrs:[], acknowledge_header_control:false });
function toggleTrustedProxy(value: string | number | boolean) {
  if (!cfg.value) return;
  cfg.value.trusted_proxy ||= disabledTrustedProxy();
  cfg.value.trusted_proxy.enabled = value === true;
	if (apache && value === true) { cfg.value.trusted_proxy.header = "X-Forwarded-For"; cfg.value.trusted_proxy.recursive = true; }
  cfg.value.trusted_proxy.acknowledge_header_control = false;
}
function changeTrustedProxyHeader(value: string) {
  if (!cfg.value?.trusted_proxy || !["X-Forwarded-For","X-Real-IP"].includes(value)) return;
  cfg.value.trusted_proxy.header = value as TrustedProxy["header"];
  cfg.value.trusted_proxy.acknowledge_header_control = false;
  if (value === "X-Real-IP") cfg.value.trusted_proxy.recursive = false;
}
function changeTrustedProxyRecursive() { if (cfg.value?.trusted_proxy) cfg.value.trusted_proxy.acknowledge_header_control = false; }
// Keep raw textarea edits separate so Enter and a partially typed CIDR are
// not erased by a normalizing computed setter. Normalize only the payload.
const trustedProxyCIDRs = ref("");
watch(cfg, value => { trustedProxyCIDRs.value = (value?.trusted_proxy?.trusted_cidrs || []).join("\n"); }, {flush:"sync"});
function editTrustedProxyCIDRs(value: string) {
  if (!cfg.value?.trusted_proxy) return;
  cfg.value.trusted_proxy.trusted_cidrs = value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
  cfg.value.trusted_proxy.acknowledge_header_control = false;
}
const listCount = computed(() => Object.values(cfg.value?.policy.lists || {}).reduce((sum, xs) => sum + xs.length, 0));
const protectionGroups=computed(()=>{
 const groups={all:sites.value.length,disabled:0,enabled:0,cc:0,custom:0}
 for(const site of sites.value){
  const rule=savedSitePolicies.value.get(site.id)
  if(rule)groups.custom++
  if(!site.settings.waf_enabled||applied.value?.policy.mode==='off'||rule?.mode==='off'){groups.disabled++;continue}
  if(!applied.value)continue
  groups.enabled++
  if(rule?.cc_enabled??applied.value.policy.cc_enabled)groups.cc++
 }
 return groups
})
function showProtection(filter:string){
 siteSearch.value='';siteStatusFilter.value=filter;tab.value='sites'
}
const scopedSites = computed(() => sites.value.filter(site => {
  const term = siteSearch.value.trim().toLowerCase();
  if (term && !`${site.name} ${site.domain}`.toLowerCase().includes(term)) return false;
  if (apache || siteStatusFilter.value === "all") return true;
  const mode = savedSitePolicies.value.get(site.id)?.mode || "inherit";
  if(siteStatusFilter.value==="custom")return savedSitePolicies.value.has(site.id)
  if(!applied.value)return false
  const enabled = site.settings.waf_enabled && applied.value.policy.mode !== "off" && mode !== "off";
  if (siteStatusFilter.value === "enabled") return enabled;
  if (siteStatusFilter.value === "disabled") return !enabled;
  return enabled && (savedSitePolicies.value.get(site.id)?.cc_enabled ?? applied.value?.policy.cc_enabled) === true;
}));
const siteInventoryPage = ref(1);
const siteInventoryLimit = 15;
const siteStatusFilter = ref("all");
const sitePolicyDraft = ref<SitePolicy>();
watch([siteSearch, siteStatusFilter], () => { siteInventoryPage.value = 1; });
watch(scopedSites, (current) => {
  siteInventoryPage.value = Math.min(siteInventoryPage.value, Math.max(1, Math.ceil(current.length / siteInventoryLimit)));
});
const siteInventory = computed(() => scopedSites.value.slice(
  (siteInventoryPage.value - 1) * siteInventoryLimit,
  siteInventoryPage.value * siteInventoryLimit,
));
const savedSitePolicies = computed(() => new Map(applied.value?.policy.sites.map(policy => [policy.site_id, policy])));
const draftSitePolicies = computed(() => new Map(cfg.value?.policy.sites.map(policy => [policy.site_id, policy])));
const sitePoliciesInEditor = computed(() => cfg.value?.policy.sites ?? []);
function savedSiteMode(id: string) {
  const mode = savedSitePolicies.value.get(id)?.mode;
  return !mode || mode === "inherit" ? `继承 · ${modeLabel(applied.value?.policy.mode || "")}` : modeLabel(mode);
}
function editNginxSite(id: string) {
  if (!cfg.value || busy.value || pendingApply.value || !configurationVersionMatches.value ||
      !sites.value.some(site => site.id === id)) return;
  const existing = draftSitePolicies.value.get(id);
  sitePolicyDraft.value = existing ? clone(existing) : {
    site_id: id, mode: "inherit", rate_per_second: 0, burst: 0, groups: {},
  };
}
function saveNginxSiteDraft() {
  const item = sitePolicyDraft.value;
  const config = cfg.value;
  if (!item || !config || busy.value || pendingApply.value || !configurationVersionMatches.value ||
      !sites.value.some(site => site.id === item.site_id)) return;
  const index = config.policy.sites.findIndex(row => row.site_id === item.site_id);
  if (index >= 0) config.policy.sites.splice(index, 1, clone(item));
  else if (config.policy.sites.length < 64) config.policy.sites.push(clone(item));
  else { ElMessage.warning("站点独立策略已达上限"); return; }
  sitePolicyDraft.value = undefined;
}
function showSiteEvents(id: string) {
  if (!status.value?.installed || reportBusy.value || !sites.value.some(site => site.id === id)) return;
  filter.value = { site_id: id, ip: "", rule: "", action: "", keyword: "" };
  range.value = undefined;
  tab.value = "logs";
  void refreshReport(true);
}
const siteName = (id?: string) => !id ? "全部受管站点" : sites.value.find(s => s.id === id)?.domain || `失效站点 ${id}`;
const reasonName = (id: string) => groups.find(g => g.id === id)?.name || ({ country: "国家 / 地区策略", subnational: "国内省市限制", "temporary-ban": "临时封禁", cc: "CC 请求限速", "cc-capacity":"CC 计数空间不足", "cc-unavailable":"CC 状态暂不可用", "ip-deny": "IP 黑名单", "url-deny": "URL 黑名单", "ua-deny": "UA 黑名单", "legacy-args": "旧版参数规则", "legacy-uri": "旧版地址规则" }[id]) || cfg.value?.policy.rules.find(r => `custom-${r.id}` === id)?.name || id;
async function loadConfig() {
	status.value = undefined;
  saved.value = "";
  const out = await props.api<{ settings: Config; defaults: Config; status: Status; implementation_version: string }>(endpoint("config"));
  status.value = out.status; implementation.value = out.implementation_version;
  if (installState.value === "unknown") {
    cfg.value = undefined; applied.value = undefined; saved.value = "";
    error.value = "安装记录尚未核对，不能据此认定未安装或防护已生效。已保留原记录，不提交预览、安装或配置变更。";
    return false;
  }
  defaults.value = clone(out.defaults);
  cfg.value = clone(out.settings); applied.value = clone(out.settings); status.value = out.status; implementation.value = out.implementation_version;
  return true;
}
function reportURL(draft:WAFDraft,page:number,limit:number,window?:WAFRange) {
  return endpoint("report")+"?"+wafReportSearch(draft,page,limit,window);
}
async function refreshReport(reset = false, requestedPage?:number) {
  if (disposed || !status.value?.installed || reportBusy.value) return;
  const previous=confirmedReport.value;
  const changingPage=requestedPage!==undefined;
  if(changingPage && (!previous || reportScopeChanged.value || requestedPage===page.value))return;
  const nextPage=changingPage?requestedPage:reset||!previous?1:page.value;
  const active=new AbortController();reportController=active;reportBusy.value=true;reportError.value="";
  const actor=props.actor;
  const window=changingPage?previous?.range:undefined;
  try {
    const draft=reportDraft();
    const result=await props.api<Report>(reportURL(draft,nextPage,limit,window),"GET",undefined,undefined,active.signal);
    if(disposed||active.signal.aborted||reportController!==active||props.actor!==actor)return;
    const actual=wafReportScope(result,draft,nextPage,limit,window);
    if(!actual)throw Error("服务器返回的事件报告与本次筛选、时间或分页不符。");
    confirmedReport.value={draft,range:actual};report.value=result;page.value=nextPage;
  }catch(cause){
    if(reportController===active&&!active.signal.aborted)reportError.value=cause instanceof Error?cause.message:"事件查询失败。";
  }finally{if(reportController===active){reportController=undefined;reportBusy.value=false;}}
}
async function refreshHistory() { try { history.value = (await props.api<{ entries: History[] }>(endpoint("history"))).entries; } catch (e) { error.value = (e as Error).message; } }
async function refreshEngines() {
  if(apache)return;enginesKnown.value=false;
  const out=await props.api<{entries:EngineStatus[]}>(endpoint("engines"));
  if(!Array.isArray(out.entries)||out.entries.length>192)throw new Error("引擎清单无法核验");
  if(disposed)return;engines.value=out.entries;enginesKnown.value=true;
}
async function refreshEngineContext(){
  if(apache||engineContextBusy.value)return;
  engineContextBusy.value=true;runtimeKnown.value=false;enginesKnown.value=false;engineContextError.value="";activeNginx.value="";
  const outcomes=await Promise.allSettled([props.api<RuntimeInventory>("/runtimes"),refreshEngines()]);
  if(disposed)return;
  const runtime=outcomes[0];
  if(runtime.status==="fulfilled"){
    try{
      nginxTargets.value=installedNginxTargets(runtime.value);runtimeKnown.value=true;
      if(runtime.value.nginx_selection_state==="committed"&&nginxTargets.value.some(x=>x.id===runtime.value.active_nginx))activeNginx.value=runtime.value.active_nginx||"";
      if(!engineTargetInitialized){engineTarget.value=activeNginx.value;engineTargetInitialized=true;}
      if(engineTarget.value&&!nginxTargets.value.some(x=>x.id===engineTarget.value)){engineTarget.value="";engineContextError.value="原目标版本已经不可用，请重新选择；未改绑请求。";}
    }catch(e){engineContextError.value=(e as Error).message;}
  }else engineContextError.value=`运行环境读取失败：${(runtime.reason as Error).message}`;
  if(outcomes[1].status==="rejected")engineContextError.value+=" 引擎状态读取失败，请重新核对。";
  engineCheckedAt.value=new Date().toISOString();engineContextBusy.value=false;
}
function bodyReportURL(exportAll = false) {
  const query = new URLSearchParams({page:String(exportAll ? 1 : bodyPage.value),limit:String(exportAll ? 5000 : 50)});
  for(const [key,value] of Object.entries(bodyFilter.value)) if(value) query.set(key,value);
  if(bodyRange.value) {query.set("from",bodyRange.value[0].toISOString());query.set("to",bodyRange.value[1].toISOString());}
  return `${endpoint("body-report")}?${query}`;
}
async function refreshBodyReport(reset = false) { if(apache || !status.value?.installed || bodyReportBusy.value) return false; if(reset) bodyPage.value=1; bodyReportBusy.value=true; try { bodyReport.value=await props.api<BodyReport>(bodyReportURL()); return true; } catch(e) { error.value=(e as Error).message; return false; } finally {bodyReportBusy.value=false;} }
async function exportBodyReport() { if(bodyReportBusy.value) return;bodyReportBusy.value=true;try {download("yunzhan-waf-body-rule-matches.json",await props.api<BodyReport>(bodyReportURL(true)));}catch(e){error.value=(e as Error).message;}finally{bodyReportBusy.value=false;} }
async function refreshBodyArchives(){
  if(apache||!status.value?.installed)return;
  try {
    const out=await props.api<{entries:BodyArchive[];recovery_entries:BodyRecovery[];index_stages:BodyIndexStage[];inventory_warning:string}>(endpoint("body-log/archives"));
    if(!Array.isArray(out.entries) || out.entries.length>8 || typeof out.inventory_warning!=="string")throw new Error("备份库存响应无法核验");
    bodyArchives.value=out.entries;bodyRecovery.value=out.recovery_entries||[];bodyIndexStages.value=out.index_stages||[];bodyInventoryWarning.value=out.inventory_warning;
    bodyInventoryKnown.value=!out.inventory_warning;
  } catch(e) {bodyInventoryKnown.value=false;throw e;}
}
async function retainBodyIndexStage(item:BodyIndexStage){if(bodyLogBusy.value)return;bodyLogBusy.value=true;error.value="";try{await props.api(endpoint(`body-log/index-stages/${item.id}/retain`),"POST",{sha256:item.sha256,acknowledge_uncommitted_index_not_applied:true},newID());await refreshBodyArchives();saved.value="已按摘要保留未提交索引的原始文件；没有将它接管为有效索引，也未修改当前日志。";}catch(e){error.value=(e as Error).message;}finally{bodyLogBusy.value=false;}}
async function retainBodySnapshot(item:BodyRecovery){if(bodyLogBusy.value)return;bodyLogBusy.value=true;error.value="";try{await props.api(endpoint(`body-log/archives/${item.archive.id}/retain`),"POST",{index_sha256:item.index_sha256,snapshot_sha256:item.snapshot_sha256,snapshot_missing:item.snapshot_missing,acknowledge_unknown_rotation_and_incomplete_snapshot:true},newID());await refreshBodyArchives();saved.value="已保留未完成快照及恢复证据；没有再次截断当前日志，也未把未知结果标成成功。";}catch(e){error.value=(e as Error).message;}finally{bodyLogBusy.value=false;}}
function exportBodyRecovery(item:BodyRecovery){download(`yunzhan-waf-log-recovery-${item.archive.id}.json`,{observed:item,contract:"intent_and_digest_only_not_a_rule_event_export"});exportedBodyArchives.value.push(item.archive.id);}
async function rotateBodyLog(){if(bodyLogBusy.value||bodyRetentionPreventRotation.value)return;bodyLogBusy.value=true;error.value="";try{await props.api(endpoint("body-log/rotate"),"POST",{},newID());await Promise.all([refreshBodyReport(true),refreshBodyArchives()]);saved.value="已持久化私有备份并轮转当前元数据日志；Nginx 未重载，历史未删除。";}catch(e){error.value=(e as Error).message;}finally{bodyLogBusy.value=false;}}
async function exportBodyArchive(id:string){if(bodyLogBusy.value)return;bodyLogBusy.value=true;try{download(`yunzhan-waf-body-snapshot-${id}.json`,await props.api(endpoint(`body-log/archives/${id}`)));exportedBodyArchives.value.push(id);}catch(e){error.value=(e as Error).message;}finally{bodyLogBusy.value=false;}}
async function removeBodyArchive(archive:BodyArchive){if(bodyLogBusy.value||!exportedBodyArchives.value.includes(archive.id))return;bodyLogBusy.value=true;error.value="";try{await props.api(endpoint(`body-log/archives/${archive.id}/remove`),"POST",{sha256:archive.sha256,acknowledge_bounded_export_and_permanent_removal:true},newID());await refreshBodyArchives();saved.value="已永久删除明确选中的日志快照；当前日志和其它备份未修改。";}catch(e){error.value=(e as Error).message;}finally{bodyLogBusy.value=false;}}
async function pollEngine(id: string) {
  const revision=++enginePollRevision;
  if (disposed) return;
  if(engineTimer)clearTimeout(engineTimer);
  engineTimer=undefined;
  engineJobKnown.value=false;
  if(engineJob.value?.job_id!==id)engineJob.value={job_id:id,state:"queued",integrity_verified:false,module_abi_validated:false,build_only:true,steps:[]};
  try {
    const observed=await props.api<EngineStatus>(endpoint(`engine/jobs/${id}`));
    if(disposed||revision!==enginePollRevision)return;
    if(observed.job_id!==id||!Array.isArray(observed.steps))throw new Error("构建任务响应不符");
    engineJob.value=observed;engineJobKnown.value=true;
    await refreshEngineContext();
    if(disposed||revision!==enginePollRevision)return;
    if (["queued", "running"].includes(engineJob.value.state)) engineTimer = setTimeout(() => pollEngine(id), 5000);
    else { await refreshHistory(); if (engineJob.value.state === "ready"&&engineJob.value.integrity_verified&&engineJob.value.module_abi_validated&&enginesKnown.value) saved.value = `已为 ${targetLabel(boundNginxProgram(engineJob.value))} 核对原生程序；没有切换入口或修改网站策略。`; }
  } catch(e) { if(disposed||revision!==enginePollRevision)return;error.value = `暂时无法核实构建状态，未宣称成功：${(e as Error).message}`; engineTimer = setTimeout(() => pollEngine(id), 15000); }
}
async function buildEngine() {
  if (installState.value === "unknown") { error.value = "安装状态尚未核对；未提交引擎构建"; return; }
  if(apache||!canBuildEngine.value)return;
  keepBuildIntent({key:newID(),target:engineTarget.value});await submitBuildIntent();
}
async function resolveBuildIntent(){
  const intent=pendingBuild.value;if(!intent)return;
  const id=await lookupWafBuild(props.api,intent);
  if(disposed||pendingBuild.value?.key!==intent.key)return;
  if(id){keepBuildIntent(undefined);error.value="";saved.value="已找回原构建任务，继续核对同一任务的实际状态。";await pollEngine(id);}else{pendingNotFound.value=true;saved.value="服务器暂未查到原请求。沿原请求重试会保留同一目标和请求标识，不新建另一条请求。";}
}
async function inspectBuildIntent(){
  if(engineBusy.value)return;engineBusy.value=true;error.value="";
  try{await resolveBuildIntent();}catch(e){error.value=`原请求仍待核对：${(e as Error).message}`;}finally{engineBusy.value=false;}
}
async function submitBuildIntent(){
  const intent=pendingBuild.value;if(!intent||engineBusy.value||activeBuild.value)return;
  engineBusy.value = true; error.value = "";
  try {const id=await submitWafBuild(props.api,intent);if(disposed||pendingBuild.value?.key!==intent.key)return;keepBuildIntent(undefined);await pollEngine(id);}
  catch(e) {if(disposed)return;error.value=`构建提交结果待核对：${(e as Error).message}`;try{await resolveBuildIntent();}catch{/* Preserve the original intent, never auto-resubmit. */}}
  finally { engineBusy.value = false; }
}
function forgetBuildIntent(){keepBuildIntent(undefined);saved.value="已清除本页请求跟踪；没有停止或删除服务器上的任务，请在操作记录核对。";}
async function stopEngine() {
  const id=engineJob.value?.job_id;
  if(!id || engineBusy.value || !["queued","running"].includes(engineJob.value?.state || "")) return;
  engineBusy.value=true;error.value="";
  try { await props.api(endpoint(`engine/jobs/${id}/cancel`),"POST",{},newID()); await pollEngine(id);saved.value="已请求停止专用构建；原有网站不受影响。失败/中断记录和目录保留，新建任务才能重新构建。"; }
  catch(e){error.value=(e as Error).message;}
  finally{engineBusy.value=false;}
}
function selectBodyEngine(id: string) { if (!cfg.value||!verifiedEngines.value.some(x=>x.job_id===id)) return; cfg.value.body ||= {engine_job_id:"",sites:[]}; cfg.value.body.engine_job_id=id; }
function addBodySite() {
  if (!cfg.value || !bodySite.value) return;
  if (!cfg.value.body?.engine_job_id||!verifiedEngines.value.some(x=>x.job_id===cfg.value?.body?.engine_job_id)) { error.value = "请先核对当前入口并选择匹配的原生引擎"; return; }
  if (cfg.value.body.sites.length>=64 || cfg.value.body.sites.some(x=>x.site_id===bodySite.value)) { error.value="请求体网站重复或已达到 64 个上限"; return; }
  cfg.value.body.sites.push({site_id:bodySite.value,policy:bodyDefault()}); bodySite.value="";
}
function previewText(out: Preview) { return out.http_config + "\n# 每个受管站点的 server 规则\n" + out.server_config + (out.changes?.length ? "\n# 实际文件变更计划\n"+out.changes.map(x=>`# ${x.action}: ${x.path}`).join("\n") : "") + (out.body_rules || []).map(x=>`\n# ${siteName(x.site_id)} 请求体规则\n${x.configuration}`).join(""); }
async function refresh() {
  if (busy.value) return;
  if (dirty.value) { error.value = "存在未保存的草稿。请先保存，或使用“放弃草稿”再刷新。"; return; }
  busy.value = true; error.value = "";
  try {
    if (await loadConfig() === false) return;
    const choices = await readWafSites(engine, path => props.api(path), () => !disposed);
    if (disposed) return;
    sites.value = choices;
    await Promise.all([refreshReport(), readHeadlineEvents(), refreshHistory(), refreshEngineContext(), refreshBodyReport(),refreshBodyArchives()]);
    await refreshBodyRotation();
    const running = engines.value.find(x=>["queued", "running"].includes(x.state))?.job_id || history.value.find(x=>x.kind==="waf_engine_build" && ["queued","running"].includes(x.state))?.id;
    if (running && !engineTimer) await pollEngine(running);
    if(pendingBuild.value)await resolveBuildIntent();
  } catch (e) { error.value = (e as Error).message; } finally { busy.value = false; }
}
async function validate() {
  if (installState.value === "unknown") throw new Error("安装状态尚未核对；未提交配置预览");
  if (!configurationVersionMatches.value) throw new Error("请先通过应用商店更新 Nginx WAF；未提交旧版本配置预览");
  if (!cfg.value) return;
  const out = await props.api<Preview>(endpoint("preview"), "POST", { settings: cfg.value });
  cfg.value = clone(out.settings); preview.value = previewText(out);
}
async function showPreview() { if (busy.value) return; busy.value = true; error.value = ""; try { await validate(); tab.value = "config"; } catch (e) { error.value = (e as Error).message; } finally { busy.value = false; } }
function recoverOriginalApply(original: WafOriginalRequest) {
    if (disposed || busy.value || pendingApply.value)
        return;
    try {
        pendingApply.value = wafRecoveredApplyTicket(engine, original);
        recoveredApplyNote.value = `原任务 ${pendingApply.value.job} 已载入，仅保留原配置和已知任务身份。尚未核对实际结果；下一次点击“核对原任务”只读取同一任务，不创建新请求。当前草稿未替换。`;
        error.value = "";
        saved.value = "";
    }
    catch (e) {
        error.value = e instanceof Error ? e.message : "原任务身份不可核对，未恢复。";
    }
}

async function recheckUnknownOriginal() {
    const ticket = pendingApply.value;
    if (disposed || busy.value || !ticket?.job || installState.value !== "unknown")
        return;
    busy.value = true;
    saved.value = "";
    error.value = "";
    try {
        const result = await props.api(endpoint(`jobs/${ticket.job}`));
        const outcome = wafApplyTaskOutcome(ticket.job, engine, ticket.kind, result);
        error.value = outcome.state === "succeeded"
            ? "原任务已完成，但当前安装记录或防护状态无法核对；未宣称防护已生效，原请求保留。"
            : `原任务只读核对：${outcome.detail || '仍在执行'}。当前安装状态未核实，原请求保留，不自动重发。`;
    }
    catch (cause) {
        error.value = `原任务只读核对未完成：${(cause as Error).message}；原请求保留，不自动重发。`;
    }
    finally {
        busy.value = false;
    }
}

async function apply() {
  if (disposed || !cfg.value || busy.value) return;
  if (installState.value === "unknown") { error.value="安装状态尚未核对；未提交安装或配置变更"; return; }
  if (!pendingApply.value?.job && !configurationVersionMatches.value) { error.value="请先通过应用商店更新 Nginx WAF；保存配置不会替代签名应用更新。已知原任务仍可只读核对；回复未知的原请求保留，不跨版本重发。"; return; }
  busy.value = true; error.value = ""; saved.value = "";recoveredApplyNote.value="";
  try {
    let ticket = pendingApply.value;
    if (!ticket) {
      await validate();
      if (disposed) return;
      ticket = {kind:status.value?.installed ? "software_configure" : "software_install", key:newID(), settings:clone(cfg.value) as unknown as Record<string,unknown>};
      pendingApply.value = ticket; // Keep the exact ticket BEFORE its reply.
    }
    // An explicit recheck with an already known job only reads that job.
    // An unknown configure reply reuses its original key and exact payload;
    // installation identity remains managed by the signed-store callback.
    if (!ticket.job) {
      if (disposed) return;
      const queued = ticket.kind === "software_configure" ? await props.api(endpoint("configure"), "POST", {settings:ticket.settings}, ticket.key) : await props.onInstall(engine,ticket.settings);
      ticket.job = wafQueuedApplyID(queued);
      pendingApply.value = ticket;
    }
    let completed = false;
    for (let n = 0; n < 120; n++) {
      if (disposed) return;
      const job = await props.api(endpoint(`jobs/${ticket.job}`));
      const outcome = wafApplyTaskOutcome(ticket.job, engine, ticket.kind, job);
      if (outcome.state === "failed") { pendingApply.value = undefined; throw new Error(outcome.detail); }
      if (outcome.state === "attention") throw new Error(outcome.detail);
      if (outcome.state === "succeeded") { completed = true; break; }
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    if (!completed) throw new Error("原任务结果尚未确认，未宣称已生效；点击“核对原任务”只核对同一任务，不提交新的配置任务。");
    await loadConfig();
    if (softwareInstallState(status.value ? {id:engine,...status.value} : undefined) === "unknown") throw new Error("原任务已完成，但当前安装状态无法核对；原请求保留，未宣称当前防护已生效。");
    pendingApply.value = undefined;
    if (!status.value?.healthy) throw new Error(`任务已完成，但当前实际防护状态未核实：${status.value?.detail || '请核对操作记录与实际规则。'}`);
    if (!wafCommittedConfiguration(ticket.settings, applied.value)) throw new Error("原任务已完成，但当前配置或修订号不再与本次提交一致；可能有后续修改。已读取当前配置，未宣称本次配置仍在生效，也未重新提交。");
    saved.value = `配置已备份、通过 ${engineName} 原生检查和重载核对；现显示实际生效配置。`;
    await Promise.all([refreshHistory(), refreshReport(), refreshBodyReport(),refreshBodyArchives()]);
    await refreshBodyRotation();
  } catch (e) { error.value = (e as Error).message; await refreshHistory(); }
  finally { busy.value = false; }
}
function discard() { if (applied.value) cfg.value = clone(applied.value); preview.value = ""; error.value = ""; saved.value = ""; }
function restoreDraft() {
  if (!defaults.value || !applied.value) return;
  cfg.value = clone(defaults.value); cfg.value.policy.revision = applied.value.policy.revision;
  cfg.value.policy.mode = applied.value.policy.mode;
  if (applied.value.trusted_proxy) cfg.value.trusted_proxy = disabledTrustedProxy();
  // Reset only this metadata workspace. Preserve independently selected body
  // sites, engine and log lifecycle policies instead of hiding their retained
  // server-side values behind absent fields in a defaults-only draft.
  if (applied.value.operations) cfg.value.operations = clone(applied.value.operations);
  if (applied.value.body) cfg.value.body = clone(applied.value.body);
  if (applied.value.body_log_rotation) cfg.value.body_log_rotation = clone(applied.value.body_log_rotation);
  if (applied.value.body_log_retention) cfg.value.body_log_retention = clone(applied.value.body_log_retention);
  saved.value = "元数据默认配置已载入草稿：独立元数据策略、名单与自定义规则会清空，本应用的可信代理会停用；全局运行模式保留，原生请求体引擎、网站策略和日志策略保留。临时封禁与省市限制继续生效。尚未应用，可放弃草稿恢复已保存配置。";
  preview.value = "";
}
function addSite() {
  if (!cfg.value || !selectedSite.value) return;
  if (cfg.value.policy.sites.some(p => p.site_id === selectedSite.value)) { ElMessage.warning("该站点已存在策略"); return; }
  cfg.value.policy.sites.push({ site_id: selectedSite.value, mode: "inherit", rate_per_second: 0, burst: 0, groups: {} });
}
function siteGroup(p: SitePolicy, id: string, value: string) { p.groups ||= {}; if (value === "inherit") delete p.groups[id]; else p.groups[id] = value === "on"; }
const denySearch = ref("");
const denyRows = computed(() => {
  const active = applied.value?.policy.lists.ip_deny ?? [];
  const draft = cfg.value?.policy.lists.ip_deny ?? [];
  const byID = new Map(active.map(row => [row.id,row]));
  const pending = new Set(draft.map(row => row.id));
  const term = denySearch.value.trim().toLowerCase();
  return [...active,...draft.filter(row => !byID.has(row.id))]
    .filter(row => !term || (row.value+" "+siteName(row.site_id)).toLowerCase().includes(term))
    .map(row => ({...row, saved:byID.has(row.id), removed:!pending.has(row.id)}));
});
function openDenyList(){
  if(listKind.value!=="ip_deny" && (listValue.value.trim()||ipStart.value||ipEnd.value)){
    ElMessage.warning("请先处理名单表单中未添加的内容。");
  }else{
    listKind.value="ip_deny";
  }
  tab.value="lists";
}
function editDeny(row:Entry,restore:boolean){
  if(!cfg.value || busy.value || pendingApply.value || !configurationVersionMatches.value)return;
  const entries=cfg.value.policy.lists.ip_deny ?? [];
  if(!restore){
    cfg.value.policy.lists.ip_deny=entries.filter(item=>item.id!==row.id);
    return;
  }
  const original=applied.value?.policy.lists.ip_deny?.find(item=>item.id===row.id);
  if(!original || listCount.value>=500 || entries.some(item=>item.value===original.value && (item.site_id||"")===(original.site_id||""))){
    ElMessage.warning("名单已满或已有相同记录，请核对草稿。");
    return;
  }
  cfg.value.policy.lists.ip_deny=[...entries,original];
}
function singleAddress(value:string){
  const [ip,prefix]=value.split("/");
  return prefix===undefined || prefix===(ip.includes(":")?"128":"32") ? ip : "";
}
function showBlocked(row?:Entry){
  if(!status.value?.installed || reportBusy.value)return;
  filter.value={site_id:row?.site_id||"",ip:row?singleAddress(row.value):"",rule:"",action:"block",keyword:""};
  range.value=undefined;
  tab.value="logs";
  void refreshReport(true);
}
function prepareIPDeny(ip: string, siteID: string) {
  if (!cfg.value || !configurationVersionMatches.value || busy.value || !/^[0-9a-f:.]{1,64}$/i.test(ip)) return;
  if (!sites.value.some(site => site.id === siteID)) {
    ElMessage.warning("网站身份待核对，请先刷新站点列表。");
    return;
  }
  if (listValue.value.trim()) {
    ElMessage.warning("请先处理名单表单中的未添加内容。");
    tab.value = "lists";
    return;
  }
  listKind.value = "ip_deny";
  ipEntryMode.value = "text";
  listScope.value = siteID;
  listValue.value = ip;
  tab.value = "lists";
}
function appendList(values: string[]) {
  if (!cfg.value) return false;
  const entries = cfg.value.policy.lists[listKind.value] || [];
  const pending = [...new Set(values)].filter(value =>
    !entries.some(entry => entry.value === value && (entry.site_id || "") === listScope.value),
  );
  if (listCount.value + pending.length > 500) {
    error.value = "全部名单最多 500 条。请缩小范围或移除已有条目。";
    return false;
  }
  cfg.value.policy.lists[listKind.value] = [
    ...entries,
    ...pending.map(value => ({ id: newID(), value, site_id: listScope.value })),
  ];
  error.value = "";
  return true;
}
function addList() {
  const entries = listValue.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
  if (entries.length && appendList(entries)) listValue.value = "";
}
function addIPRange() {
  if (!listKind.value.startsWith("ip_")) return;
  try {
    if (appendList(wafIPRange(ipStart.value, ipEnd.value))) {
      ipStart.value = "";
      ipEnd.value = "";
    }
  } catch (cause) {
    error.value = (cause as Error).message;
  }
}
function addRule() {
  const target = cfg.value?.policy.rules;
  const draft = newRule.value;
  if (!target || busy.value || pendingApply.value || !configurationVersionMatches.value) return;
  if (!draft.name.trim() || !draft.value.trim()) { ElMessage.warning("请填写规则名称和匹配内容"); return; }
  const existing = editedRuleID.value;
  if (existing) {
    const index = target.findIndex(rule => rule.id === existing);
    if (index < 0) { ElMessage.warning("原规则已变更，请重新打开"); return; }
    target.splice(index, 1, { ...clone(draft), id: existing });
  } else {
    if (target.length >= 64) { ElMessage.warning("自定义规则最多 64 条"); return; }
    target.push({ ...clone(draft), id: newID() });
  }
  newRule.value = blankRule();
  editedRuleID.value = "";
  customRulePane.value = false;
}
function addCC() { if (!cfg.value || !newCC.value.path.startsWith("/")) { error.value = "请填写以 / 开头的路径"; return; } if (cfg.value.policy.cc_rules.length >= 20) { error.value = "URL CC 规则最多 20 条"; return; } cfg.value.policy.cc_rules.push({ ...clone(newCC.value), id: newID() }); newCC.value.path = ""; }
async function importConfig() {
  if (!cfg.value || busy.value) return;
  busy.value = true; error.value = "";
  try {
    if (new TextEncoder().encode(jsonInput.value).length > 128 * 1024) throw new Error("配置超过 128 KiB");
    const imported = JSON.parse(jsonInput.value) as Config;
    if (!imported || typeof imported !== "object" || !imported.policy || typeof imported.policy !== "object") throw new Error("请输入包含 policy 的配置对象");
    imported.policy.revision = applied.value?.policy.revision || 0;
    const out = await props.api<Preview>(endpoint("preview"), "POST", { settings: imported });
    cfg.value = clone(out.settings); preview.value = previewText(out); saved.value = "导入配置已通过字段校验，仅载入草稿；点击保存才会修改防护。";
  } catch (e) { error.value = (e as Error).message; } finally { busy.value = false; }
}
function download(name: string, value: unknown) { const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" })); const a = document.createElement("a"); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 500); }
async function exportLogs(format: "json" | "csv" = "json") {
  if(!reportCanExport.value||!confirmedReport.value||disposed)return;
  const original=confirmedReport.value;
  const actor=props.actor;
  const active=new AbortController();reportController=active;reportBusy.value=true;reportError.value="";
  try{
    const result=await props.api<Report>(reportURL(original.draft,1,5000,original.range),"GET",undefined,undefined,active.signal);
    if(disposed||active.signal.aborted||reportController!==active||props.actor!==actor)return;
    if(reportScopeChanged.value || !wafReportScope(result,original.draft,1,5000,original.range))
      throw Error("筛选条件已改变，或导出报告与已核对范围不符；未生成文件。");
    if (format === "json") download("yunzhan-waf-events.json", result);
    else {
      const csv = csvRecords(["时间", "站点", "客户端 IP", "地区", "方法", "请求路径", "动作", "规则", "HTTP 状态"], result.events.map(event => [
        event.time, event.site, event.ip, event.country || "", event.method, event.path || "",
        event.action, reasonName(event.reason), String(event.status),
      ]));
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url; link.download = "yunzhan-waf-events.csv"; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  }catch(cause){
    if(reportController===active&&!active.signal.aborted)reportError.value=cause instanceof Error?cause.message:"事件导出失败。";
  }finally{if(reportController===active){reportController=undefined;reportBusy.value=false;}}
}
onMounted(() => {
  void refresh();
  if (!apache) reportInterval = setInterval(() => {
    measuredNow.value = Date.now();
    if (props.active === false || document.hidden) return;
    if (reportAutoRefresh.value && tab.value === "logs" && !reportScopeChanged.value && !reportBusy.value) void refreshReport();
    if (Math.floor(measuredNow.value / 5000) % 6 === 0) void readHeadlineEvents();
  }, 5000);
});
watch([() => props.actor, () => props.active], () => {
  headlineController?.abort();
  headlineController = undefined;
  todayBlocked.value = undefined;
  if (props.active !== false) void readHeadlineEvents();
});
onUnmounted(() => { disposed=true; headlineController?.abort(); if (reportInterval) clearInterval(reportInterval); reportController?.abort(); if(engineTimer) clearTimeout(engineTimer); if(bodyRotationTimer)clearTimeout(bodyRotationTimer); });
</script>

<template>
  <section class="waf-workspace" :class="{ 'waf-nginx-workspace app-management-surface software-module': !apache }" v-loading="busy">
    <div class="waf-heading"><h3 v-if="apache">{{ engineName }} 请求防火墙</h3><h1 v-else class="waf-engine-label">Nginx 请求防火墙</h1><div class="waf-actions"><el-tag :type="installState === 'unknown' ? 'warning' : status?.healthy ? 'success' : 'warning'">{{ installState === 'unknown' ? (busy ? '正在读取真实状态' : '安装状态待核对') : installState === 'absent' ? '未安装' : status?.healthy ? `已加载 · ${modeLabel(applied?.policy.mode || '')}` : '需要核对' }}</el-tag><el-tag type="info">v{{ status?.version || implementation || '—' }}</el-tag><el-button v-if="sharedUpdateAvailable || upgradeIntent" type="primary" :disabled="busy || dirty || upgradeTrackingBlocked || (!upgradeIntent && !status?.healthy)" @click="updateSharedRules">{{ upgradeIntent ? "继续核对更新" : "更新并保留配置" }}</el-button><el-button v-if="upgradeIntent?.jobID && onJob" :disabled="busy" @click="onJob?.(upgradeIntent.jobID)">查看原更新任务</el-button><el-button :disabled="busy || dirty" @click="refresh">刷新状态</el-button></div></div>
    <div v-if="!apache && status?.installed" class="waf-command-bar">
      <div class="waf-command-controls">
        <div class="waf-command-toggle">
          <span>总开关</span>
          <el-switch :model-value="cfg?.policy.mode === 'block' || cfg?.policy.mode === 'observe'" aria-label="防火墙总开关"
            :disabled="!cfg || !configurationVersionMatches || busy || !!pendingApply" @change="setWafMode($event ? 'block' : 'off')" />
        </div>
        <el-select :model-value="cfg?.policy.mode" aria-label="防火墙运行模式"
          :disabled="!cfg || !configurationVersionMatches || busy || !!pendingApply" @change="setWafMode">
          <el-option label="防御模式" value="block" /><el-option label="观察模式" value="observe" /><el-option label="已关闭" value="off" />
        </el-select>
        <small v-if="dirty" role="status">草稿待保存</small>
      </div>
      <div class="waf-command-metrics" aria-label="今日拦截与封禁">
        <button v-for="item in headlineMetrics" :key="item.rule" type="button" :disabled="reportBusy" @click="openHeadlineEvents(item.rule)">
          <span>{{ item.label }}</span><strong>{{ todayBlocked?.partial && item.rule !== 'bans' && item.value !== undefined ? '≥ ' : '' }}{{ item.value?.toLocaleString() ?? '—' }}</strong>
        </button>
      </div>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="saved" :title="saved" type="success" :closable="!apache" @close="saved = ''" />
    <el-alert v-if="recoveredApplyNote" :title="recoveredApplyNote" type="info" :closable="false"/>
    <el-alert v-if="installState === 'unknown' && !busy" title="安装状态尚未核对，不能据此认定未安装。当前页面不提交预览、安装或配置；请核对原记录后刷新。" type="warning" :closable="false"/>
    <el-button v-if="installState === 'unknown' && pendingApply?.job" :disabled="busy" @click="recheckUnknownOriginal">只读核对原任务</el-button>
    <el-alert v-if="installState === 'installed' && status && !status.healthy" :title="status.detail" type="warning" :closable="false" />
    <el-alert v-if="installState === 'installed' && !configurationVersionMatches" title="已安装应用版本与面板实现不一致。旧版状态正常时可返回商店签名更新；存在偏差时先只读核对原版本配置差异。此处不预览、保存或自动覆盖原策略，原任务恢复与日志读取仍可使用。" type="warning" :closable="false"/>
    <template v-if="cfg && installState !== 'unknown'">
      <el-alert v-if="pendingApply" :title="`原任务结果尚未确认${pendingApply.job ? ' · '+pendingApply.job : '，提交回复尚未核实'}。核对时保留原请求身份与配置；更改草稿不会替换原请求。服务端已入队的绑定请求可在“原任务恢复”只读找回；尚未到达服务端的请求仅保留在本工作区，请记录原身份。没有记录不代表未提交，不自动重发。`" type="warning" :closable="false"/>
      <template v-if="!apache">
        <nav class="waf-primary-navigation" aria-label="防火墙工作区">
          <button v-for="section in nginxNavigation" :key="section.label" type="button"
            :aria-pressed="nginxSection === section" @click="nginxSection !== section && (tab = section.pages[0].id)">
            {{ section.label }}
          </button>
        </nav>
        <nav v-if="nginxSection && nginxSection.pages.length > 1" class="waf-secondary-navigation" :aria-label="nginxSection.label">
          <button v-for="page in nginxSection.pages" :key="page.id" type="button"
            :aria-pressed="tab === page.id" @click="tab = page.id">
            {{ page.label }}
          </button>
        </nav>
      </template>
      <div v-if="apache || dirty || pendingApply || !status?.installed || nginxConfigurationPages.has(tab)" class="waf-toolbar"><span>{{ dirty ? '存在未保存草稿' : status?.healthy ? '当前显示生效配置' : '当前显示已保存配置，实际生效尚未核实' }} · 修订 {{ applied?.policy.revision }} · {{ cfg.policy.sites.length }} 个独立站点策略 · {{ listCount }} 条名单</span><div><el-button :disabled="busy || !dirty" @click="discard">放弃草稿</el-button><el-button :disabled="busy || !configurationVersionMatches" @click="showPreview">预览配置</el-button><el-button type="primary" :disabled="busy || (!pendingApply?.job && !configurationVersionMatches)" @click="apply">{{ pendingApply ? '核对原任务' : status?.installed ? '保存并应用' : '安装并验证' }}</el-button></div></div>
      <el-tabs v-model="tab" class="waf-tabs" :class="{ 'waf-tabs-with-navigation': !apache }">
        <el-tab-pane label="原任务恢复" name="request-recovery"><WafApplyRecovery :api="api" :engine="engine" :active="tab==='request-recovery'" :blocked="!!pendingApply || busy" @restore="recoverOriginalApply"/></el-tab-pane>
        <el-tab-pane label="防护概览" name="overview">
          <p v-if="reportScopeChanged" role="status">筛选已修改；概览仍显示上次核对的范围。</p>
          <template v-if="!apache">
            <div v-if="airy&&applied" class="runtime-list protection-links" aria-label="按已保存的策略查看站点">
             <button v-for="item in ([['all','全部站点'],['enabled','已配置防护'],['disabled','防护关闭'],['cc','已配置 CC'],['custom','独立策略']] as const)" :key="item[0]" @click="showProtection(item[0])"><span>{{item[1]}}</span><strong>{{protectionGroups[item[0]]}}</strong></button>
           </div>
           <div class="waf-overview-cards" aria-label="当前范围防护统计">
              <article v-for="item in overviewMetrics" :key="item.label" class="waf-dashboard-panel">
                <span>{{ item.label }}</span><strong>{{ item.count?.toLocaleString() ?? '—' }}</strong>
              </article>
            </div>
            <div class="waf-overview-analysis">
              <section class="waf-dashboard-panel waf-overview-trend" aria-labelledby="waf-overview-trend-heading">
                <header>
                  <h4 id="waf-overview-trend-heading">防护事件趋势</h4>
                  <div class="waf-overview-periods" aria-label="趋势时间范围">
                    <el-button v-for="period in overviewPeriods" :key="period.value" size="small"
                      :type="activeOverviewPeriod === period.value ? 'primary' : 'default'" :aria-pressed="activeOverviewPeriod === period.value"
                      :disabled="!status?.installed || reportBusy" @click="selectOverviewPeriod(period.value)">{{ period.label }}</el-button>
                  </div>
                </header>
                <p v-if="reportError" role="alert" class="waf-muted">{{ reportError }}</p>
                <div v-if="overviewTrend.length" class="waf-overview-chart" aria-label="实际防护事件，UTC 时间">
                  <div v-for="point in overviewTrend" :key="point.label" :title="`${point.label} UTC · ${point.count} 次`">
                    <span :style="{ height: `${point.height}%` }" />
                  </div>
                </div>
                <div v-else class="waf-overview-empty">{{ reportBusy ? '正在读取防护事件…' : report ? '本时段暂无防护事件' : '暂无可用统计' }}</div>
                <div v-if="overviewTrend.length" class="waf-overview-axis"><span>{{ overviewTrend[0].label }} UTC</span><span>{{ overviewTrend[overviewTrend.length - 1].label }} UTC</span></div>
                <p v-if="report" class="waf-muted waf-overview-scope">{{ formatPanelDateTime(report.from) }} 至 {{ formatPanelDateTime(report.to) }} · {{ reportScopeText }}</p>
                <el-button v-if="status?.installed" link type="primary" @click="tab = 'logs'">查看事件</el-button>
              </section>
              <section class="waf-dashboard-panel waf-overview-top" aria-label="防护事件排行">
                <div v-for="ranking in overviewRankings" :key="ranking.id">
                  <h4>{{ ranking.label }}</h4>
                  <ul v-if="ranking.items.length">
                    <li v-for="item in ranking.items" :key="item.name">
                      <button type="button" :disabled="!status?.installed || reportBusy || reportScopeChanged || (ranking.id === 'site' && !sites.some(site => site.domain === item.name))"
                        @click="openOverviewRanking(ranking.id, item.name)">
                        <span>{{ ranking.id === 'rule' ? reasonName(item.name) : item.name === '-' ? '未识别站点' : item.name }}</span><strong>{{ item.count.toLocaleString() }}</strong>
                        <progress :value="item.count" :max="Math.max(1, report?.total ?? 0)" :aria-label="`${item.count} 条事件占比`" />
                      </button>
                    </li>
                  </ul>
                  <p v-else class="waf-muted">暂无排行</p>
                </div>
              </section>
            </div>
            <WafRealtimeTraffic v-if="status?.installed" :api="api" :actor="actor" :active="active !== false && tab === 'overview'"/>
            <section class="waf-dashboard-panel" aria-label="防御模块草稿">
              <h4>防御模块</h4>
              <div class="waf-overview-switches">
                <label><span>CC 防御</span><el-switch v-model="cfg.policy.cc_enabled" aria-label="CC 防御" :disabled="busy || !!pendingApply || !configurationVersionMatches" /></label>
                <label v-for="group in groups.filter(item => ['sql', 'xss', 'scanner', 'traversal'].includes(item.id))" :key="group.id">
                  <span>{{ group.name }}</span><el-switch v-model="cfg.policy.groups[group.id]" :aria-label="group.name" :disabled="busy || !!pendingApply || !configurationVersionMatches" />
                </label>
              </div>
            </section>
          </template>
          <template v-else>
          <p v-if="reportScopeText" class="waf-muted">{{reportScopeText}}</p>
          <div class="waf-overview-summary">
            <section class="waf-dashboard-panel waf-overview-metrics">
              <header><h4>防护统计</h4></header>
              <div class="waf-metrics"><article v-for="m in [{name:'防护事件',value:report?.total},{name:'已阻断',value:report?.blocked},{name:'仅观察',value:report?.observed},{name:'来源 IP',value:report?.sources}]" :key="m.name"><span>{{m.name}}</span><strong>{{m.value ?? '—'}}</strong></article></div>
            </section>
            <section class="waf-dashboard-panel waf-overview-trend">
              <h4>每小时防护事件（UTC）</h4><div class="waf-trend" v-if="report?.hours.length"><div v-for="h in report.hours.slice(-48)" :key="h.name" :title="`${h.name} UTC · ${h.count} 次`"><span :style="{height: `${h.count / Math.max(1, ...report.hours.map(x=>x.count)) * 90}px`}"></span><small>{{h.name.slice(-5)}}</small></div></div><el-empty v-else description="暂无防护事件；没有事件不代表已完成安全审计" :image-size="64"/>
            </section>
          </div>
          <p class="waf-muted">{{ report ? `${formatPanelDateTime(report.from)} — ${formatPanelDateTime(report.to)}；已读取最近 ${report.scanned} 条日志` : '安装后读取真实日志，不使用演示数据' }}。概览与防护日志共用筛选条件。</p>
          <div class="waf-two waf-overview-rankings"><section><h4>命中规则排行</h4><el-table :data="report?.rules || []" max-height="220" empty-text="暂无命中"><el-table-column label="规则"><template #default="{row}">{{reasonName(row.name)}}</template></el-table-column><el-table-column prop="count" label="次数" width="80"/></el-table></section><section><h4>来源 IP 排行</h4><el-table :data="report?.ips || []" max-height="220" empty-text="暂无来源"><el-table-column prop="name" label="生效客户端 IP"/><el-table-column prop="count" label="次数" width="80"/></el-table></section></div>
          </template>
          <el-alert v-if="report?.partial" title="日志读取达到最近 4 MiB / 5000 条上限；统计不是全历史总数，更早记录仍在服务器日志中。" type="warning" :closable="false" />
          <el-alert :title="apache ? '本页概览与防护日志仅统计独立请求元数据防护。引擎构建完成不代表已安装的元数据应用已升级、加载或启用请求体防护；原生程序、已安装应用版本、网站策略和实际加载须分别核实。CRS 规则命中数不是 HTTP 阻断次数，观察模式不能绕过服务器原生拒绝。' : '元数据防护与原生请求体防护独立配置。请求体防护使用固定版本 ModSecurity / OWASP CRS，须先构建兼容引擎，再逐网站明确启用；概览和防护日志当前统计元数据事件，不将 CRS 规则命中数伪装成 HTTP 阻断次数。'" type="info" :closable="false" />
        </el-tab-pane>
        <el-tab-pane label="全局防护" name="global">
          <el-form label-position="top" class="waf-two"><el-form-item label="运行模式"><el-select v-model="cfg.policy.mode"><el-option label="阻断：规则命中立即拒绝" value="block"/><el-option label="观察：只记录，不阻断或限速" value="observe"/><el-option label="停用：所有站点不阻断或限速" value="off"/></el-select></el-form-item><el-form-item label="特征策略"><el-select v-model="cfg.profile"><el-option label="平衡：常见攻击特征" value="balanced"/><el-option label="严格：扩展特征，可能增加误报" value="strict"/></el-select></el-form-item></el-form>
          <el-alert v-if="cfg.policy.mode !== 'block'" :title="cfg.policy.mode === 'off' ? '全局停用优先于所有站点策略；保存后停止防护。' : '观察模式会放行检测到的攻击请求；适用于上线前误报评估。'" type="warning" :closable="false"/>
          <div class="waf-group-grid"><article v-for="g in groups" :key="g.id"><div><strong>{{g.name}}</strong><small>{{g.hint}}</small></div><el-switch v-model="cfg.policy.groups[g.id]" :aria-label="g.name"/></article></div>
          <h4>规则优先级与安全边界</h4><p>IP 白名单 → IP 黑名单 → UA 白名单 → UA 黑名单 → URL 白名单 → URL 黑名单 → 分类规则与自定义规则。{{ apache && !apacheCCSupported ? "白名单跳过后续元数据检查" : "白名单同时跳过 CC 限速" }}，务必谨慎添加。</p><p>URL 匹配服务器规范化路径，查询参数按原始参数特征检测；不承诺覆盖任意编码或未知攻击。{{ apache ? "Apache 原生请求校验、静态文件访问限制仍然有效，观察模式不能绕过它们；可信代理默认关闭，启用后 IP 名单使用核实后的访客地址，并保留原始网络对端。" : "健康探针自动豁免，不会阻断面板核验。" }}</p>
        </el-tab-pane>
        <el-tab-pane label="站点策略" name="sites">
          <template v-if="!apache">
            <div class="waf-site-heading">
              <div><h4>网站防护</h4><p class="waf-muted">独立策略可覆盖全局设置。站点入口关闭时不执行该站点的 WAF 策略。</p></div>
              <div class="waf-filter">
                <el-input v-model="siteSearch" clearable placeholder="搜索域名或站点名称" aria-label="搜索防护站点"/>
                <el-select v-model="siteStatusFilter" aria-label="站点防护状态筛选">
                  <el-option value="all" label="全部站点"/><el-option value="enabled" label="防护已开启"/>
                  <el-option value="disabled" label="防护已关闭"/><el-option value="cc" label="CC 已开启"/><el-option v-if="airy" value="custom" label="独立策略"/>
                </el-select>
              </div>
            </div>
            <p v-if="airy" class="waf-muted">命中 {{scopedSites.length}} / {{sites.length}} 个站点，按已保存策略筛选。实际运行结果请核对防护日志。</p>
            <el-table :data="siteInventory" row-key="id" size="small" stripe max-height="480" :empty-text="siteSearch ? '没有匹配的站点' : '暂无受管 Nginx 站点'">
              <el-table-column label="网站" min-width="190" show-overflow-tooltip>
                <template #default="{ row }">
                  <strong>{{ row.domain }}</strong>
                  <small v-if="row.name && row.name !== row.domain" class="waf-site-name">{{ row.name }}</small>
                </template>
              </el-table-column>
              <el-table-column label="站点入口" min-width="92">
                <template #default="{ row }">
                  <span class="waf-site-state" :class="{ 'is-active': row.settings.waf_enabled }">
                    {{ row.settings.waf_enabled ? '开启' : '关闭' }}
                  </span>
                </template>
              </el-table-column>
              <el-table-column label="已保存模式" min-width="115">
                <template #default="{ row }">{{ savedSiteMode(row.id) }}</template>
              </el-table-column>
              <el-table-column label="策略来源" min-width="102">
                <template #default="{ row }">{{ savedSitePolicies.has(row.id) ? '独立策略' : '全局设置' }}</template>
              </el-table-column>
              <el-table-column label="操作" min-width="240">
                <template #default="{ row }">
                  <el-button link type="primary" :disabled="busy || !configurationVersionMatches" @click="editNginxSite(row.id)">{{ draftSitePolicies.has(row.id) ? '编辑策略' : '添加独立策略' }}</el-button>
                  <el-button link type="primary" :disabled="!status?.installed || reportBusy" @click="showSiteEvents(row.id)">防护事件</el-button>
                  <el-button v-if="onSiteSettings" link type="primary" :disabled="dirty || !!pendingApply || busy" @click="onSiteSettings(row.id)">站点开关</el-button>
                </template>
              </el-table-column>
            </el-table>
            <el-pagination v-if="scopedSites.length > siteInventoryLimit" class="waf-site-pagination"
              v-model:current-page="siteInventoryPage" :page-size="siteInventoryLimit" :total="scopedSites.length"
              layout="total, prev, pager, next" :pager-count="5" />
            <el-drawer v-if="sitePolicyDraft" :model-value="true" :title="siteName(sitePolicyDraft.site_id) + ' · 防护策略'"
              size="min(680px, 100vw)" append-to-body class="software-manager-drawer" @close="sitePolicyDraft = undefined">
              <el-form label-position="top">
                <el-form-item label="站点模式"><el-select v-model="sitePolicyDraft.mode"><el-option v-for="mode in ['inherit','block','observe','off']" :key="mode" :value="mode" :label="modeLabel(mode)" /></el-select></el-form-item>
                <el-form-item label="CC 防护"><el-select :model-value="sitePolicyDraft.cc_enabled === undefined ? 'inherit' : sitePolicyDraft.cc_enabled ? 'on' : 'off'"
                  @change="(value: string) => { if (sitePolicyDraft) { if (value === 'inherit') delete sitePolicyDraft.cc_enabled; else sitePolicyDraft.cc_enabled = value === 'on'; } }">
                  <el-option label="继承" value="inherit" /><el-option label="开启" value="on" /><el-option label="关闭" value="off" />
                </el-select></el-form-item>
                <div class="waf-two">
                  <el-form-item label="每 IP 速率 / 秒"><el-input-number v-model="sitePolicyDraft.rate_per_second" :min="0" :max="200" /></el-form-item>
                  <el-form-item label="突发容量"><el-input-number v-model="sitePolicyDraft.burst" :min="0" :max="1000" /></el-form-item>
                </div>
                <p>速率和突发容量填写 0 时继承全局配置。</p>
                <div class="waf-two">
                  <el-form-item v-for="group in groups" :key="group.id" :label="group.name">
                    <el-select :model-value="sitePolicyDraft.groups?.[group.id] === undefined ? 'inherit' : sitePolicyDraft.groups[group.id] ? 'on' : 'off'"
                      @change="(value: string) => sitePolicyDraft && siteGroup(sitePolicyDraft, group.id, value)">
                      <el-option label="继承" value="inherit" /><el-option label="开启" value="on" /><el-option label="关闭" value="off" />
                    </el-select>
                  </el-form-item>
                </div>
                <el-button link type="primary" @click="listScope = sitePolicyDraft.site_id; tab = 'lists'; sitePolicyDraft = undefined">管理本站 IP、路径及 UA 名单</el-button>
              </el-form>
              <template #footer>
                <el-button @click="sitePolicyDraft = undefined">取消</el-button>
                <el-button v-if="draftSitePolicies.has(sitePolicyDraft.site_id)" :disabled="busy || !!pendingApply || !configurationVersionMatches"
                  @click="cfg.policy.sites = cfg.policy.sites.filter(item => item.site_id !== sitePolicyDraft?.site_id); sitePolicyDraft = undefined">恢复继承</el-button>
                <el-button type="primary" :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="saveNginxSiteDraft">保存至草稿</el-button>
              </template>
            </el-drawer>
          </template>
          <div v-else class="waf-filter"><el-input v-model="siteSearch" placeholder="搜索站点名称 / 域名" aria-label="搜索防护站点"/><el-select v-model="selectedSite" filterable placeholder="选择独立配置站点"><el-option v-for="s in scopedSites" :key="s.id" :value="s.id" :label="s.domain"/></el-select><el-button @click="addSite">添加站点策略</el-button></div>
          <p v-if="apache">未列出的受管 Apache 站点继承全局策略。</p>
          <el-table v-if="apache" :data="sitePoliciesInEditor" empty-text="当前无独立策略" max-height="450"><el-table-column type="expand"><template #default="{row}"><div class="waf-site-groups"><el-form-item v-for="g in groups" :key="g.id" :label="g.name"><el-select :model-value="row.groups?.[g.id] === undefined ? 'inherit' : row.groups[g.id] ? 'on' : 'off'" @change="(value: string)=>siteGroup(row,g.id,value)"><el-option label="继承" value="inherit"/><el-option label="开启" value="on"/><el-option label="关闭" value="off"/></el-select></el-form-item></div></template></el-table-column><el-table-column label="站点" min-width="210"><template #default="{row}"><strong>{{siteName(row.site_id)}}</strong><small class="waf-site-warning" v-if="!apache && sites.find(s=>s.id===row.site_id)?.settings?.waf_enabled === false">网站设置已关闭 WAF，本策略不会生效</small></template></el-table-column><el-table-column label="模式" width="125"><template #default="{row}"><el-select v-model="row.mode"><el-option v-for="m in ['inherit','block','observe','off']" :key="m" :label="modeLabel(m)" :value="m"/></el-select></template></el-table-column><el-table-column v-if="!apache || apacheCCSupported" label="CC 防护" width="125"><template #default="{row}"><el-select :model-value="row.cc_enabled === undefined ? 'inherit' : row.cc_enabled ? 'on' : 'off'" @change="(v: string)=>{if(v==='inherit')delete row.cc_enabled;else row.cc_enabled=v==='on'}"><el-option label="继承" value="inherit"/><el-option label="开启" value="on"/><el-option label="关闭" value="off"/></el-select></template></el-table-column><el-table-column v-if="!apache || apacheCCSupported" label="速率 / 秒" width="150"><template #default="{row}"><el-input-number v-model="row.rate_per_second" :min="0" :max="200" controls-position="right"/></template></el-table-column><el-table-column v-if="!apache || apacheCCSupported" label="突发容量" width="150"><template #default="{row}"><el-input-number v-model="row.burst" :min="0" :max="1000" controls-position="right"/></template></el-table-column><el-table-column width="75"><template #default="{row}"><el-button text type="danger" @click="cfg.policy.sites=cfg.policy.sites.filter(p=>p!==row)">移除</el-button></template></el-table-column></el-table><p v-if="apache" class="waf-muted">展开每行可覆盖规则分类；{{ apache && !apacheCCSupported ? "Apache CC 需要升级到 2.5.0。" : "速率 / 突发值为 0 表示继承，独立速率须为 5–200。" }}移除策略只恢复继承，不删除网站。</p>
        </el-tab-pane>
        <el-tab-pane v-if="!apache || apacheCCSupported" label="CC 防护" name="cc">
          <ApacheCCEngine v-if="apache" :api="api" :active="tab==='cc'" :installed="status?.installed" :version="status?.version" :implementation="implementation" :settings="cfg" :parent-busy="busy" @request-build="tab='apache-body-build'"/>
          <el-form label-position="top" class="waf-three"><el-form-item label="启用 CC 限速"><el-switch v-model="cfg.policy.cc_enabled" aria-label="启用 CC 限速"/></el-form-item><el-form-item label="每站点 / 每 IP 速率（次 / 秒）"><el-input-number v-model="cfg.rate_per_second" :min="5" :max="200"/></el-form-item><el-form-item label="突发容量（阻断模式超额返回 429）"><el-input-number v-model="cfg.policy.burst" :min="1" :max="1000"/></el-form-item></el-form>
          <p>{{ apache ? "使用 Apache 原生共享令牌桶；原始路径经过规范化后匹配，内部改写不会重复计数。" : "使用 Nginx 原生漏桶限速，站点之间不共享同一 IP 的额度；URL 规则与站点限速同时生效。" }}{{ apache ? "站点与 URL 规则同时生效，超限返回 429；观察模式继续放行并记录。停用模式与白名单不消耗额度。" : ccObservationSupported ? "阻断模式超额返回 429；观察模式使用原生 dry-run，超额继续放行并记录为 CC 观察事件。停用模式与白名单不消耗额度。" : "此已安装版本在观察 / 停用模式与白名单下不计 CC 额度；升级到 2.3.0 后，观察模式才会记录真实超限事件。" }}</p>
          <el-alert v-if="!apache && ccObservationSupported" title="每个网站独立应用观察模式。网站有外部 include 或其它独立限速配置时，拒绝将其切换为观察，不会静默解除管理员原有限速。CC 防护关闭的网站也不会记录模拟超限。" type="info" :closable="false"/>
          <h4>URL 独立限速（最多 20 条）</h4><div class="waf-editor"><el-select v-model="newCC.site_id" filterable aria-label="URL 限速范围"><el-option value="" label="全部受管站点"/><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select><el-input v-model="newCC.path" placeholder="/api/login" aria-label="URL 限速路径"/><el-checkbox v-model="newCC.prefix">路径前缀</el-checkbox><el-input-number v-model="newCC.rate_per_second" :min="1" :max="200" aria-label="URL 速率"/><el-input-number v-model="newCC.burst" :min="1" :max="1000" aria-label="URL 突发容量"/><el-button @click="addCC">添加规则</el-button></div>
          <el-table :data="cfg.policy.cc_rules" empty-text="暂无 URL 独立限速"><el-table-column label="范围"><template #default="{row}">{{siteName(row.site_id)}}</template></el-table-column><el-table-column prop="path" label="路径"/><el-table-column label="匹配"><template #default="{row}">{{row.prefix?'前缀':'精确'}}</template></el-table-column><el-table-column prop="rate_per_second" label="次 / 秒" width="85"/><el-table-column prop="burst" label="突发" width="70"/><el-table-column label="启用" width="80"><template #default="{row}"><el-switch v-model="row.enabled"/></template></el-table-column><el-table-column width="75"><template #default="{row}"><el-button text type="danger" @click="cfg.policy.cc_rules=cfg.policy.cc_rules.filter(r=>r!==row)">删除</el-button></template></el-table-column></el-table>
          <el-alert :title="`CC 和 IP 名单使用 ${engineName} 生效客户端地址。使用 CDN / 反向代理时，请在“可信反代来源”明确配置受信任的网络对端；不要直接信任任意浏览器提交的转发头。`" type="warning" :closable="false"/>
        </el-tab-pane>
        <el-tab-pane label="可信反代来源" name="trusted-proxy">
          <el-alert v-if="status?.installed && status.version !== implementation" title="当前安装的 WAF 版本尚不支持此配置，请先在应用商店执行签名升级。面板程序更新不代表应用已升级。" type="warning" :closable="false"/>
          <el-alert :title="apache ? '默认不启用。仅在受管 Apache 虚拟主机生效，不修改 Nginx 或负载均衡入口；身份转换独立于元数据阻断/观察/关闭模式。必须明确可信 CIDR，保存前检查固定运行时 remoteip 模块与外部指令冲突，失败则拒绝应用。' : '默认不启用。本策略只写入参与 WAF 的受管 server 块，不改变全局 Nginx、退出 WAF 的网站或负载均衡入口。保存前核实当前程序包含 real_ip 模块，缺失时拒绝应用，不自动重编译。'" type="info" :closable="false"/>
          <el-form label-position="top">
            <el-form-item label="启用本应用的可信代理地址识别"><el-switch :model-value="cfg.trusted_proxy?.enabled || false" aria-label="启用可信代理识别" @change="toggleTrustedProxy"/></el-form-item>
            <template v-if="cfg.trusted_proxy">
              <el-form-item label="可信代理网络对端 CIDR（每行一个，最多 32 个）"><el-input v-model="trustedProxyCIDRs" type="textarea" :rows="5" :disabled="!cfg.trusted_proxy.enabled" aria-label="可信代理 CIDR" placeholder="例如 192.0.2.10/32 或 2001:db8:100::/48；不要填写网站域名" @input="editTrustedProxyCIDRs"/></el-form-item>
              <div class="waf-two">
                <el-form-item label="由可信代理控制的客户端地址请求头"><el-select :model-value="cfg.trusted_proxy.header" :disabled="!cfg.trusted_proxy.enabled || apache" aria-label="可信代理地址请求头" @change="changeTrustedProxyHeader"><el-option value="X-Forwarded-For" label="X-Forwarded-For（地址链）"/><el-option v-if="!apache" value="X-Real-IP" label="X-Real-IP（单个地址）"/></el-select></el-form-item>
                <el-form-item label="递归寻找地址链中最后一个非可信地址"><el-switch v-model="cfg.trusted_proxy.recursive" :disabled="apache || !cfg.trusted_proxy.enabled || cfg.trusted_proxy.header !== 'X-Forwarded-For'" aria-label="递归可信代理地址链" @change="changeTrustedProxyRecursive"/><small v-if="apache">Apache 固定从右向左核对，不提供末尾地址模式。</small></el-form-item>
              </div>
              <el-checkbox class="waf-proxy-ack" v-model="cfg.trusted_proxy.acknowledge_header_control" :disabled="!cfg.trusted_proxy.enabled">我已确认这些代理会删除、重写或安全追加该请求头，且所列 CIDR 不包含不受信任的客户端。</el-checkbox>
            </template>
          </el-form>
          <p>仅接受规范的 IPv4 / IPv6 网络 CIDR，拒绝重复、重叠、映射地址和过宽网络；IPv4 至少 /8，IPv6 至少 /32。未列入的网络对端不能凭转发头修改身份。{{ apache ? 'Apache 只支持从右向左核对地址链，停在最后一个非可信地址；明确列出的内部代理可以传递私网访客地址。' : '开启递归后采用地址链中最后一个非可信地址；关闭时采用末尾地址。' }}</p>
          <el-alert :title="`将回环地址列为可信来源，意味着本机能连接该端口的程序可以提供客户端身份。CDN 网段和代理部署会变化，请按你实际控制的网络维护，不能把公开网段列表当成授权证明。错误的信任配置可能绕过 IP 名单${apache && !apacheCCSupported ? '；当前 Apache 版本不提供 CC 限速。' : '和 CC 限速。'}`" type="warning" :closable="false"/>
          <p class="waf-muted">{{ apache ? '停用并保存会删除本应用生成的 RemoteIPHeader / RemoteIPInternalProxy，模块加载本身不建立信任。遇到外部 RemoteIP 指令会拒绝覆盖；不自动修改入口代理的请求头设置。' : '停用并保存会删除本应用生成的 real_ip 指令，保留草稿中的 CIDR 便于核对；不会删除管理员在其它配置中手写的 real_ip 设置，外部继承设置仍可能影响客户端地址。' }}日志分别展示生效客户端 IP 与原始网络对端；旧日志没有原始对端时明确显示“未记录”。</p>
        </el-tab-pane>
        <el-tab-pane v-if="!apache" label="请求体防护" name="body">
          <el-alert title="原生引擎构建不会自动修改网站或加载模块。仅使用固定摘要的开源程序及规则；固定单路编译，最多 1 CPU / 640 MiB 内存，576 MiB 回收水位，最长 4 小时，可能排队等待其他源码构建。不会自动添加交换分区或增大预算；保留失败证据，重试需新建任务。" type="info" :closable="false"/>
          <div class="waf-actions"><h4>目标版本与原生引擎</h4><el-button :loading="engineContextBusy" :disabled="engineBusy" @click="refreshEngineContext">核对版本与引擎</el-button></div>
          <el-alert v-if="engineContextError" :title="engineContextError" type="warning" :closable="false"/>
          <p class="waf-muted" aria-label="已核对的当前Nginx入口">当前入口：{{activeNginx ? targetLabel(activeNginx) : '尚未核对，不能据此启用引擎'}}<span v-if="engineCheckedAt"> · 上次读取 {{formatPanelDateTime(engineCheckedAt)}}</span></p>
          <div class="waf-engine-build-controls">
            <el-select v-model="engineTarget" aria-label="WAF构建目标Nginx版本" placeholder="选择已安装的 Nginx 版本" :disabled="engineBusy || !!pendingBuild || activeBuild || engineContextBusy || !runtimeKnown">
              <el-option v-for="target in nginxTargets" :key="target.id" :value="target.id" :label="target.label+(target.id===activeNginx ? ' · 当前入口' : '')"/>
            </el-select>
            <el-button type="primary" :loading="engineBusy" :disabled="!canBuildEngine" @click="buildEngine">为所选版本构建引擎</el-button>
            <el-button v-if="engineJobKnown && engineJob && ['queued','running'].includes(engineJob.state)" :loading="engineBusy" type="warning" @click="stopEngine">停止构建并保留证据</el-button>
          </div>
          <p class="waf-muted">预构建只绑定所选版本，不切换入口，也不改变网站策略。完成后在软件商店的 Nginx 设置中切换入口，匹配引擎会与原策略一同核对和应用。用于其它版本的引擎不能直接应用到当前入口。</p>
          <div v-if="pendingBuild" class="waf-pending-build" role="status">
            <p>待核对请求：{{targetLabel(pendingBuild.target)}}。请求目标保持不变；没有自动重发构建。</p>
            <div class="waf-engine-build-controls"><el-button :loading="engineBusy" :disabled="busy" @click="inspectBuildIntent">核对原构建请求</el-button><el-button v-if="pendingNotFound" :disabled="engineBusy || activeBuild || !runtimeKnown || !nginxTargets.some(x=>x.id===pendingBuild?.target)" @click="submitBuildIntent">沿原请求重试</el-button><el-button text :disabled="engineBusy || busy" @click="forgetBuildIntent">清除本地请求记录</el-button></div>
          </div>
          <el-alert v-if="engineJob" :title="`${engineJobKnown ? buildState(engineJob.state) : '状态待核对'} · ${targetLabel(boundNginxProgram(engineJob))} · ${engineJob.job_id}${engineJob.error ? ' · '+engineJob.error : ''}`" :type="engineJobKnown && verifiedEngine(engineJob) && !!boundNginxProgram(engineJob) ? 'success' : 'info'" :closable="false"/>
          <ol v-if="engineJob?.steps.length" class="waf-engine-steps"><li v-for="step in engineJob.steps" :key="step.time+step.message">{{formatPanelDateTime(step.time)}} · {{step.message}}</li></ol>
          <el-table :data="engines" max-height="280" :empty-text="enginesKnown ? '尚无原生引擎；可先为所选版本预构建' : '引擎清单待核对，不能当成空清单'">
            <el-table-column prop="job_id" label="构建任务" min-width="180" show-overflow-tooltip/>
            <el-table-column label="目标程序" min-width="180"><template #default="{row}">{{boundNginxProgram(row) ? targetLabel(boundNginxProgram(row)) : '程序绑定待核对'}}<small class="waf-muted">ModSecurity {{row.engine_version || '—'}} / CRS {{row.crs_version || '—'}} · {{row.architecture}}</small></template></el-table-column>
            <el-table-column label="构建状态" min-width="130"><template #default="{row}">{{enginesKnown ? buildState(row.state) : '上次状态，待核对'}}<small class="waf-site-warning" v-if="row.error">{{row.error}}</small></template></el-table-column>
            <el-table-column label="当前兼容性" min-width="165"><template #default="{row}"><el-tag :type="compatible(row).kind">{{compatible(row).label}}</el-tag></template></el-table-column>
            <el-table-column label="操作" width="100"><template #default="{row}"><el-button text :disabled="engineBusy || !enginesKnown || !!pendingBuild" @click="pollEngine(row.job_id)">查看状态</el-button></template></el-table-column>
          </el-table>
          <el-form label-position="top"><el-form-item label="选择已核对的兼容引擎"><el-select :model-value="cfg.body?.engine_job_id || ''" aria-label="选择当前入口兼容的请求体引擎" :disabled="!runtimeKnown || !enginesKnown || !activeNginx" @change="selectBodyEngine" placeholder="仅显示当前入口已核验的引擎"><el-option v-for="item in verifiedEngines" :key="item.job_id" :label="`Nginx ${item.nginx_version} · ${item.architecture} · ${item.job_id.slice(0,12)}`" :value="item.job_id"/></el-select></el-form-item></el-form>
          <el-alert v-if="cfg.body?.engine_job_id && !verifiedEngines.some(x=>x.job_id===cfg?.body?.engine_job_id)" title="已保存或草稿引擎尚未与当前入口匹配，不能启用新网站；请核对版本、完整性和实际入口。" type="warning" :closable="false"/>
          <div class="waf-filter"><el-select v-model="bodySite" filterable placeholder="选择明确启用的网站"><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select><el-button @click="addBodySite">添加请求体策略</el-button></div>
          <p>默认新增策略为观察模式。全局/站点停用与观察模式优先；网站停用或网站设置关闭 WAF 时，策略暂停。元数据白名单不会跳过请求体检查。删除本页策略并保存将移除对应网站的请求体配置，不删除网站。</p>
          <p class="waf-muted">Nginx 重载提交前核实旧工作进程已关闭监听套接字，再验证新规则指纹。重载前已接收的请求或长连接继续使用原配置，不强制断开；停用或切换观察模式不会追溯撤销已经开始的请求检查。</p>
          <el-table :data="cfg.body?.sites || []" empty-text="没有网站启用请求体防护" max-height="470"><el-table-column type="expand"><template #default="{row}"><el-form label-position="top" class="waf-three"><el-form-item label="CRS 检测级别（1–4，越高误报可能越多）"><el-input-number v-model="row.policy.paranoia_level" :min="1" :max="4"/></el-form-item><el-form-item label="入站异常分数阈值"><el-input-number v-model="row.policy.inbound_threshold" :min="5" :max="100"/></el-form-item><el-form-item label="请求体上限（KiB）"><el-input-number v-model="row.policy.body_limit_kib" :min="64" :max="8192"/></el-form-item><el-form-item label="非文件部分上限（KiB）"><el-input-number v-model="row.policy.non_file_limit_kib" :min="64" :max="Math.min(2048,row.policy.body_limit_kib)"/></el-form-item><el-form-item label="JSON 最大深度"><el-input-number v-model="row.policy.json_depth" :min="4" :max="128"/></el-form-item><el-form-item label="请求参数上限"><el-input-number v-model="row.policy.argument_limit" :min="16" :max="1000"/></el-form-item></el-form></template></el-table-column><el-table-column label="网站" min-width="220"><template #default="{row}">{{siteName(row.site_id)}}<small v-if="sites.find(s=>s.id===row.site_id)?.status==='stopped' || sites.find(s=>s.id===row.site_id)?.settings?.waf_enabled===false" class="waf-site-warning">网站已停用或退出 WAF，当前策略暂停</small></template></el-table-column><el-table-column label="模式" width="140"><template #default="{row}"><el-select v-model="row.policy.mode"><el-option v-for="m in ['observe','block','off']" :key="m" :value="m" :label="modeLabel(m)"/></el-select></template></el-table-column><el-table-column label="请求体预算" width="140"><template #default="{row}">{{row.policy.body_limit_kib}} KiB</template></el-table-column><el-table-column width="85"><template #default="{row}"><el-button text type="danger" @click="cfg.body!.sites=cfg.body!.sites.filter(p=>p!==row)">移除</el-button></template></el-table-column></el-table>
          <p class="waf-muted">固定请求体解析覆盖表单、JSON、XML 与 multipart 的规则检测；禁用 XML 外部实体和请求体审计日志，不保存 Cookie、POST 内容或响应体。不是防病毒扫描，也不保证覆盖未知攻击。普通 Nginx 错误日志仍可能包含请求 URI，应单独管理其隐私与保留策略。</p>
          <h4>请求体规则命中日志</h4><el-alert title="每行是一条规则命中，不是一次 HTTP 请求或一次实际阻断；一个请求可能命中多条规则，中断标记也不是 HTTP 结果。为保护隐私，此日志不保存 IP、URI、请求标识、Cookie 或请求体。" type="info" :closable="false"/>
          <div class="waf-filter"><el-select v-model="bodyFilter.site_id" filterable aria-label="请求体日志网站"><el-option label="全部网站标识" value=""/><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select><el-input v-model="bodyFilter.rule" placeholder="数字规则号，如 941100" aria-label="请求体规则号"/><el-select v-model="bodyFilter.phase" aria-label="规则处理阶段"><el-option label="全部阶段" value=""/><el-option v-for="n in 5" :key="n" :label="`阶段 ${n}`" :value="String(n)"/></el-select></div>
          <div class="waf-filter"><el-date-picker v-model="bodyRange" type="datetimerange" start-placeholder="开始时间" end-placeholder="结束时间"/><el-button :loading="bodyReportBusy" @click="refreshBodyReport(true)">查询规则日志</el-button><el-button :disabled="bodyReportBusy || !status?.installed" @click="exportBodyReport">导出规则命中</el-button></div>
          <p v-if="bodyReport?.available">筛选范围 {{bodyReport.rule_matches}} 条规则命中 · 最近读取 {{bodyReport.scanned}} 条 · 拒绝解析 {{bodyReport.rejected_lines}} 行格式异常内容</p><el-alert v-else title="请求体元数据日志尚未生成或未读取，不能据此判断攻击为零或防护已启用。" type="info" :closable="false"/>
          <el-alert v-if="bodyReport?.partial" title="仅查询最近 4 MiB / 5000 条；导出同样有上限，不是完整历史备份。" type="warning" :closable="false"/>
          <el-alert v-if="bodyReport?.metadata_best_effort" title="规则元数据为尽力记录；并发争用、容量或磁盘故障可能漏记，不能作为完整请求取证或准确攻击总数。" type="info" :closable="false"/>
          <el-alert v-if="bodyReport?.legacy_log" title="正在读取保留的旧日志；它不具备本版写入硬上限。安全应用新引擎后使用独立受保护日志，不会删除旧文件。" type="warning" :closable="false"/>
          <el-alert v-if="bodyReport?.capacity_exhausted" title="当前元数据日志已达到 32 MiB 写入上限，后续可能漏记；防护继续执行。请备份并轮转后核对新记录。" type="error" :closable="false"/>
          <WafBodyRetention :api="props.api" :settings="cfg" :supported="!!bodyRetentionSupported" :active="tab==='body'" :parent-busy="busy || bodyLogBusy" @safety-state="bodyRetentionSafety=$event" @inventory-changed="refreshBodyArchives().catch(e=>error=(e as Error).message)"/>
          <h4>自动轮转请求体数值日志</h4>
          <el-alert v-if="!bodyRotationSupported" title="先从应用商店升级 Nginx WAF 至 2.4.0 才能配置自动轮转。升级不会自动启用，原有日志与备份保留。" type="info" :closable="false"/>
          <el-form label-position="top" class="waf-three">
            <el-form-item label="启用自动轮转（默认关闭）"><el-switch :model-value="cfg.body_log_rotation?.enabled || false" :disabled="!bodyRotationSupported || !cfg.body?.engine_job_id" aria-label="启用请求体数值日志自动轮转" @change="toggleBodyRotation"/></el-form-item>
            <el-form-item v-if="cfg.body_log_rotation" label="文件大小触发（MiB）"><el-input-number v-model="cfg.body_log_rotation.rotate_mib" :min="1" :max="28" :disabled="!bodyRotationSupported" aria-label="自动轮转大小阈值"/></el-form-item>
            <el-form-item v-if="cfg.body_log_rotation" label="非空日志时间触发（分钟）"><el-input-number v-model="cfg.body_log_rotation.max_age_minutes" :min="10" :max="1440" :disabled="!bodyRotationSupported" aria-label="自动轮转时间阈值"/></el-form-item>
          </el-form>
          <p class="waf-muted">须先选择已核验的请求体引擎。保存草稿后才生效，每分钟检查一次；大小或时间任一达到阈值且日志非空时轮转。保留当前写入 inode，不重载 Nginx，只处理受保护的数字规则日志；普通防护、访问、错误日志不在此范围。最多 8 份快照，满额暂停；轮转自身不删除历史。仅独立的保留期清理经明确启用后，才会删除超过保留期且核对完成的快照。</p>
          <div v-if="bodyRotationSupported" class="waf-actions"><span>服务器自动轮转：{{bodyRotation?.enabled ? '已启用' : '未启用'}} · {{bodyRotationState(bodyRotation?.record?.state)}}</span><el-button :disabled="bodyLogBusy" @click="refreshBodyRotation">刷新自动轮转状态</el-button></div>
          <el-alert v-if="bodyRotationError" :title="bodyRotationError+'；状态未核验，不能当成成功或未发生。'" type="error" :closable="false"/>
          <el-alert v-if="bodyRotation?.stale" title="调度记录未及时更新或策略修订已变化，请检查执行服务；这里不宣称自动轮转正在正常运行。" type="warning" :closable="false"/>
          <el-descriptions v-if="bodyRotation?.record" :column="3" border><el-descriptions-item label="最近检查">{{formatPanelDateTime(bodyRotation.record.checked_at)}}</el-descriptions-item><el-descriptions-item label="时间窗口起点">{{formatPanelDateTime(bodyRotation.record.window_started_at)}}</el-descriptions-item><el-descriptions-item label="最近核验完成">{{bodyRotation.record.last_rotation_at ? formatPanelDateTime(bodyRotation.record.last_rotation_at) : '尚无已核验轮转'}}</el-descriptions-item></el-descriptions>
          <el-alert v-if="bodyRotation?.message" :title="bodyRotation.message" :type="['unknown','rotating','blocked'].includes(bodyRotation.record?.state || '') ? 'warning' : 'info'" :closable="false"/>
          <el-popconfirm v-if="['unknown','rotating'].includes(bodyRotation?.record?.state || '')" title="按当前摘要记录未知结果？不会再次截断日志，不会删除快照，也不会标成成功。" confirm-button-text="保留未知结果" @confirm="retainAutomaticRotation"><template #reference><el-button :disabled="bodyLogBusy || bodyRecovery.length>0 || bodyIndexStages.length>0 || !!bodyInventoryWarning || !bodyRotation?.sha256" :loading="bodyLogBusy">核对并保留自动轮转未知结果</el-button></template></el-popconfirm>
          <el-table v-if="bodyRotation?.record?.history.length" :data="bodyRotation.record.history" max-height="180"><el-table-column label="记录时间" min-width="170"><template #default="{row}">{{formatPanelDateTime(row.at)}}</template></el-table-column><el-table-column label="结果" min-width="190"><template #default="{row}">{{row.outcome==='completed'?'备份与轮转已核对':'未知结果保留，未宣称成功'}}</template></el-table-column><el-table-column prop="id" label="操作标识" min-width="220"/></el-table>
          <p v-if="bodyRotation?.record" class="waf-muted">最多保留 16 条调度结果摘要；未知结果不会自动清除。快照库存和完整摘要在下方单独核验，不以调度摘要代替完整取证。</p>
          <div class="waf-actions"><span v-if="bodyReport?.available">当前文件 {{bodyBytes(bodyReport.log_bytes)}}<span v-if="bodyReport.max_bytes"> / {{bodyBytes(bodyReport.max_bytes)}}</span> · {{bodyInventoryView.label}}</span><el-button :loading="bodyLogBusy" :disabled="!bodyInventoryView.verified || bodyRetentionPreventRotation || !bodyReport?.available || bodyReport.legacy_log || !bodyReport.log_bytes || bodyRecovery.length>0 || bodyIndexStages.length>0 || bodyArchives.length>=8 || ['unknown','rotating'].includes(bodyRotation?.record?.state || '')" @click="rotateBodyLog">备份并轮转元数据日志</el-button></div>
          <el-alert v-if="bodyIndexStages.length" title="发现未提交索引残件，请先保留其原始文件。残件不会当成有效备份或成功轮转，也不会自动应用或丢弃。" type="warning" :closable="false"/>
          <el-table v-if="bodyIndexStages.length" :data="bodyIndexStages" max-height="180"><el-table-column prop="id" label="索引残件标识" min-width="220"/><el-table-column prop="bytes" label="实际字节" width="100"/><el-table-column prop="sha256" label="摘要" min-width="220"/><el-table-column width="190"><template #default="{row}"><el-popconfirm title="按摘要保留此残件的原始文件？不接管为有效索引，不修改当前日志。" confirm-button-text="保留原始证据" @confirm="retainBodyIndexStage(row)"><template #reference><el-button text :disabled="bodyLogBusy">保留索引写入残件</el-button></template></el-popconfirm></template></el-table-column></el-table>
          <el-alert v-if="bodyInventoryWarning" :title="bodyInventoryWarning+'；完整备份列表暂不展示，请先核对下方恢复记录。'" type="warning" :closable="false"/>
          <el-alert v-if="bodyRecovery.length" title="发现未完成日志事务。快照可能不完整，轮转结果不能确认；恢复只保留证据，不会再次截断当前日志。缺失快照不会显示成零攻击。" type="warning" :closable="false"/>
          <el-table v-if="bodyRecovery.length" :data="bodyRecovery" max-height="230"><el-table-column label="待恢复快照" min-width="220"><template #default="{row}">{{row.archive.id}}<small class="waf-muted">{{bodyArchiveState(row.archive.state)}}</small></template></el-table-column><el-table-column label="实际快照" min-width="150"><template #default="{row}">{{row.snapshot_missing?'文件缺失':bodyBytes(row.snapshot_bytes)}}</template></el-table-column><el-table-column min-width="360"><template #default="{row}"><el-button text :disabled="bodyLogBusy" @click="exportBodyRecovery(row)">导出恢复记录</el-button><el-button v-if="!row.snapshot_missing && row.archive.state!=='copying' && row.snapshot_bytes===row.archive.bytes && row.snapshot_sha256===row.archive.sha256" text :disabled="bodyLogBusy" @click="exportBodyArchive(row.archive.id)">导出实际元数据</el-button><el-popconfirm v-if="row.archive.state!=='removing'" title="保留可能不完整的快照并记录未知轮转结果？不会修改当前日志。" confirm-button-text="保留并记录" @confirm="retainBodySnapshot(row)"><template #reference><el-button text :disabled="bodyLogBusy||bodyIndexStages.length>0">保留失败快照</el-button></template></el-popconfirm><el-popconfirm v-else title="按原摘要继续永久删除此快照？当前日志和其它备份不会删除。" confirm-button-text="重试永久删除" @confirm="removeBodyArchive(row.archive)"><template #reference><el-button text type="danger" :disabled="bodyLogBusy||bodyIndexStages.length>0||!exportedBodyArchives.includes(row.archive.id)">重试明确删除</el-button></template></el-popconfirm></template></el-table-column></el-table>
          <p class="waf-muted">轮转不重载 Nginx，不修改普通访问/错误日志。每份备份是截断前的独立快照；失败时可能重叠，不合并成流量总数。最多保留 8 份，轮转自身不会自动丢弃历史；另行启用保留期清理后，符合策略的已完成快照会被永久删除。导出仅含最近 4 MiB / 5000 条数字元数据。</p>
          <el-table v-if="bodyInventoryView.verified" :data="bodyArchives" :empty-text="bodyInventoryView.empty" max-height="200"><el-table-column label="备份时间" min-width="170"><template #default="{row}">{{formatPanelDateTime(row.captured_at)}}</template></el-table-column><el-table-column label="实际快照 / 原意图" min-width="185"><template #default="{row}">{{row.state==='retained-missing'?`缺失；原意图 ${bodyBytes(row.bytes)}`:bodyBytes(row.bytes)}}</template></el-table-column><el-table-column label="状态" min-width="160"><template #default="{row}">{{bodyArchiveState(row.state)}}</template></el-table-column><el-table-column width="235"><template #default="{row}"><el-button :disabled="bodyLogBusy" text @click="exportBodyArchive(row.id)">{{row.state==='retained-missing'?'导出原意图':'导出元数据'}}</el-button><el-popconfirm title="导出仅含最近 4 MiB / 5000 条。永久删除整份服务器快照且不可恢复？" confirm-button-text="永久删除" cancel-button-text="保留" @confirm="removeBodyArchive(row)"><template #reference><el-button :disabled="bodyLogBusy || bodyIndexStages.length>0 || !exportedBodyArchives.includes(row.id)" text type="danger">删除快照</el-button></template></el-popconfirm></template></el-table-column></el-table>
          <p v-else class="waf-muted" role="status">{{bodyInventoryView.empty}}</p>
          <WafRecoveredHistory :api="api" />
          <el-table :data="bodyReport?.events || []" v-loading="bodyReportBusy" max-height="350" empty-text="没有符合筛选条件的规则元数据"><el-table-column label="时间" width="170"><template #default="{row}">{{formatPanelDateTime(row.time)}}</template></el-table-column><el-table-column label="网站标识" min-width="210"><template #default="{row}">{{row.site_id==='unmanaged'?'非受管标识':siteName(row.site_id)}}</template></el-table-column><el-table-column prop="rule_id" label="规则号" width="110"/><el-table-column prop="phase" label="阶段" width="70"/><el-table-column prop="severity" label="级别值" width="80"/><el-table-column label="规则中断标记" width="130"><template #default="{row}">{{row.disruptive_mark?'1':'0'}}</template></el-table-column></el-table><el-pagination v-model:current-page="bodyPage" :page-size="50" :total="bodyReport?.rule_matches || 0" layout="total, prev, pager, next" @current-change="refreshBodyReport()"/>
        </el-tab-pane>
        <el-tab-pane label="名单管理" name="lists">
          <el-radio-group v-if="!apache" v-model="listKind" size="small" aria-label="名单类别">
            <el-radio-button v-for="kind in listKinds" :key="kind.id" :value="kind.id">{{ kind.name }}</el-radio-button>
          </el-radio-group>
          <div class="waf-filter"><el-select v-if="apache" v-model="listKind" aria-label="名单类型"><el-option v-for="k in listKinds" :key="k.id" :value="k.id" :label="k.name"/></el-select><el-select v-model="listScope" filterable aria-label="名单范围"><el-option label="全部受管站点" value=""/><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select></div>
          <p>{{listKind.startsWith('ip_')?'支持 IPv4、IPv6 和 CIDR；保存时规范化网段，不接受域名。':listKind.startsWith('url_')?'URL 为 / 开头的路径前缀，不包含 ? 查询参数或 #。':'UA 为不区分大小写的字面包含匹配，不支持任意正则。'}} 可按行批量添加，所有名单合计最多 500 条。</p>
          <el-radio-group v-if="!apache && listKind.startsWith('ip_')" v-model="ipEntryMode" size="small" aria-label="地址添加方式">
            <el-radio-button value="text">单地址 / CIDR</el-radio-button>
            <el-radio-button value="range">起止 IP</el-radio-button>
          </el-radio-group>
          <div v-if="!apache && listKind.startsWith('ip_') && ipEntryMode === 'range'" class="waf-editor">
            <el-input v-model="ipStart" maxlength="45" placeholder="起始 IP" aria-label="起始 IP"/>
            <el-input v-model="ipEnd" maxlength="45" placeholder="结束 IP" aria-label="结束 IP"/>
            <el-button :disabled="!ipStart || !ipEnd" @click="addIPRange">添加范围至草稿</el-button>
          </div>
          <template v-else><el-input v-model="listValue" type="textarea" :rows="3" :maxlength="16000" aria-label="名单内容" placeholder="每行一个条目"/><el-button class="waf-add" @click="addList">添加至草稿</el-button></template>
          <div v-if="!apache" class="waf-filter"><el-input v-model="listSearch" clearable aria-label="搜索名单" placeholder="搜索地址、路径、UA 或站点"/></div>
          <el-table :data="visibleList" max-height="310" :empty-text="listSearch ? '没有匹配的名单' : '此名单为空'"><el-table-column prop="value" label="内容" show-overflow-tooltip/><el-table-column label="适用范围"><template #default="{row}">{{siteName(row.site_id)}}</template></el-table-column><el-table-column width="80"><template #default="{row}"><el-button text type="danger" @click="cfg.policy.lists[listKind]=cfg.policy.lists[listKind].filter(x=>x!==row)">删除</el-button></template></el-table-column></el-table>
        </el-tab-pane>
        <el-tab-pane label="自定义规则" name="rules">
          <p>使用固定字段、字面匹配构建规则，不执行任意正则、脚本或 Nginx 指令。名称只用于管理；规则命中写入稳定标识。最多 64 条。</p>
          <div v-if="!apache" class="waf-filter">
            <el-button type="primary" :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="openCustomRule()">新建规则</el-button>
          </div>
          <el-dialog v-if="!apache && customRulePane" v-model="customRulePane" :title="editedRuleID ? '编辑规则' : '新建规则'"
            width="min(620px, 96vw)" append-to-body class="software-manager-drawer">
                      <el-form label-position="top" class="waf-three"><el-form-item label="规则名称"><el-input v-model="newRule.name" :maxlength="80"/></el-form-item><el-form-item label="适用范围"><el-select v-model="newRule.site_id" filterable><el-option value="" label="全部受管站点"/><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select></el-form-item><el-form-item label="检测字段"><el-select v-model="newRule.field"><el-option v-for="f in fields" :key="f.id" :value="f.id" :label="f.name"/></el-select></el-form-item><el-form-item label="匹配方式（不区分大小写）"><el-select v-model="newRule.operator"><el-option value="exact" label="精确匹配"/><el-option value="prefix" label="前缀匹配"/><el-option value="contains" label="包含"/></el-select></el-form-item><el-form-item label="匹配内容"><el-input v-model="newRule.value" :maxlength="256"/></el-form-item><el-form-item label="命中动作"><el-select v-model="newRule.action"><el-option value="block" label="阻断（403）"/><el-option value="observe" label="仅记录"/></el-select></el-form-item></el-form>
            <template #footer><el-button @click="customRulePane = false">取消</el-button>
              <el-button type="primary" :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="addRule">保存至草稿</el-button></template>
          </el-dialog>
          <template v-if="apache">
                      <el-form label-position="top" class="waf-three"><el-form-item label="规则名称"><el-input v-model="newRule.name" :maxlength="80"/></el-form-item><el-form-item label="适用范围"><el-select v-model="newRule.site_id" filterable><el-option value="" label="全部受管站点"/><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select></el-form-item><el-form-item label="检测字段"><el-select v-model="newRule.field"><el-option v-for="f in fields" :key="f.id" :value="f.id" :label="f.name"/></el-select></el-form-item><el-form-item label="匹配方式（不区分大小写）"><el-select v-model="newRule.operator"><el-option value="exact" label="精确匹配"/><el-option value="prefix" label="前缀匹配"/><el-option value="contains" label="包含"/></el-select></el-form-item><el-form-item label="匹配内容"><el-input v-model="newRule.value" :maxlength="256"/></el-form-item><el-form-item label="命中动作"><el-select v-model="newRule.action"><el-option value="block" label="阻断（403）"/><el-option value="observe" label="仅记录"/></el-select></el-form-item></el-form>
            <el-button @click="addRule">添加规则</el-button>
          </template>
          <el-table :data="cfg.policy.rules" max-height="320" empty-text="暂无自定义规则"><el-table-column prop="name" label="名称"/><el-table-column label="范围"><template #default="{row}">{{siteName(row.site_id)}}</template></el-table-column><el-table-column label="匹配" min-width="190" show-overflow-tooltip><template #default="{row}">{{fields.find(f=>f.id===row.field)?.name}} · {{row.operator}} · {{row.value}}</template></el-table-column><el-table-column label="动作" width="85"><template #default="{row}">{{row.action==='observe'?'仅记录':'阻断'}}</template></el-table-column><el-table-column label="启用" width="80"><template #default="{row}"><el-switch v-model="row.enabled"/></template></el-table-column><el-table-column label="操作" min-width="230"><template #default="{row,$index}">
            <el-button v-if="!apache" link type="primary" :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="openCustomRule(row)">编辑</el-button>
            <el-button v-if="!apache" link :disabled="$index === 0 || busy || !!pendingApply || !configurationVersionMatches" @click="moveCustomRule(row.id, -1)">上移</el-button>
            <el-button v-if="!apache" link :disabled="$index === cfg.policy.rules.length - 1 || busy || !!pendingApply || !configurationVersionMatches" @click="moveCustomRule(row.id, 1)">下移</el-button>
            <el-button link type="danger" :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="cfg.policy.rules=cfg.policy.rules.filter(r=>r!==row)">删除</el-button>
          </template></el-table-column></el-table>
        </el-tab-pane>
        <el-tab-pane v-if="!apache" label="UA 过滤" name="ua-presets">
          <section class="software-manager-panel">
            <h3>常见爬虫 User-Agent</h3>
            <el-checkbox-group v-model="uaSelection" aria-label="爬虫预设">
              <el-checkbox v-for="bot in uaBots" :key="bot" :label="bot" :value="bot" />
            </el-checkbox-group>
            <div class="waf-filter">
              <el-select v-model="listScope" filterable aria-label="预设适用范围"><el-option label="全部站点" value="" />
                <el-option v-for="site in sites" :key="site.id" :label="site.domain" :value="site.id" />
              </el-select>
              <el-button type="primary" :disabled="!uaSelection.length || busy || !!pendingApply || !configurationVersionMatches" @click="addUASelection">加入黑名单草稿</el-button>
            </div>
          </section>
          <section class="software-manager-panel waf-ua-test">
            <h3>测试名单匹配</h3>
            <div class="waf-filter">
              <el-select v-model="uaProbeSite" filterable aria-label="测试站点">
                <el-option label="仅全局规则" value="" />
                <el-option v-for="site in sites" :key="site.id" :label="site.domain" :value="site.id" />
              </el-select>
              <el-input v-model="uaProbe" maxlength="512" clearable aria-label="测试 User-Agent" placeholder="输入 User-Agent 字符串" />
            </div>
            <p class="waf-muted">按当前草稿检查 UA 名单。选择网站后同时匹配全局及本站规则。实际处置还取决于网站模式和其他防护规则。</p>
            <p v-if="uaProbeResult" role="status">{{ uaProbeResult }}</p>
            <el-table :data="uaMatches" empty-text="未匹配 UA 名单">
              <el-table-column prop="value" label="匹配内容" /><el-table-column prop="scope" label="站点" />
              <el-table-column label="名单"><template #default="{row}">{{ row.kind === 'ua_allow' ? '白名单' : '黑名单' }}</template></el-table-column>
            </el-table>
          </section>
        </el-tab-pane>
        <el-tab-pane v-if="apache" label="封锁记录" name="apache-deny">
          <div class="waf-actions">
            <el-input v-model="denySearch" clearable style="max-width:240px" aria-label="筛选封锁记录" placeholder="IP、网段或站点"/>
            <el-button :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="openDenyList">管理 IP 黑名单</el-button>
            <el-button :disabled="reportBusy || !status?.installed" @click="showBlocked()">查看阻断事件</el-button>
          </div>
          <p class="waf-muted">手工名单按站点生效，移除后需保存并应用。实际阻断取决于防护模式和白名单。</p>
          <el-table :data="denyRows" max-height="430" empty-text="暂无封锁记录">
            <el-table-column prop="value" label="IP / 网段" min-width="175"/>
            <el-table-column label="范围" min-width="145"><template #default="{row}">{{siteName(row.site_id)}}</template></el-table-column>
            <el-table-column label="状态" width="110"><template #default="{row}">{{row.removed?"待移除":row.saved?"已保存":"待添加"}}</template></el-table-column>
            <el-table-column label="操作" min-width="175"><template #default="{row}">
              <el-button link type="primary" :disabled="reportBusy || !singleAddress(row.value) || !status?.installed" @click="showBlocked(row)">阻断事件</el-button>
              <el-button link :type="row.removed?'primary':'danger'" :disabled="busy || !!pendingApply || !configurationVersionMatches" @click="editDeny(row,row.removed)">{{row.removed?"撤销移除":row.saved?"移出名单":"撤销添加"}}</el-button>
            </template></el-table-column>
          </el-table>
        </el-tab-pane>
        <el-tab-pane label="防护日志" name="logs"><p v-if="!apache&&isCountryWafVersion(status?.version)">地域日志来源：<a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP Lite</a> · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>。地区为近似网络归属；悬停查看该条记录使用的原签名数据摘要。</p>
          <div class="waf-filter"><el-select v-model="filter.site_id" filterable aria-label="日志站点"><el-option value="" label="全部站点"/><el-option v-for="s in sites" :key="s.id" :value="s.id" :label="s.domain"/></el-select><el-input v-model="filter.ip" placeholder="精确来源 IP" aria-label="来源 IP"/><el-select v-model="filter.action" aria-label="日志动作"><el-option label="全部动作" value=""/><el-option label="已阻断" value="block"/><el-option label="仅观察" value="observe"/></el-select><el-select v-model="filter.rule" filterable aria-label="命中规则"><el-option label="全部规则" value=""/><el-option v-for="r in [...groups.map(g=>({id:g.id,name:g.name})),...cfg.policy.rules.map(r=>({id:`custom-${r.id}`,name:r.name})),...(!apache ? [{id:'cc',name:'CC 限速'},{id:'country',name:'国家 / 地区策略'}] : apacheCCSupported ? [{id:'cc',name:'CC 限速'},{id:'cc-capacity',name:'CC 计数空间不足'},{id:'cc-unavailable',name:'CC 状态暂不可用'}] : []),{id:'ip-deny',name:'IP 黑名单'},{id:'url-deny',name:'URL 黑名单'},{id:'ua-deny',name:'UA 黑名单'}]" :key="r.id" :label="r.name" :value="r.id"/></el-select></div>
          <div class="waf-filter">
            <el-input v-model="filter.keyword" clearable maxlength="256" aria-label="事件关键词"
              placeholder="搜索域名、IP、路径或地区代码" @keyup.enter="refreshReport(true)" />
          </div>
          <div class="waf-filter">
            <el-button-group role="group" aria-label="按面板时区筛选防护事件">
              <el-button v-for="period in logPeriods" :key="period.value"
                :type="reportPeriodSelected(period.value) ? 'primary' : 'default'"
                :aria-pressed="reportPeriodSelected(period.value)" :disabled="reportBusy || !status?.installed"
                @click="selectReportPeriod(period.value)">{{ period.label }}</el-button>
            </el-button-group>
            <el-date-picker v-model="range" type="datetimerange" :shortcuts="wafReportShortcuts"
              start-placeholder="开始时间" end-placeholder="结束时间"/>
            <el-button :loading="reportBusy" @click="refreshReport(true)">查询</el-button>
            <el-button :disabled="reportBusy || !status?.installed" @click="resetEventFilters">重置筛选</el-button>
            <el-button :disabled="!reportCanExport" @click="exportLogs('json')">导出 JSON</el-button>
            <el-button :disabled="!reportCanExport" @click="exportLogs('csv')">导出 CSV</el-button>
            <el-switch v-if="!apache" v-model="reportAutoRefresh" aria-label="自动刷新防护日志" active-text="自动刷新（5 秒）" />
          </div>
          <p v-if="reportError" role="alert">{{reportError}}<template v-if="report"> 下方保留上次核对结果。</template></p>
          <p v-if="reportScopeChanged" role="status">筛选已修改；下方仍为上次核对的结果。请查询后再翻页或导出。</p>
          <p v-if="reportScopeText && report" class="waf-muted" aria-label="已核对的事件范围">{{reportScopeText}} · {{formatPanelDateTime(report.from)}} 至 {{formatPanelDateTime(report.to)}}</p>
          <el-alert v-if="report?.partial" :title="apache ? '每份日志最多读取最近 4 MiB，合并后最多 5000 条；结果范围有限，导出不等于完整历史备份。' : '此结果来自最近 4 MiB / 5000 条，已截断。导出同样受此上限约束，不等于完整历史备份。'" type="warning" :closable="false"/>
          <el-alert v-if="report?.cc_log_capacity_near_limit" title="CC 日志接近或达到 32 MiB 写入上限，可能已停止记录；防护继续生效。原内容保留，未自动清除。" type="warning" :closable="false"/>
          <el-alert v-if="report?.cc_log_tail_incomplete" title="CC 日志尾部存在不完整记录，追加已停止。原内容保留且未自动修复，防护继续生效。" type="warning" :closable="false"/>
          <p v-if="report?.metadata_best_effort" class="waf-muted">CC 日志采用有界、尽力写入。统计按可用事件计数，写入失败时可能存在缺口，不等同完整流量或独立请求总数。</p>
          <el-table :data="report?.events || []" v-loading="reportBusy" max-height="350" :empty-text="reportEmptyLabel"><el-table-column label="时间" width="160"><template #default="{row}">{{formatPanelDateTime(row.time)}}</template></el-table-column><el-table-column prop="site" label="站点" min-width="130" show-overflow-tooltip/><el-table-column prop="ip" label="生效客户端 IP" min-width="130"/><el-table-column v-if="!apache" label="地区 / 数据版本" min-width="170"><template #default="{row}"><el-tooltip v-if="row.country" :content="row.country_data||'未记录原数据摘要'"><span>{{row.country==='--'?'未匹配所选地区':row.country}}</span></el-tooltip><span v-else>未记录</span></template></el-table-column><el-table-column label="原始网络对端" min-width="130"><template #default="{row}">{{row.peer || '未记录'}}</template></el-table-column><el-table-column label="规则" min-width="120"><template #default="{row}">{{reasonName(row.reason)}}</template></el-table-column><el-table-column label="路径" min-width="150" show-overflow-tooltip><template #default="{row}">{{row.path||'—'}}<small v-if="row.path_truncated">（路径已截断）</small></template></el-table-column><el-table-column prop="method" label="方法" width="75"/><el-table-column prop="status" label="状态" width="65"/><el-table-column v-if="!apache || apacheCCSupported" label="CC 结果" min-width="175"><template #default="{row}">{{rateOutcome(row.rate)}}</template></el-table-column><el-table-column label="动作" width="80"><template #default="{row}"><el-tag :type="row.action==='observe'?'info':'danger'">{{row.action==='observe'?'观察':'阻断'}}</el-tag></template></el-table-column><el-table-column v-if="!apache" label="操作" width="196"><template #default="{row}">
            <el-button link type="primary" @click="eventDetail = row">详情</el-button>
            <el-button v-if="operationsAvailable" link type="primary" :disabled="!row.site_id && !confirmedReport?.draft.site_id" @click="prepareTemporaryBan(row.ip, row.site_id || confirmedReport?.draft.site_id || '')">临时封禁</el-button>
            <el-button link type="primary" :disabled="!reportCanExport || !configurationVersionMatches || (!row.site_id && !confirmedReport?.draft.site_id)"
              @click="prepareIPDeny(row.ip, row.site_id || confirmedReport?.draft.site_id || '')">填入黑名单</el-button>
          </template></el-table-column></el-table><el-pagination v-if="report" :current-page="page" :page-size="limit" :total="report.total" :disabled="reportBusy || reportScopeChanged" layout="total, prev, pager, next" @update:current-page="(value:number)=>refreshReport(false,value)"/><p class="waf-muted">默认最近 24 小时，最多查询 90 天。仅记录时间、站点、生效来源 IP、规范化路径和命中原因；Nginx 启用可信代理后、Apache 2.1.0 起额外记录原始网络对端，不保存查询参数、Cookie、UA 或请求体；IPv4 / IPv6 属于敏感运维数据，日志仅管理员可读。</p>
        </el-tab-pane>
        <el-drawer v-if="eventDetail" :model-value="true" title="防护事件详情"
          size="min(640px, 100vw)" append-to-body class="software-manager-drawer" @close="eventDetail = undefined">
          <dl class="waf-event-detail">
            <dt>时间</dt><dd>{{ formatPanelDateTime(eventDetail.time) }}</dd>
            <dt>站点</dt><dd>{{ eventDetail.site }}</dd>
            <dt>客户端 IP</dt><dd>{{ eventDetail.ip }}</dd>
            <template v-if="eventDetail.peer"><dt>原始对端</dt><dd>{{ eventDetail.peer }}</dd></template>
            <dt>请求</dt><dd><code>{{ eventDetail.method }} {{ eventDetail.path || '—' }}</code>
              <small v-if="eventDetail.path_truncated">（路径已截断）</small></dd>
            <dt>处置</dt><dd>{{ eventDetail.action === 'block' ? '已阻断' : '仅观察' }} · HTTP {{ eventDetail.status }}</dd>
            <dt>命中规则</dt><dd>{{ reasonName(eventDetail.reason) }}</dd>
            <template v-if="eventDetail.country"><dt>近似地区</dt><dd>{{ eventDetail.country }}</dd></template>
          </dl>
          <template #footer><el-button @click="eventDetail = undefined">关闭</el-button></template>
        </el-drawer>
        <el-tab-pane v-if="!apache" lazy label="拦截报表" name="attack-report">
          <WafAttackReport :api="api" :active="active !== false && tab === 'attack-report'" :installed="!!status?.installed" :actor="actor" :sites="sites" :reason-name="reasonName" :can-prepare-deny="configurationVersionMatches" @prepare-deny="prepareIPDeny"/>
        </el-tab-pane>
        <el-tab-pane v-if="!apache" lazy label="临时封禁" name="temporary-bans">
          <WafOperationsPanel v-model="cfg.operations" mode="bans" :applied="applied?.operations" :sites="sites"
            :active="active !== false && tab === 'temporary-bans'" :available="operationsAvailable"
            :disabled="busy || !configurationVersionMatches" :prefill="banPrefill" :load-regions="loadRegionCatalogue" />
        </el-tab-pane>
        <el-tab-pane v-if="!apache" lazy label="攻击地图" name="attack-map">
          <WafGeoMap v-if="status?.installed" :api="api" :actor="actor" :active="active !== false && tab === 'attack-map'"/>
          <el-alert v-else title="请先安装 Nginx 请求防火墙，查看攻击地图。" type="info" :closable="false" />
        </el-tab-pane>
        <el-tab-pane label="配置与版本" name="config">
          <WafConfigurationInspection v-if="!apache && installState === 'installed' && tab === 'config'" :api="api" :version="status?.version || ''"/>
          <el-descriptions :column="3" border><el-descriptions-item label="已安装版本">{{status?.version || '未安装'}}</el-descriptions-item><el-descriptions-item label="处理器版本">{{implementation}}</el-descriptions-item><el-descriptions-item label="配置修订">{{applied?.policy.revision}}</el-descriptions-item></el-descriptions><p>应用商店检查 GitHub 签名目录后提示更新；新版处理器由签名面板提供。WAF 升级会实际迁移并校验规则，不只改版本号。</p>
          <h4>安全配置导入 / 导出</h4><el-button type="warning" plain @click="restoreDraft">恢复默认草稿（不立即生效）</el-button><el-button @click="download('yunzhan-waf-applied.json',applied)">导出生效配置</el-button><el-button @click="download('yunzhan-waf-draft.json',cfg)">导出草稿</el-button><p>仅接受本应用的 JSON 配置，128 KiB 上限；拒绝未知字段、任意服务器配置及不支持的网站。导入不会立即改变服务器。</p><el-input v-model="jsonInput" type="textarea" :rows="4" aria-label="导入 JSON 配置" placeholder="粘贴配置 JSON"/><el-button class="waf-add" @click="importConfig">校验并载入草稿</el-button>
          <h4>生成的 {{ engineName }} 配置（只读预览）</h4><el-button @click="showPreview">生成预览</el-button><pre v-if="preview" class="waf-code">{{preview}}</pre><p>保存前自动留下受限权限的完整配置备份，通过 {{ engineName }} 原生校验后才重载，并核对生效指纹；失败恢复旧文件。保存使用修订号检查，防止旧页面覆盖新配置。备份最多 100 份，达到上限拒绝修改，需管理员先归档。</p>
        </el-tab-pane>
        <el-tab-pane v-if="!apache" label="配置备份" name="config-backups"><WafConfigBackups :api="api" :active="tab==='config-backups'"/></el-tab-pane>
        <el-tab-pane v-if="apache" label="请求体站点策略" name="apache-body-policy"><ApacheBodyPolicy :api="api" :active="tab==='apache-body-policy'" :installed="status?.installed" :version="status?.version" :implementation="implementation" :settings="cfg" :sites="sites" :parent-busy="busy" @request-build="tab='apache-body-build'"/></el-tab-pane>
        <el-tab-pane v-if="!apache && countryAvailable" label="国家 / 地区策略" name="country-policy"><WafCountryPolicy v-model="cfg.country" :sites="sites" :disabled="busy||!configurationVersionMatches" @prepare-data="tab='country'"/></el-tab-pane>
        <el-tab-pane v-if="!apache && countryAvailable && actor" label="国家 / 地区数据" name="country"><WafCountryData :api="api" :actor="actor" :active="tab==='country'" @use-dataset="useCountryDataset"/></el-tab-pane>
        <el-tab-pane v-if="!apache && countryAvailable" lazy label="省市限制" name="subnational">
          <WafOperationsPanel v-model="cfg.operations" mode="regions" :applied="applied?.operations" :sites="sites"
            :active="active !== false && tab === 'subnational'" :available="operationsAvailable"
            :disabled="busy || !configurationVersionMatches" :load-regions="loadRegionCatalogue" />
        </el-tab-pane>
        <el-tab-pane v-if="apache" label="请求体引擎构建" name="apache-body-build"><ApacheBodyBuild :api="api" :active="tab==='apache-body-build'" :parent-busy="busy"/></el-tab-pane>
        <el-tab-pane v-if="apache" label="请求体数值记录" name="apache-body-events"><ApacheBodyEvents :api="api" :active="tab==='apache-body-events'" :sites="sites"/></el-tab-pane>
        <el-tab-pane v-if="apache" label="日志维护" name="apache-numeric-logs"><ApacheNumericLogs :api="api" :active="tab==='apache-numeric-logs'" :installed="!!status?.installed" :version="status?.version" :parent-busy="busy"/></el-tab-pane>
        <el-tab-pane v-if="apache" label="CC 日志归档" name="apache-cc-archives"><ApacheCCArchives :api="api" :actor="actor" :active="tab==='apache-cc-archives'" :installed="!!status?.installed" :version="status?.version" :implementation="implementation" :revision="applied?.policy.revision||0" :parent-busy="busy||dirty"/></el-tab-pane>
        <el-tab-pane v-if="apache" label="配置事务" name="transactions"><ApacheWafTransactions :api="api" :active="tab==='transactions'" :installed="!!status?.installed" :version="status?.version" :parent-busy="busy"/></el-tab-pane>
        <el-tab-pane label="操作记录" name="history">
          <WafOperationLog v-if="tab==='history'" :api="props.api" :endpoint="endpoint('history')" />
        </el-tab-pane>
      </el-tabs>
    </template>
  </section>
</template>

<style scoped>
.waf-nginx-workspace { container: waf / inline-size; }
.waf-command-bar {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  align-items: center;
  gap: 14px;
  min-height: 64px;
  margin: 12px 0;
  padding: 8px 12px;
  border: 1px solid var(--store-border);
  border-radius: 8px;
  background: var(--store-subtle);
}
.waf-command-controls, .waf-command-toggle { display: flex; align-items: center; gap: 8px; }
.waf-command-controls { display: grid; grid-template-columns: max-content 120px; min-width: 0; }
.waf-command-toggle { white-space: nowrap; }
.waf-command-controls small { grid-column: 1 / -1; color: var(--store-warning); }
.waf-command-metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); }
.waf-command-metrics button {
  min-width: 0;
  padding: 4px 9px;
  border: 0;
  border-left: 1px solid var(--store-border);
  background: transparent;
  color: var(--store-text);
  text-align: left;
  cursor: pointer;
}
.waf-command-metrics button:hover:not(:disabled) { background: var(--store-selected); }
.waf-command-metrics button:disabled { cursor: default; }
.waf-command-metrics button span, .waf-command-metrics button strong { display: block; }
.waf-command-metrics button span { font-size: 12px; color: var(--store-secondary); }
.waf-command-metrics button strong { font-size: 18px; font-variant-numeric: tabular-nums; }
.waf-overview-switches { display: flex; flex-wrap: wrap; gap: 6px 12px; }
.waf-overview-switches label { display: flex; align-items: center; gap: 8px; padding: 3px 8px; background: var(--store-subtle); border: 1px solid var(--store-border); border-radius: 6px; }
.waf-ua-test{margin-top:12px}.waf-ua-test .el-input{margin-bottom:10px;width:min(520px,100%)}

.waf-tabs-with-navigation :deep(> .el-tabs__header) {
  display: none;
}
.waf-site-heading {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px 18px;
  margin: 12px 0 14px;
}
.waf-site-heading h4 { margin: 0 0 4px; font-size: 15px; }
.waf-site-heading p { margin: 0; }
.waf-site-heading > .el-input { width: min(100%, 260px); }
.waf-site-name { display: block; color: var(--el-text-color-secondary); }
.waf-site-pagination { margin: 10px 0; }
.waf-site-editor {
  margin-top: 18px;
  border-top: 1px solid var(--el-border-color-light);
  padding-top: 12px;
}
@media (max-width: 600px) {
  .waf-primary-navigation button, .waf-secondary-navigation button { padding-inline: 8px; }
}
.waf-engine-build-controls{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:12px 0}.waf-engine-build-controls>.el-select{max-width:340px;min-width:220px}.waf-engine-build-controls .el-button{margin:0;max-width:100%}.waf-pending-build{border:1px solid var(--border,#e4e9f0);padding:10px 14px;border-radius:6px}.waf-pending-build p{margin:0;overflow-wrap:anywhere}.waf-engine-steps{max-height:170px;overflow:auto;padding-left:24px;overflow-wrap:anywhere}.waf-engine-steps li{line-height:1.7}@media(max-width:600px){.waf-engine-build-controls>.el-select{max-width:100%;min-width:0;width:100%}.waf-engine-build-controls>.el-button{flex:1 1 auto;white-space:normal;height:auto;min-height:32px;padding:8px}.waf-pending-build{padding:10px}}

.waf-proxy-ack{height:auto;max-width:100%;align-items:flex-start}.waf-proxy-ack :deep(.el-checkbox__label){white-space:normal;line-height:1.6}.waf-proxy-ack :deep(.el-checkbox__input){margin-top:4px}
.waf-workspace{color:#30475b;font-size:13px}.waf-heading,.waf-toolbar,.waf-actions{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.waf-heading{padding-bottom:14px;border-bottom:1px solid #e6edf2}.waf-heading h3{font-size:22px;color:#173e35;margin:0}.waf-toolbar{margin:16px 0;padding:12px 14px;background:#f3f8f6;border:1px solid #e0eee7;border-radius:7px}.waf-toolbar>span{font-size:12px;color:#527165}.waf-workspace :deep(.el-alert){margin:12px 0}.waf-workspace :deep(.el-tabs__item){padding:0 12px;font-size:13px}.waf-workspace h4{margin:20px 0 10px;color:#263e51}.waf-workspace p{line-height:1.7}.waf-two,.waf-three{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.waf-three{grid-template-columns:repeat(3,minmax(0,1fr))}.waf-metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;padding-top:12px}.waf-metrics article{border:1px solid #e1ebe7;border-radius:8px;padding:17px;background:var(--panel-surface)}.waf-metrics span,.waf-metrics small,.waf-metrics strong{display:block}.waf-metrics strong{font-size:30px;color:#127848;margin:7px 0}.waf-metrics small,.waf-muted{font-size:12px;color:#73869b}.waf-group-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:12px}.waf-group-grid article{display:flex;align-items:center;justify-content:space-between;padding:16px;border:1px solid #e6edf2;border-radius:6px}.waf-group-grid small{display:block;margin-top:6px;color:#73869b}.waf-filter,.waf-editor{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:12px 0}.waf-filter>.el-input,.waf-filter>.el-select{width:220px}.waf-editor>.el-input,.waf-editor>.el-select{width:200px}.waf-site-groups{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;padding:15px}.waf-site-groups .el-form-item{display:block}.waf-site-warning{display:block;color:#b86521;margin-top:5px}.waf-add{margin:12px 0}.waf-code{white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto;background:#152b32;color:#dcefe4;padding:15px;border-radius:7px;font-size:12px}.waf-trend{display:flex;align-items:flex-end;gap:8px;height:125px;overflow:auto;border-bottom:1px solid #e1e9ed;padding-bottom:5px}.waf-trend>div{min-width:42px;display:flex;flex-direction:column;align-items:center;gap:8px}.waf-trend span{width:20px;background:#25b479;border-radius:3px 3px 0 0}.waf-trend small{color:#7e8ca0;font-size:10px}.waf-workspace :deep(.el-input-number){max-width:100%}.waf-workspace :deep(.el-select){width:100%}.waf-filter :deep(.el-select),.waf-editor :deep(.el-select){width:220px}@media(max-width:800px){.waf-two,.waf-three,.waf-group-grid,.waf-site-groups{grid-template-columns:1fr}.waf-metrics{grid-template-columns:repeat(2,1fr)}.waf-toolbar>div{display:flex;flex-wrap:wrap;gap:5px}.waf-toolbar .el-button{margin:0}.waf-heading{gap:15px}}

:global(html.dark .waf-workspace){color:var(--panel-text)}
:global(html.dark .waf-heading h3),:global(html.dark .waf-workspace h4){color:var(--panel-text)}
:global(html.dark .waf-heading p),:global(html.dark .waf-muted),:global(html.dark .waf-metrics small),:global(html.dark .waf-group-grid small){color:var(--panel-muted)}
:global(html.dark .waf-toolbar){background:var(--panel-surface);border-color:var(--panel-border)}
:global(html.dark .waf-toolbar>span){color:#a9d8bf}
:global(html.dark .waf-heading),:global(html.dark .waf-group-grid article),:global(html.dark .waf-trend),:global(html.dark .waf-pending-build){border-color:var(--panel-border)}
:global(html.dark .waf-metrics article){background:var(--panel-surface);border-color:var(--panel-border)}
:global(html.dark .waf-metrics strong){color:#50d58e}
:global(.panel-card > .waf-nginx-workspace) { padding: clamp(12px, 1.4vw, 20px); }
.waf-nginx-workspace .waf-heading {
  padding: 0 0 12px;
  border-color: var(--el-border-color-light);
}
.waf-engine-label { margin: 0; color: var(--el-text-color-primary); font-size: 18px; }
.waf-event-detail {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 10px 16px;
  margin: 0;
}
.waf-event-detail dt { color: var(--el-text-color-secondary); }
.waf-event-detail dd { margin: 0; overflow-wrap: anywhere; }
.waf-primary-navigation, .waf-secondary-navigation {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 3px 5px;
}
.waf-primary-navigation {
  padding: 5px;
  margin-top: 12px;
  border: 1px solid var(--el-border-color-light);
  border-radius: 8px;
  background: var(--el-bg-color);
}
.waf-primary-navigation button, .waf-secondary-navigation button {
  appearance: none;
  min-height: 38px;
  padding: 4px 10px;
  border: 1px solid transparent;
  border-radius: 5px;
  background: transparent;
  color: var(--el-text-color-regular);
  cursor: pointer;
  font: inherit;
  font-weight: 600;
}
.waf-primary-navigation button[aria-pressed="true"] {
  border-color: var(--el-color-primary-light-7);
  background: var(--el-color-primary-light-9);
  color: var(--el-color-primary);
}
.waf-primary-navigation button:not([aria-pressed="true"]):hover,
.waf-secondary-navigation button:not([aria-pressed="true"]):hover {
  background: var(--el-fill-color-light);
}
.waf-secondary-navigation {
  margin-top: 5px;
  margin-bottom: 9px;
  border-bottom: 1px solid var(--el-border-color-light);
}
.waf-secondary-navigation button { border-radius: 5px 5px 0 0; }
.waf-secondary-navigation button[aria-pressed="true"] {
  border-bottom-color: var(--el-color-primary);
  color: var(--el-color-primary);
}
.waf-primary-navigation button:focus-visible, .waf-secondary-navigation button:focus-visible {
  outline: 2px solid var(--el-color-primary);
  outline-offset: -2px;
}
.waf-overview-summary {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.35fr);
  gap: 12px;
  margin-top: 10px;
}
.waf-overview-cards, .waf-overview-analysis { display: grid; gap: 12px; margin: 12px 0; }
.waf-overview-cards { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.waf-overview-cards article { display: grid; gap: 6px; background: var(--store-subtle); }
.waf-overview-cards strong { color: var(--store-accent); font-size: 24px; font-variant-numeric: tabular-nums; }
.waf-overview-analysis { grid-template-columns: minmax(0, 65fr) minmax(0, 35fr); }
.waf-overview-trend header { flex-wrap: wrap; }
.waf-overview-periods { display: flex; flex-wrap: wrap; gap: 5px; }
.waf-overview-periods .el-button { margin: 0; }
.waf-overview-chart, .waf-overview-empty { height: 138px; margin-top: 10px; border-bottom: 1px solid var(--store-border); }
.waf-overview-chart { display: flex; gap: 2px; }
.waf-overview-chart > div { display: flex; flex: 1 1 0; align-items: flex-end; justify-content: center; min-width: 0; }
.waf-overview-chart span { width: 80%; max-width: 32px; background: var(--store-primary); border-radius: 3px 3px 0 0; }
.waf-overview-empty { display: grid; place-items: center; color: var(--store-secondary); }
.waf-overview-axis { display: flex; justify-content: space-between; gap: 8px; margin-top: 5px; color: var(--store-secondary); font-size: 11px; }
.waf-overview-scope { margin: 8px 0 0; }
.waf-overview-top > div + div { margin-top: 14px; }
.waf-overview-top ul { margin: 0; padding: 0; list-style: none; }
.waf-overview-top button { display: grid; width: 100%; grid-template-columns: minmax(0, 1fr) max-content; gap: 4px 8px; padding: 4px; border: 0; border-radius: 4px; background: transparent; color: var(--store-text); font: inherit; text-align: left; }
.waf-overview-top button > span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.waf-overview-top button:not(:disabled) { cursor: pointer; }
.waf-overview-top button:hover:not(:disabled) { background: var(--store-selected); }
.waf-overview-top progress { grid-column: 1 / -1; width: 100%; height: 5px; accent-color: var(--store-primary); }
.waf-dashboard-panel {
  min-width: 0;
  padding: 14px;
  border: 1px solid var(--el-border-color-light);
  border-radius: 8px;
  background: var(--el-bg-color);
}
.waf-dashboard-panel header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-height: 26px;
}
.waf-dashboard-panel h4 { margin: 0 0 8px; }
.waf-dashboard-panel header h4 { margin: 0; }
.waf-overview-metrics .waf-metrics {
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin: 8px 0 0;
}
.waf-overview-metrics .waf-metrics article { padding: 8px 10px; }
.waf-overview-metrics .waf-metrics strong { font-size: 23px; }
.waf-site-state {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 5px;
  background: var(--el-fill-color);
  color: var(--el-text-color-regular);
  font-weight: 600;
}
.waf-site-state.is-active {
  background: var(--el-color-success-light-9);
  color: var(--el-color-success-dark-2);
}
.waf-overview-trend .waf-trend { max-width: 100%; }
.waf-overview-rankings > section {
  min-width: 0;
  padding: 12px;
  border: 1px solid var(--el-border-color-light);
  border-radius: 8px;
}
.waf-overview-rankings h4 { margin: 0 0 9px; }
@container waf (max-width: 650px) {
  .waf-command-bar, .waf-overview-analysis { grid-template-columns: minmax(0, 1fr); }
  .waf-command-metrics button { border: 0; border-top: 1px solid var(--store-border); }
  .waf-overview-cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@container waf (max-width: 410px) {
  .waf-command-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 760px) {
  .waf-overview-summary { grid-template-columns: minmax(0, 1fr); }
  .waf-primary-navigation button, .waf-secondary-navigation button { min-height: 42px; }
}
</style>
