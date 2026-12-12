<script setup lang="ts">
import {inject} from "vue"
const airy=inject("panel.appearance.airy",ref(false))
import { computed, onBeforeUnmount, ref, watch } from "vue";
import AnalyticsTrend from "./AnalyticsTrend.vue";
import AnalyticsRetention from "./AnalyticsRetention.vue";
import AnalyticsHTMLEngine from "./AnalyticsHTMLEngine.vue";
import AnalyticsPerformanceReport from "./AnalyticsPerformanceReport.vue";
import AnalyticsPeriodComparison from "./AnalyticsPeriodComparison.vue";
import AnalyticsHeatmapOverlay from "./AnalyticsHeatmapOverlay.vue";
import AnalyticsSessionActivity from "./AnalyticsSessionActivity.vue";
import AnalyticsVisualReplay from "./AnalyticsVisualReplay.vue";
import AnalyticsReplaySettings from "./AnalyticsReplaySettings.vue";
import AnalyticsCampaignAttribution from "./AnalyticsCampaignAttribution.vue";
import AnalyticsCollectionExclusions from "./AnalyticsCollectionExclusions.vue";
import AnalyticsAdvertising from "./AnalyticsAdvertising.vue";
import AnalyticsSavedFunnels from "./AnalyticsSavedFunnels.vue";
import AnalyticsDashboard from "./AnalyticsDashboard.vue";
import type { CampaignAttribution } from "./AnalyticsCampaignAttribution.vue";
import type {AnalyticsPerformancePages} from "./analyticsPerformance";
import { analyticsCollectorEnabled } from "./analyticsHTMLState";
import { randomId } from "./randomId";
import { formatPanelDateTime } from "./panelTime";
import { csvRecords } from "./csvRecords";
import { browserAnalyticsQuery, browserAnalyticsQueryParams, browserAnalyticsReportMatches, browserAnalyticsQueryFence } from "./browserAnalyticsQuery";
import type { BrowserAnalyticsQueryTicket } from "./browserAnalyticsQuery";
type API = <T>(path:string,method?:string,body?:unknown,idempotencyKey?:string)=>Promise<T>;
interface Settings {site_id:string;key:string;enabled:boolean;clicks:boolean;retention_days:number;revision:number;proxy_endpoint?:string;auto_inject_html?:boolean;geography?:boolean;client_address_mode?:string}
interface Dimension {name:string;count:number}
interface Session {id:string;visitor:string;entry:string;exit:string;source:string;first:number;last:number;pages:number;duration:number;journey:string[];page_order_source?:string;page_order_uncertain?:boolean;browser?:string;device?:string;operating_system?:string;screen_size?:string;visitor_type?:string;entry_title?:string;country_code?:string}
interface Funnel {source:string;from:string;to:string;ordering_uncertain_sessions?:number;window_minutes:number;sampled_pageviews:number;unique_pageviews:number;partial:boolean;completed_sessions:number;duration_seconds:Record<string,number>;steps:{path:string;sessions:number;overall_rate:number;previous_rate:number;drop_off:number}[];limitations:string[]}
interface HeatPoint {path:string;x:number;y:number;count:number}
const heatViewports = [
  {value:"narrow",label:"窄屏（小于 768 px）"},
  {value:"medium",label:"中屏（768–1199 px）"},
  {value:"wide",label:"宽屏（1200 px 起）"},
  {value:"unknown",label:"未知屏宽"},
] as const;
type HeatViewport = (typeof heatViewports)[number]["value"];
interface PageSummary {
  path: string; title?: string; pv: number; uv: number; entries: number; exits: number;
  avg_engagement_seconds?: number; entry_bounce_rate?: number; engagement_navigation_count: number;
}
interface TrafficSource { name: string; channel: string; pv: number; uv?: number; avg_engagement_seconds?: number }
interface Report {
  source_breakdown?: TrafficSource[];
  source_channels?: Dimension[];
  operating_systems?: Dimension[];
  screen_sizes?: Dimension[];
  page_breakdown?: PageSummary[];
  new_visitors?: number; trend_granularity?: "hour" | "day";
  trend?: {at: string; pv: number; uv: number; addresses: number; new_visitors: number}[];
  source:string;from:string;to:string;partial:boolean;sampled_events:number;ordering_uncertain_sessions?:number;
  overview:{pv:number;uv:number;sessions:number;active_visitors:number;clicks:number;bounce_rate:number;avg_engagement_seconds:number;unique_network_peers:number};
  pages:Dimension[];sources:Dimension[];browsers:Dimension[];devices:Dimension[];entry_pages:Dimension[];exit_pages:Dimension[];hours:Dimension[];campaigns:Dimension[];
  campaign_attribution?:CampaignAttribution;
  sessions:Session[];heatmap:HeatPoint[];heatmap_layouts?:{points:(HeatPoint & {viewport:HeatViewport})[];partial:boolean};
  performance:Record<string,{samples:number;p75?:number}>;performance_pages?:AnalyticsPerformancePages;limitations:string[];
  client_addresses?:{unique_addresses:number;known_pageviews:number;unknown_pageviews:number;legacy_pageviews:number;sources:Dimension[]};
  geography?:{countries:Dimension[];statuses:Dimension[];data_releases:Dimension[];partial:boolean;attribution?:string;attribution_url?:string;license_url?:string};
}
const props=defineProps<{api:API;installed:boolean;installedVersion?:string;sites:{id:string;name:string;domain:string}[]}>();
const selected=ref(""),tab=ref("sites"),busy=ref(false),error=ref(""),saved=ref("");
const settings=ref<Settings>(),reportValue=ref<Report>();
interface SiteInventoryRow { id: string; name: string; domain: string; mode: string; pv_24h?: number; uv_24h?: number; latest_pageview_at?: number }
const inventory = ref<SiteInventoryRow[]>([]);
const inventoryLoading = ref(false);
const inventoryError = ref("");
const inventoryFilter = ref("");
const modes: Record<string, string> = {
  off: "未开启", manual: "手动接入", automatic: "自动接入", inconsistent: "需核对", unknown: "未知",
};
function perVisitor(pv?:number,uv?:number){return pv!=null&&uv!=null&&uv>0?(pv/uv).toFixed(2):'—'}
const inventoryMode=ref('')
const collectionGroups=computed(()=>Object.entries(modes).map(([id,label])=>({id,label,count:inventory.value.filter(v=>v.mode===id).length})))
const filteredInventory = computed(() => {
  const term = inventoryFilter.value.trim().toLocaleLowerCase();
  return inventory.value.filter(row=>(!airy.value||!inventoryMode.value||row.mode===inventoryMode.value)&&(!term||(row.name+' '+row.domain).toLocaleLowerCase().includes(term)));
});
let inventoryRequest = 0;
async function loadInventory() {
  const current = ++inventoryRequest;
  inventoryLoading.value = true;
  inventoryError.value = "";
  try {
    const result = await props.api<{ sites: SiteInventoryRow[] }>("/analytics/sites");
    if (current === inventoryRequest) inventory.value = result.sites;
  } catch (cause) {
    if (current === inventoryRequest) {
      inventory.value = [];
      inventoryError.value = (cause as Error).message;
    }
  } finally {
    if (current === inventoryRequest) inventoryLoading.value = false;
  }
}
function openSite(row: SiteInventoryRow, destination: "overview" | "settings") {
  if (!props.sites.some(site => site.id === row.id)) return;
  selected.value = row.id;
  tab.value = destination;
}
function chooseAnalyticsSite(id: string) {
  selected.value = id;
  tab.value = id ? "overview" : "sites";
}
const latestPageview = computed(() => inventory.value.find(row => row.id === selected.value)?.latest_pageview_at);
const probe = computed(() => {
  if (!settings.value?.enabled) return {label: settings.value ? "未接入探针" : "探针状态待核对", state: "unknown"};
  if (!latestPageview.value) return {label: "尚未收到浏览上报", state: "update"};
  if (Date.now() / 1000 - latestPageview.value > 300) return {label: "近 5 分钟无浏览上报", state: "update"};
  return {label: "JS 上报正常", state: "running"};
});
const visitSearch = ref("");
const visitPath = ref("");
const countryFilter = ref("");
const deviceFilter = ref("");
const browserFilter = ref("");
const systemFilter = ref("");
const visitorTypeFilter = ref("");
const visitDetail = ref<Session>();
const pageView = ref<"pages" | "entry_pages" | "exit_pages">("pages");
const sourceViews = [
  ["sources", "来源域名"], ["devices", "设备类型"], ["browsers", "浏览器"], ["operating_systems", "操作系统"],
  ["screen_sizes", "屏幕尺寸"], ["campaigns", "推广活动"],
] as const;
const sourceView = ref<(typeof sourceViews)[number][0]>("sources");
const customDates = ref(false);
const selectedPeriod = ref<number>();
const codeStyle = ref<"script" | "module">("script");
const copied = ref(false);
const trackerDialog = ref(false);
const exclusionScope = ref<"site" | "global">("site");
const exclusionSite = computed(() => exclusionScope.value === "site" ? selected.value : "");
watch(selected, () => { visitDetail.value = undefined; resetVisitFilters(); copied.value = false; trackerDialog.value = false; });
function resetVisitFilters() {
  visitSearch.value = visitPath.value = countryFilter.value = deviceFilter.value = browserFilter.value = systemFilter.value = visitorTypeFilter.value = "";
}
const visitDevices = computed(() => [...new Set(report.value?.sessions.map(row => row.device).filter(Boolean))].sort());
const visitBrowsers = computed(() => [...new Set(report.value?.sessions.map(row => row.browser).filter(Boolean))].sort());
const visitSystems = computed(() => [...new Set(report.value?.sessions.map(row => row.operating_system || "Unknown"))].sort());
const visitCountries = computed(() => [...new Set(report.value?.sessions.flatMap(row => row.country_code ? [row.country_code] : []))].sort());
const visits = computed(() => {
  const term = visitSearch.value.toLocaleLowerCase().trim();
  return (report.value?.sessions || []).filter(row =>
    (!visitPath.value || row.journey.includes(visitPath.value) || row.entry === visitPath.value || row.exit === visitPath.value) &&
    (!countryFilter.value || row.country_code === countryFilter.value) &&
    (!deviceFilter.value || row.device === deviceFilter.value) &&
    (!browserFilter.value || row.browser === browserFilter.value) &&
    (!systemFilter.value || (row.operating_system || "Unknown") === systemFilter.value) &&
    (!visitorTypeFilter.value || row.visitor_type === visitorTypeFilter.value) &&
    (!term || [row.visitor, row.id, row.entry, row.exit, row.entry_title || "", row.source, ...row.journey]
      .some(field => field.toLocaleLowerCase().includes(term))));
});
function viewPage(path: string) {
  resetVisitFilters();
  visitPath.value = path;
  tab.value = "sessions";
}
async function copyAnalyticsCode() {
  if (!settings.value?.key) return;
  try { await navigator.clipboard.writeText(snippet.value); copied.value = true; }
  catch { error.value = "无法读取剪贴板，请选中代码后手动复制。"; }
}
function terminalLabel(value?: string) { return !value || value === "Unknown" ? "未知" : value; }
function dimensionLabel(key: string, value: string) {
  return key === "operating_systems" || key === "screen_sizes" ? terminalLabel(value) : value === "Direct" ? "直接访问" : value;
}
function exportVisits() {
  const current = report.value;
  if (!current) return;
  const data = csvRecords(["时间", "访客", "会话", "入口", "离开", "来源", "前台停留（秒）", "浏览器", "设备", "操作系统", "屏幕尺寸（CSS 像素）", "页面标题", "国家或地区"], visits.value.map(row => [
    new Date(row.first * 1000).toISOString(), row.visitor, row.id, row.entry, row.exit, row.source, String(row.duration), row.browser || "", row.device || "", terminalLabel(row.operating_system), terminalLabel(row.screen_size), row.entry_title || "", row.country_code ? regionName(row.country_code) : "",
  ]));
  const url = URL.createObjectURL(new Blob([data], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url; link.download = "website-analytics-visits.csv"; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const htmlEngineReady=ref(false);
const htmlSupported=computed(()=>props.installed && ["2.3.0","2.3.1","2.3.2","2.4.0","2.4.1","2.4.2","2.4.3","2.4.4","2.4.5","2.4.6","2.4.7","2.4.8","2.4.9","2.4.10","2.4.11"].includes(props.installedVersion||""));
const rangeStart=ref<Date|null>(),rangeEnd=ref<Date|null>(),heatPath=ref(""),heatPage=ref(1),heatViewport=ref<HeatViewport>();
function applyDateRange(days: number) {
  customDates.value = false;
  selectedPeriod.value = days;
  const now = new Date();
  const startOfToday = new Date(now);
  startOfToday.setHours(0, 0, 0, 0);
  const start = new Date(startOfToday);
  start.setDate(start.getDate() - (days === 0 ? 1 : days - 1));
  rangeStart.value = start;
  rangeEnd.value = days === 0 ? startOfToday : now;
  void refreshScope();
}
const query=computed(()=>browserAnalyticsQuery(selected.value,rangeStart.value,rangeEnd.value));
interface FleetRow { site_id: string; pv: number; uv: number }
interface FleetSummary {
  from: string; to: string; granularity: "hour" | "day";
  pv: number; uv: number; sites: FleetRow[]; trend: { at: string; pv: number; uv: number }[];
}
const fleetQuery = computed(() => browserAnalyticsQuery("", rangeStart.value, rangeEnd.value, true));
const fleetFence = browserAnalyticsQueryFence();
const fleet = ref<FleetSummary>();
const fleetLoading = ref(false);
const fleetError = ref("");
watch([selected, () => fleetQuery.value.key], () => {
  fleetFence.invalidate();
  fleet.value = undefined;
  fleetLoading.value = false;
  fleetError.value = "";
}, { flush: "sync" });
const trafficBySite = computed(() => new Map(fleet.value?.sites.map(row => [row.site_id, row])));
const rangeInventory = computed(() => filteredInventory.value.map(row => {
  const traffic = trafficBySite.value.get(row.id);
  return { ...row, range_pv: traffic?.pv, range_uv: traffic?.uv };
}));
async function loadFleet() {
  const query = fleetQuery.value;
  if (selected.value || query.problem) return;
  const ticket = fleetFence.capture(query.key);
  fleet.value = undefined;
  fleetLoading.value = true;
  fleetError.value = "";
  try {
    const reply = await props.api<FleetSummary>(`/analytics/sites/summary?${browserAnalyticsQueryParams(query)}`);
    if (!fleetFence.current(ticket, fleetQuery.value.key)) return;
    if (!browserAnalyticsReportMatches(query, reply)) throw new Error("返回的全站统计时间范围与查询不一致。");
    fleet.value = reply;
  } catch (cause) {
    if (fleetFence.current(ticket, fleetQuery.value.key)) fleetError.value = (cause as Error).message;
  } finally {
    if (fleetFence.current(ticket, fleetQuery.value.key)) fleetLoading.value = false;
  }
}
function exportFleetCSV() {
  const snapshot = fleet.value;
  if (!snapshot || fleetLoading.value) return;
  const rows = snapshot.sites.map(row => [snapshot.from, snapshot.to, "网站", row.site_id, String(row.pv), String(row.uv)]);
  rows.push(...snapshot.trend.map(point => [snapshot.from, snapshot.to, "UTC 趋势", point.at, String(point.pv), String(point.uv)]));
  const csv = csvRecords(["开始（UTC）", "结束（UTC）", "维度", "网站 ID 或时间", "PV", "各站 UV 合计"], rows);
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url; link.download = "website-analytics-all-sites.csv"; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function refreshScope() {
  return selected.value ? refresh() : loadFleet();
}
watch([tab, selected], ([destination, id]) => {
  if (destination !== "sites") return;
  void loadInventory();
  if (!id) void loadFleet();
}, { immediate: true });
onBeforeUnmount(() => fleetFence.invalidate());
const reportFence=browserAnalyticsQueryFence(),reportTicket=ref<BrowserAnalyticsQueryTicket>();
const report=computed(()=>reportTicket.value && reportFence.current(reportTicket.value,query.value.key) && !query.value.problem ? reportValue.value : undefined);
const funnelSteps=ref("/\n/checkout\n/success"),funnelWindow=ref(30),funnelBusy=ref(false),funnelError=ref(""),funnelValue=ref<Funnel>(),funnelKey=ref("");
const funnelQueryKey=computed(()=>JSON.stringify([query.value.key,funnelSteps.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean),funnelWindow.value]));
const funnel=computed(()=>funnelKey.value===funnelQueryKey.value && !query.value.problem ? funnelValue.value : undefined);
let funnelSequence=0;
let sequence=0;
let disposed=false;
const site=computed(()=>props.sites.find(s=>s.id===selected.value));
const dashboardSupported = computed(() => props.installed && props.installedVersion === "2.4.11");
const savedFunnelsSupported = computed(() => dashboardSupported.value || (props.installed && props.installedVersion === "2.4.10"));
const advertisingSupported = computed(() => savedFunnelsSupported.value || (props.installed && props.installedVersion === "2.4.9"));
const exclusionsSupported = computed(() => props.installed && (props.installedVersion === "2.4.8" || advertisingSupported.value));
const campaignSupported = computed(() => props.installedVersion === "2.4.7" || exclusionsSupported.value);
const activitySupported = computed(() => props.installedVersion === "2.4.6" || campaignSupported.value);
const geographySupported = computed(() => props.installedVersion === "2.4.5" || activitySupported.value);
const geographyStatus: Record<string, string> = {
  located: "已定位", non_public: "非公网地址", unverified: "地址未核实", unavailable: "地理库暂不可用",
  not_found: "地理库无匹配", not_collected: "未采集地理分布",
};
const regionNames = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames(["zh-CN"], {type: "region"}) : undefined;
function regionName(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return code;
  if (code === "TW") return "中国台湾";
  if (code === "HK") return "中国香港";
  if (code === "MO") return "中国澳门";
  return regionNames?.of(code) || code;
}
const layoutHeat = computed(() => (props.installedVersion === "2.4.4" || geographySupported.value) ? report.value?.heatmap_layouts : undefined);
const heatPaths=computed(()=>[...new Set((layoutHeat.value?.points ?? report.value?.heatmap ?? []).map(p=>p.path))]);
const viewportOptions=computed(()=>heatViewports.filter(option=>layoutHeat.value?.points.some(
  point=>point.path===heatPath.value && point.viewport===option.value,
)));
const heat=computed(()=>{
  const rows = layoutHeat.value
    ? layoutHeat.value.points.filter(p=>p.path===heatPath.value && p.viewport===heatViewport.value)
    : report.value?.heatmap.filter(p=>p.path===heatPath.value) ?? [];
  return rows.sort((a,b)=>b.count-a.count||a.x-b.x||a.y-b.y);
});
watch(heatPaths,paths=>{
  if(!paths.includes(heatPath.value)) heatPath.value=paths[0] ?? "";
});
watch(viewportOptions,options=>{
  if(!options.some(option=>option.value===heatViewport.value)) heatViewport.value=options[0]?.value;
});
const heatClicks=computed(()=>heat.value.reduce((total,p)=>total+p.count,0));
const heatRows=computed(()=>heat.value.slice((heatPage.value-1)*20,heatPage.value*20));
watch([heatPath,heatViewport,report],()=>{heatPage.value=1;},{flush:"sync"});
const snippet = computed(() => {
  const config = settings.value;
  if (!config?.key) return "先保存采集配置，再生成代码。";
  const parameters = new URLSearchParams({site: config.site_id, key: config.key});
  const endpoint = "/__yunzhan/analytics/tracker.js?" + parameters.toString();
  if (codeStyle.value === "module") return [
    "const tracker = document.createElement('script');",
    "tracker.src = " + JSON.stringify(endpoint) + ";",
    "tracker.async = true;",
    "document.head.appendChild(tracker);",
  ].join("\n");
  return '<script async src="' + endpoint.replaceAll("&", "&amp;") + '"><\/script>';
});
async function load(){
  const current=++sequence,selection=query.value,id=selected.value;
  reportTicket.value=undefined;reportValue.value=undefined;settings.value=undefined;saved.value="";error.value="";
  if(!id){busy.value=false;return;}
  busy.value=true;
  const ticket=selection.problem ? undefined : reportFence.capture(selection.key);
  try {
    const [configResult, reportResult] = await Promise.allSettled([
      props.api<Settings>(`/analytics/sites/${id}/config`),
      ticket ? props.api<Report>(reportURL(selection)) : Promise.resolve(undefined),
    ]);
    if (disposed || current !== sequence) return;
    if (configResult.status === "fulfilled" && configResult.value.site_id === id) {
      settings.value = configResult.value;
    } else {
      error.value = configResult.status === "rejected"
        ? (configResult.reason as Error).message
        : "采集设置与所选网站不一致。";
    }
    if (ticket && reportFence.current(ticket, query.value.key)) {
      if (reportResult.status === "rejected") {
        if (!error.value) error.value = (reportResult.reason as Error).message;
      } else if (reportResult.value && browserAnalyticsReportMatches(selection, reportResult.value)) {
        reportValue.value = reportResult.value;
        reportTicket.value = ticket;
        heatPath.value = reportResult.value.heatmap[0]?.path || "";
      } else if (!error.value) {
        error.value = "统计返回的时间范围与查询不一致，未显示或导出。";
      }
    }
  }
  catch(e){if(!disposed&&current===sequence&&(!ticket||reportFence.current(ticket,query.value.key)))error.value=(e as Error).message;}
  finally{if(current===sequence)busy.value=false;}
}
function reportURL(selection=query.value){return `/analytics/sites/${selection.site}/report?${browserAnalyticsQueryParams(selection)}`;}
async function refresh(){
  if(!selected.value||busy.value||query.value.problem)return;
  const current=sequence,selection=query.value,ticket=reportFence.capture(selection.key);
  reportTicket.value=undefined;reportValue.value=undefined;busy.value=true;error.value="";
  try{
    const out=await props.api<Report>(reportURL(selection));
    if(disposed||current!==sequence||!reportFence.current(ticket,query.value.key))return;
    if(!browserAnalyticsReportMatches(selection,out))throw new Error("统计返回的时间范围与查询不一致，未显示或导出。");
    reportValue.value=out;reportTicket.value=ticket;
    if(!out.heatmap.some(p=>p.path===heatPath.value))heatPath.value=out.heatmap[0]?.path||"";
  }catch(e){if(!disposed&&current===sequence&&reportFence.current(ticket,query.value.key))error.value=(e as Error).message;}
  finally{if(current===sequence)busy.value=false;}
}
function setEnabled(value: string | number | boolean) {
  if (settings.value) void save(analyticsCollectorEnabled(settings.value, value === true));
}
function setAutoInject(value: string | number | boolean) {
  if (settings.value) void save({ ...settings.value, auto_inject_html: value === true });
}
async function save(next = settings.value) {
  const id=selected.value,current=sequence;
  if (!next || next.site_id !== id || busy.value || !props.installed) return;
  busy.value=true;error.value="";saved.value="";
  try{
    const payload=analyticsCollectorEnabled(next,next.enabled);
    if (geographySupported.value && !payload.enabled) payload.geography = false;
    if (!geographySupported.value) delete payload.geography;
    const queued=await props.api<{job_id:string}>(`/analytics/sites/${id}/config`,"POST",payload,randomId());
    let completed=false;
    for(let attempt=0;attempt<120;attempt++){
      if(disposed||current!==sequence)return;
      const job=await props.api<{state:string;error?:string}>(`/jobs/${queued.job_id}`);
      if(job.state==="succeeded"){completed=true;break;}
      if(["failed","needs_attention"].includes(job.state))throw new Error(job.error||"配置应用失败；请在任务列表核对回滚结果。");
      await new Promise(resolve=>setTimeout(resolve,500));
    }
    if(!completed)throw new Error("配置任务仍在执行，请到任务列表核对；此处不会提前报告成功。");
    const applied=await props.api<Settings>(`/analytics/sites/${id}/config`);
    if(disposed||current!==sequence)return;
    if(applied.site_id!==id || applied.enabled!==payload.enabled || !!applied.auto_inject_html!==!!payload.auto_inject_html || (payload.geography !== undefined && applied.geography !== payload.geography))throw new Error("任务完成后的采集设置与提交值不匹配，请核对配置。");
    settings.value=applied;
    saved.value=applied.enabled ? applied.auto_inject_html ? "已启用：采集代理与 HTML 自动接入已写入对应网站，Nginx 校验和应用成功。" : "采集代理已启用，HTML 自动接入关闭。请使用网站模板中的手动采集标签。" : "已停用：对应网站的采集代理和 HTML 自动接入均已移除，Nginx 校验和应用成功；历史报告保留。";
  } catch (cause) {
    if (disposed || current !== sequence) return;
    error.value = (cause as Error).message;
    settings.value = undefined;
    try {
      const actual = await props.api<Settings>(`/analytics/sites/${id}/config`);
      if (!disposed && current === sequence && actual.site_id === id) settings.value = actual;
    } catch {
      // No controls can present an unverified state or start a second write.
    }
  }
  finally{if(current===sequence)busy.value=false;}
}
function exportJSON(){if(!report.value || busy.value)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report.value,null,2)],{type:"application/json"}));const link=document.createElement("a");link.href=url;link.download=`website-analytics-${selected.value}.json`;link.click();window.setTimeout(()=>URL.revokeObjectURL(url),1000);}

function exportReportCSV() {
  const snapshot = report.value, id = selected.value;
  if (!snapshot || busy.value) return;
  const utc = (value: string) => new Date(value).toISOString().replace(/\.000Z$/, "Z");
  const from = utc(snapshot.from), to = utc(snapshot.to);
  const scope = [id, from, to, snapshot.partial ? "是" : "否"];
  const rows = metrics.value.map(metric => [...scope, "概览", metric.label, String(metric.value)]);
  rows.push(
    [...scope, "概览", "平均前台停留（秒）", snapshot.overview.avg_engagement_seconds.toFixed(1)],
    [...scope, "概览", "跳出率（%）", snapshot.overview.bounce_rate.toFixed(1)],
    [...scope, "概览", "实际采样事件", String(snapshot.sampled_events)],
  );
  for (const hour of [...snapshot.hours].sort((a, b) => a.name.localeCompare(b.name))) {
    rows.push([...scope, "UTC 小时趋势", hour.name, String(hour.count)]);
  }
  for (const [key, label] of [...pageViews, ...sourceViews]) {
    for (const row of snapshot[key] || []) {
      rows.push([...scope, label, dimensionLabel(key, row.name), String(row.count)]);
    }
  }
  const csv = csvRecords(["网站 ID", "开始（UTC）", "结束（UTC）", "部分结果", "统计维度", "项目", "统计值"], rows);
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `website-analytics-${id}-${to.slice(0, 10)}.csv`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function computeFunnel(){
  if(!selected.value || funnelBusy.value || query.value.problem)return;
  const steps=funnelSteps.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
  if(steps.length<2 || steps.length>8){funnelError.value="请输入 2–8 个页面路径，每行一步。";return;}
  const current=++funnelSequence,selection=query.value,key=funnelQueryKey.value,q=browserAnalyticsQueryParams(selection);for(const step of steps)q.append("step",step);
  const windowMinutes=funnelWindow.value;q.set("window_minutes",String(windowMinutes));
  const id=selected.value;funnelBusy.value=true;funnelError.value="";funnelValue.value=undefined;funnelKey.value="";
  try{
    const out=await props.api<Funnel>(`/analytics/sites/${id}/funnel?${q}`);
    if(disposed||current!==funnelSequence||key!==funnelQueryKey.value)return;
    if(!browserAnalyticsReportMatches(selection,out)||out.window_minutes!==windowMinutes||!Array.isArray(out.steps)||out.steps.length!==steps.length||out.steps.some((s,i)=>s.path!==steps[i]))throw new Error("漏斗返回的时间、页面或时限与查询不一致，未显示或导出。");
    funnelValue.value=out;funnelKey.value=key;
  }
  catch(e){if(!disposed&&current===funnelSequence&&key===funnelQueryKey.value)funnelError.value=(e as Error).message;}
  finally{if(current===funnelSequence)funnelBusy.value=false;}
}
function exportFunnel(){if(!funnel.value)return;const url=URL.createObjectURL(new Blob([JSON.stringify(funnel.value,null,2)],{type:"application/json"}));const link=document.createElement("a");link.href=url;link.download=`website-funnel-${selected.value}.json`;link.click();URL.revokeObjectURL(url);}
watch(()=>query.value.key,()=>{reportFence.invalidate();reportTicket.value=undefined;reportValue.value=undefined;error.value="";},{flush:"sync"});
watch([selected,rangeStart,rangeEnd,funnelSteps,funnelWindow],()=>{++funnelSequence;funnelValue.value=undefined;funnelKey.value="";funnelError.value="";funnelBusy.value=false;},{deep:true,flush:"sync"});
watch(selected,()=>void load());
watch([()=>props.installed,htmlSupported],()=>{if(!props.installed||!htmlSupported.value)htmlEngineReady.value=false;});
onBeforeUnmount(()=>{disposed=true;++sequence;++funnelSequence;++inventoryRequest;reportFence.invalidate();});
interface ComparisonSummary {
  current: {pv: number; uv: number};
  previous: {pv: number; uv: number};
  within_retention: boolean;
}
const comparison = ref<ComparisonSummary>();
watch(report, () => { comparison.value = undefined; }, { flush: "sync" });
const growthFormat = new Intl.NumberFormat("zh-CN", {
  style: "percent", maximumFractionDigits: 1, signDisplay: "exceptZero",
});
function metricGrowth(key: "pv" | "uv") {
  const data = comparison.value;
  const current = report.value;
  if (!current || current.partial || !data?.within_retention || !data.previous[key] || current.overview[key] !== data.current[key]) return undefined;
  return (data.current[key] - data.previous[key]) / data.previous[key];
}
const metrics = computed(() => {
  const current = report.value;
  if (!current) return [];
  const summary = current.overview;
  return [
    {label: "浏览量 PV", value: summary.pv, growth: metricGrowth("pv"), hint: "已接收到的页面浏览事件"},
    {label: "独立访客 UV", value: summary.uv, growth: metricGrowth("uv"), hint: "按本站浏览器伪匿名标识去重"},
    {label: "IP 数", value: current.client_addresses?.unique_addresses ?? "—", hint: "可核对的站点隔离匿名地址摘要"},
    {label: "新访客", value: current.new_visitors ?? "—", detail: current.new_visitors !== undefined && summary.uv ? growthFormat.format(current.new_visitors / summary.uv).replace(/^\+/, "") + " 占比" : undefined, hint: "保留期记录中首次出现的访客"},
    {label: "平均访问时长", value: summary.avg_engagement_seconds.toFixed(1) + " 秒", hint: "会话的平均前台停留"},
    {label: "跳出率", value: summary.bounce_rate.toFixed(1) + "%", hint: "单页且前台停留不足 10 秒的会话占比"},
  ];
});
const pageViews = [["pages", "全部受访页面"], ["entry_pages", "入口页"], ["exit_pages", "退出页"]] as const;
const sourceLabels: Record<string, string> = {direct: "直接访问", internal: "站内跳转", search: "搜索引擎", external: "外部链接"};
const trafficSources = computed<TrafficSource[]>(() => report.value?.source_breakdown ??
  (report.value?.sources ?? []).map(row => ({ name: row.name, channel: "", pv: row.count })));
const pageRows = computed(() => {
  const value = report.value;
  if (!value) return [];
  if (!value.page_breakdown) return (value[pageView.value] || []).map(row => ({
    path: row.name, count: row.count, title: undefined, uv: undefined, avg_engagement_seconds: undefined, entry_bounce_rate: undefined,
  }));
  const selected = pageView.value;
  return value.page_breakdown.map(row => ({ ...row, count: selected === "pages" ? row.pv : selected === "entry_pages" ? row.entries : row.exits }))
    .filter(row => row.count > 0).sort((a, b) => b.count - a.count || a.path.localeCompare(b.path)).slice(0, 100);
});

</script>
<template>
  <section class="analytics-workspace software-module" data-testid="analytics-workspace" v-loading="busy">
    <div class="analytics-toolbar analytics-main-toolbar">
      <el-select :model-value="selected" filterable :disabled="busy" aria-label="统计网站" @update:model-value="chooseAnalyticsSite">
        <el-option value="" label="全部站点" />
        <el-option v-for="s in sites" :key="s.id" :value="s.id" :label="`${s.name} · ${s.domain}`" />
      </el-select>
      <el-button-group v-if="selected || tab === 'sites'" aria-label="快捷统计日期">
        <el-button v-for="[days, text] in [[1, '今日'], [0, '昨日'], [7, '近 7 天'], [30, '近 30 天']] as const" :key="days"
          :disabled="busy" :type="selectedPeriod === days && !customDates ? 'primary' : 'default'" @click="applyDateRange(days)">{{ text }}</el-button>
        <el-button :disabled="busy" :type="customDates ? 'primary' : 'default'" @click="customDates = !customDates">自定义日期</el-button>
      </el-button-group>
      <el-button :disabled="busy || (selected ? !!query.problem : !!fleetQuery.problem)" @click="refreshScope(); loadInventory()">刷新</el-button>
      <span v-if="selected" class="software-state" :class="`is-${probe.state}`">{{ probe.label }}</span>
      <el-button v-if="selected" :disabled="busy || !settings" @click="trackerDialog = true">统计代码与探针配置</el-button>
    </div>
    <div v-if="(selected || tab === 'sites') && customDates" class="analytics-toolbar analytics-custom-dates">
      <div class="analytics-date-field"><label for="analytics-report-from">开始时间</label><el-date-picker id="analytics-report-from" v-model="rangeStart" type="datetime" :disabled="busy" aria-label="统计开始时间" /></div>
      <div class="analytics-date-field"><label for="analytics-report-to">结束时间</label><el-date-picker id="analytics-report-to" v-model="rangeEnd" type="datetime" :disabled="busy" aria-label="统计结束时间" /></div>
      <el-button type="primary" :disabled="busy || (selected ? !!query.problem : !!fleetQuery.problem)" @click="refreshScope">应用日期</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="selected && query.problem" :title="query.problem" type="error" :closable="false" />
    <p v-if="selected && !report && !busy && !query.problem" class="analytics-query-status" role="status">请刷新统计，获取当前时间范围的报告。</p>
    <p v-if="report" class="analytics-query-status" role="status">已查询范围（UTC）：{{report.from}} → {{report.to}}</p>
    <el-alert v-if="saved" :title="saved" type="success" :closable="false" />
    <el-alert v-if="report?.partial" title="报告达到 20000 条事件或 8 MiB 原始数据上限，仅包含部分结果；请缩短时间范围。" type="warning" :closable="false" />
    <el-tabs v-model="tab" class="analytics-tabs">
      <el-tab-pane label="网站列表" name="sites" lazy>
        <section v-if="!selected" class="analytics-fleet" aria-label="全部站点汇总" v-loading="fleetLoading">
          <el-alert v-if="fleetError || fleetQuery.problem" :title="fleetError || fleetQuery.problem" type="error" :closable="false" />
          <template v-if="fleet">
            <div class="analytics-metrics">
              <article><span>浏览量 PV</span><strong>{{ fleet.pv.toLocaleString() }}</strong></article>
              <article><span>各站 UV 合计</span><strong>{{ fleet.uv.toLocaleString() }}</strong></article>
              <article><span>统计站点</span><strong>{{ fleet.sites.length }}</strong></article>
            </div>
            <p class="analytics-query-status">已查询范围（UTC）：{{ fleet.from }} → {{ fleet.to }}。访客按各站分别去重。</p>
            <AnalyticsTrend :points="fleet.trend" :granularity="fleet.granularity" :from="fleet.from" :to="fleet.to" traffic-only />
          </template>
          <p v-else-if="!fleetError && !fleetQuery.problem && !fleetLoading" class="analytics-query-status">应用所选日期后查看全部站点汇总。</p>
        </section>
        <div v-if="airy&&!inventoryError" class="runtime-list protection-links" aria-label="按采集状态筛选">
          <button v-for="item in collectionGroups" :key="item.id" :aria-pressed="inventoryMode===item.id" @click="inventoryMode=inventoryMode===item.id?'':item.id"><span>{{item.label}}</span><strong>{{item.count}}</strong></button>
          </div>
          <div class="analytics-site-list-actions">
          <el-input v-model="inventoryFilter" clearable placeholder="搜索网站名称或域名" aria-label="搜索统计网站" />
          <el-button :loading="inventoryLoading" @click="loadInventory">刷新网站列表</el-button>
          <el-button v-if="!selected" :disabled="!fleet || fleetLoading" @click="exportFleetCSV">导出全站统计 CSV</el-button>
        </div>
        <el-alert v-if="inventoryError" :title="inventoryError" type="error" :closable="false" />
        <el-table v-else v-loading="inventoryLoading" :data="rangeInventory" row-key="id" max-height="500" empty-text="没有匹配的网站">
          <el-table-column label="网站" min-width="180">
            <template #default="{row}"><strong>{{ row.name }}</strong><small class="analytics-site-domain">{{ row.domain }}</small></template>
          </el-table-column>
          <el-table-column v-if="airy" label="人均浏览" min-width="108">
            <template #default="{row}">{{ perVisitor(selected?row.pv_24h:row.range_pv,selected?row.uv_24h:row.range_uv) }}</template>
          </el-table-column>
          <el-table-column v-if="selected" key="pv24" prop="pv_24h" label="近 24 小时 PV" min-width="122" sortable>
            <template #default="{row}">{{ row.pv_24h ?? '—' }}</template>
          </el-table-column>
          <el-table-column v-else key="pvRange" prop="range_pv" label="所选时段 PV" min-width="122" sortable>
            <template #default="{row}">{{ row.range_pv ?? '—' }}</template>
          </el-table-column>
          <el-table-column v-if="selected" key="uv24" prop="uv_24h" label="近 24 小时 UV" min-width="122" sortable>
            <template #default="{row}">{{ row.uv_24h ?? '—' }}</template>
          </el-table-column>
          <el-table-column v-else key="uvRange" prop="range_uv" label="所选时段 UV" min-width="122" sortable>
            <template #default="{row}">{{ row.range_uv ?? '—' }}</template>
          </el-table-column>
          <el-table-column label="最近一次浏览" min-width="148">
            <template #default="{row}">{{ row.latest_pageview_at ? formatPanelDateTime(row.latest_pageview_at * 1000) : row.pv_24h === 0 ? '近 24 小时无记录' : '—' }}</template>
          </el-table-column>
          <el-table-column label="采集状态" min-width="105">
            <template #default="{row}"><span class="analytics-mode" :class="['automatic', 'manual'].includes(row.mode) ? 'is-enabled' : row.mode === 'off' ? '' : 'is-uncertain'">{{ modes[row.mode] || '未知' }}</span></template>
          </el-table-column>
          <el-table-column label="操作" min-width="165">
            <template #default="{row}">
              <el-button link :disabled="busy" @click="openSite(row, 'overview')">查看报表</el-button>
              <el-button link type="primary" :disabled="busy" @click="openSite(row, 'settings')">采集设置</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="数据概览" name="overview">
        <div v-if="selected" class="analytics-toolbar">
          <el-button :disabled="!report || busy" @click="exportJSON">导出统计</el-button>
          <el-button :disabled="!report || busy" @click="exportReportCSV">导出统计 CSV</el-button>
        </div>
        <template v-if="report">
          <div class="analytics-metrics"><article v-for="metric in metrics" :key="metric.label" :title="metric.hint">
            <span>{{ metric.label }}</span><strong>{{ metric.value }}</strong>
            <small v-if="metric.growth !== undefined" :class="{ 'growth-up': metric.growth > 0, 'growth-down': metric.growth < 0 }">{{ growthFormat.format(metric.growth) }} 较上一周期</small>
            <small v-else-if="metric.detail">{{ metric.detail }}</small>
          </article></div>
          <AnalyticsTrend v-if="report.trend" :points="report.trend" :granularity="report.trend_granularity" :from="report.from" :to="report.to" />
          <div class="analytics-rankings">
            <section class="software-manager-panel"><h3>受访页面 Top 10</h3>
              <el-table :data="report.pages.slice(0, 10)" empty-text="暂无受访页面">
                <el-table-column label="页面" min-width="165" show-overflow-tooltip><template #default="{row}">
                  <el-button link type="primary" @click="viewPage(row.name)">{{ row.name }}</el-button>
                </template></el-table-column>
                <el-table-column prop="count" label="PV" width="66" />
                <el-table-column label="占比" width="118"><template #default="{row}">
                  <el-progress :percentage="Math.round(100 * row.count / Math.max(1, report.overview.pv))" />
                </template></el-table-column>
              </el-table>
            </section>
            <section class="software-manager-panel"><h3>来源域名 Top 10</h3>
              <el-table :data="trafficSources.slice(0, 10)" empty-text="暂无来源">
                <el-table-column label="来源" min-width="150" show-overflow-tooltip><template #default="{row}">
                  {{ row.name === 'Direct' ? '直接访问' : row.name }}
                </template></el-table-column>
                <el-table-column prop="pv" label="PV" width="68" />
                <el-table-column prop="uv" label="UV" width="68"><template #default="{row}">{{ row.uv ?? '—' }}</template></el-table-column>
                <el-table-column label="PV 占比" width="120"><template #default="{row}">
                  <el-progress :percentage="Math.round(100 * row.pv / Math.max(1, report.overview.pv))" />
                </template></el-table-column>
              </el-table>
            </section>
          </div>
          <AnalyticsPeriodComparison v-if="installedVersion === '2.4.3' || installedVersion === '2.4.4' || geographySupported" :api="api" :site="selected" :from="report.from" :to="report.to" :active="tab === 'overview'" @summary="comparison = $event" />
          <section v-if="report.client_addresses" class="analytics-client-addresses" aria-label="客户端连接地址统计">
            <h4>客户端连接地址</h4>
            <p>从直接连接或受保护的本机采集代理取得，只保存按网站隔离的地址摘要。连接地址可能属于 NAT、CDN 或其它代理，不能用来认定真实人数；旧记录和未核实来源单独列出。</p>
            <el-descriptions :column="2" border>
              <el-descriptions-item label="已取得地址的不同摘要">{{report.client_addresses.known_pageviews ? report.client_addresses.unique_addresses : '无样本'}}</el-descriptions-item>
              <el-descriptions-item label="含地址的浏览记录">{{report.client_addresses.known_pageviews}} / {{report.overview.pv}}</el-descriptions-item>
              <el-descriptions-item label="地址未核实的浏览记录">{{report.client_addresses.unknown_pageviews}}</el-descriptions-item>
              <el-descriptions-item label="其中旧版本记录">{{report.client_addresses.legacy_pageviews}}</el-descriptions-item>
            </el-descriptions>
          </section>
          <el-table v-if="!report.trend" :data="[...report.hours].sort((a,b)=>a.name.localeCompare(b.name))" empty-text="尚无浏览器浏览数据"><el-table-column prop="name" label="小时" /><el-table-column prop="count" label="浏览量" /></el-table>
        </template>
        <el-empty v-else :description="selected ? '刷新统计后查看当前范围的真实指标。' : '请选择网站；接入采集后查看真实指标'" />
      </el-tab-pane>
      <el-tab-pane label="页面分析" name="dimensions">
        <el-radio-group v-model="pageView" aria-label="页面分析范围">
          <el-radio-button v-for="[key, text] in pageViews" :key="key" :value="key">{{ text }}</el-radio-button>
        </el-radio-group>
        <el-table :data="pageRows" empty-text="当前范围没有数据">
          <el-table-column label="页面路径 / 标题" min-width="182" show-overflow-tooltip>
            <template #default="{row}"><strong v-if="row.title">{{ row.title }}</strong><span class="analytics-site-domain">{{ row.path }}</span></template>
          </el-table-column>
          <el-table-column prop="count" :label="pageView === 'pages' ? 'PV' : '会话数'" width="92" sortable />
          <el-table-column prop="uv" label="UV" width="77" sortable><template #default="{row}">{{ row.uv ?? '—' }}</template></el-table-column>
          <el-table-column prop="avg_engagement_seconds" label="平均停留" width="108" sortable>
            <template #default="{row}">{{ row.avg_engagement_seconds === undefined ? '—' : row.avg_engagement_seconds.toFixed(1) + ' 秒' }}</template>
          </el-table-column>
          <el-table-column prop="entry_bounce_rate" label="入口跳出率" width="115" sortable>
            <template #default="{row}">{{ row.entry_bounce_rate === undefined ? '—' : row.entry_bounce_rate.toFixed(1) + '%' }}</template>
          </el-table-column>
          <el-table-column v-if="report && pageView === 'pages'" label="占比" width="110">
            <template #default="{row}"><el-progress :percentage="Math.round(100 * row.count / Math.max(1, report.overview.pv))" /></template>
          </el-table-column>
          <el-table-column label="操作" width="105"><template #default="{row}"><el-button link type="primary" @click="viewPage(row.path)">访问明细</el-button></template></el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane label="来源与设备" name="sources">
        <el-radio-group v-model="sourceView" aria-label="来源与设备维度">
          <el-radio-button v-for="[key, text] in sourceViews" :key="key" :value="key">{{ text }}</el-radio-button>
        </el-radio-group>
        <template v-if="sourceView === 'sources'">
          <div v-if="report?.source_channels?.length" class="analytics-metrics" aria-label="来源渠道">
            <article v-for="row in report.source_channels" :key="row.name"><span>{{ sourceLabels[row.name] }}</span><strong>{{ row.count }}</strong></article>
          </div>
          <el-table :data="trafficSources" empty-text="当前范围没有数据">
            <el-table-column label="来源域名" min-width="170" show-overflow-tooltip><template #default="{row}">{{ row.name === 'Direct' ? '直接访问' : row.name }}</template></el-table-column>
            <el-table-column label="渠道" min-width="105"><template #default="{row}">{{ sourceLabels[row.channel] || '—' }}</template></el-table-column>
            <el-table-column prop="pv" label="PV" width="86" sortable />
            <el-table-column prop="uv" label="UV" width="86" sortable><template #default="{row}">{{ row.uv ?? '—' }}</template></el-table-column>
            <el-table-column prop="avg_engagement_seconds" label="入口会话平均停留" min-width="160" sortable>
              <template #default="{row}">{{ row.avg_engagement_seconds === undefined ? '—' : row.avg_engagement_seconds.toFixed(1) + ' 秒' }}</template>
            </el-table-column>
          </el-table>
        </template>
        <template v-else>
          <p v-if="sourceView === 'screen_sizes'" class="analytics-query-status">屏幕按长边 × 短边的 CSS 像素区间统计。</p>
          <p v-if="sourceView === 'operating_systems'" class="analytics-query-status">操作系统根据浏览器上报的类型识别。无法识别和历史缺失记录归入「未知」。</p>
          <el-table :data="report?.[sourceView] ?? []" empty-text="当前范围没有数据">
            <el-table-column label="项目" min-width="165"><template #default="{row}">{{ dimensionLabel(sourceView, row.name) }}</template></el-table-column>
            <el-table-column prop="count" label="浏览量" width="100" sortable />
          </el-table>
        </template>
      </el-tab-pane>
      <el-tab-pane v-if="dashboardSupported" label="访问大屏" name="dashboard" lazy>
        <AnalyticsDashboard v-if="site" :key="site.id" :api="api" :site-id="site.id" :site-name="site.name || site.domain" :active="tab === 'dashboard'" />
        <el-empty v-else description="选择需要展示的网站" />
      </el-tab-pane>
      <el-tab-pane v-if="advertisingSupported" label="广告追踪" name="advertising" lazy>
        <AnalyticsAdvertising v-if="!query.problem" :key="query.key" :api="api" :query="query" />
        <el-empty v-else :description="query.problem" />
      </el-tab-pane>
      <el-tab-pane v-if="exclusionsSupported" label="采集过滤" name="exclusions" lazy>
        <el-radio-group v-if="selected" v-model="exclusionScope" aria-label="排除规则范围">
          <el-radio-button value="site">当前网站</el-radio-button>
          <el-radio-button value="global">所有网站</el-radio-button>
        </el-radio-group>
        <AnalyticsCollectionExclusions :key="exclusionSite || 'global'" :api="api" :site="exclusionSite" :domain="site?.domain" />
      </el-tab-pane>
      <el-tab-pane v-if="campaignSupported" label="推广归因" name="campaigns">
        <AnalyticsCampaignAttribution v-if="report?.campaign_attribution" :key="query.key" :report="report.campaign_attribution" />
        <el-empty v-else description="选择网站和时间范围后刷新统计。" />
      </el-tab-pane>
      <el-tab-pane label="访问明细" name="sessions">
        <div class="analytics-toolbar">
          <el-input v-model="visitSearch" clearable aria-label="访问明细关键词" placeholder="搜索访客、会话、标题、来源或路径" />
          <el-tag v-if="visitPath" closable @close="visitPath = ''">{{ visitPath }}</el-tag>
          <el-select v-model="visitorTypeFilter" aria-label="访客类型" class="analytics-visit-filter"><el-option value="" label="全部访客" />
            <el-option value="first_seen" label="新访客" /><el-option value="returning" label="回访访客" />
          </el-select>
          <el-select v-model="deviceFilter" aria-label="访问设备" class="analytics-visit-filter"><el-option value="" label="全部设备" />
            <el-option v-for="device in visitDevices" :key="device" :value="device" :label="device" />
          </el-select>
          <el-select v-model="browserFilter" aria-label="访问浏览器" class="analytics-visit-filter"><el-option value="" label="全部浏览器" />
            <el-option v-for="browser in visitBrowsers" :key="browser" :value="browser" :label="browser" />
          </el-select>
          <el-select v-if="visitSystems.length" v-model="systemFilter" aria-label="访问操作系统" class="analytics-visit-filter">
            <el-option value="" label="全部系统" />
            <el-option v-for="system in visitSystems" :key="system" :value="system" :label="terminalLabel(system)" />
          </el-select>
          <el-select v-if="visitCountries.length" v-model="countryFilter" aria-label="国家或地区" class="analytics-visit-filter"><el-option value="" label="所有地区" />
            <el-option v-for="code in visitCountries" :key="code" :value="code" :label="regionName(code)" />
          </el-select>
          <el-button :disabled="!report" @click="exportVisits">导出 CSV</el-button>
          <el-button :disabled="!(visitSearch || visitPath || countryFilter || visitorTypeFilter || deviceFilter || browserFilter || systemFilter)" @click="resetVisitFilters">重置筛选</el-button>
        </div>
        <el-table :data="visits" empty-text="当前范围没有匹配的会话" max-height="560">
          <el-table-column label="访问时间" min-width="155"><template #default="{row}">{{ formatPanelDateTime(row.first * 1000) }}</template></el-table-column>
          <el-table-column label="访客标识" width="124"><template #default="{row}">
            <el-button link type="primary" :title="row.visitor" @click="visitDetail = row">{{ row.visitor.slice(0, 10) }}</el-button>
            <span v-if="row.visitor_type" class="software-state" :class="{ 'is-installed': row.visitor_type === 'first_seen' }">{{ row.visitor_type === 'first_seen' ? '新访客' : '回访' }}</span>
          </template></el-table-column>
          <el-table-column label="入口页面" min-width="145" show-overflow-tooltip><template #default="{row}">
            <strong v-if="row.entry_title">{{ row.entry_title }}</strong><span class="analytics-site-domain">{{ row.entry }}</span>
          </template></el-table-column>
          <el-table-column prop="exit" label="退出页面" min-width="124" show-overflow-tooltip />
          <el-table-column label="来源" min-width="115" show-overflow-tooltip><template #default="{row}">{{ row.source === 'Direct' ? '直接访问' : row.source }}</template></el-table-column>
          <el-table-column v-if="visitCountries.length" label="国家或地区" min-width="112">
            <template #default="{row}">{{ row.country_code ? regionName(row.country_code) : '—' }}</template>
          </el-table-column>
          <el-table-column label="前台停留" width="104"><template #default="{row}">{{ row.duration.toFixed(1) }} 秒</template></el-table-column>
          <el-table-column label="设备 / 浏览器" min-width="140"><template #default="{row}">
            {{ [row.device, row.browser].filter(Boolean).join(' / ') || '—' }}
            <small class="analytics-site-domain">{{ terminalLabel(row.operating_system) }}</small>
          </template></el-table-column>
          <el-table-column label="屏幕尺寸" min-width="150" show-overflow-tooltip><template #default="{row}">{{ terminalLabel(row.screen_size) }}</template></el-table-column>
          <el-table-column label="操作" width="100"><template #default="{row}"><el-button link type="primary" @click="visitDetail = row">行为轨迹</el-button></template></el-table-column>
        </el-table>
        <p v-if="report" class="analytics-query-status">显示最近 {{ report.sessions.length }} 条可查询会话。访客标识采用站点隔离的伪匿名标识。</p>
      </el-tab-pane>
      <el-tab-pane label="点击热图" name="heatmap">
        <p>需在采集设置单独开启。使用文档百分比坐标，支持按采集时的屏宽查看。</p>
        <template v-if="report">
          <div v-if="tab !== 'sites'" class="analytics-toolbar">
            <el-select v-model="heatPath" :disabled="!heatPaths.length" placeholder="选择页面" aria-label="热图页面"><el-option v-for="p in heatPaths" :key="p" :value="p" :label="p" /></el-select>
            <el-select v-if="layoutHeat" v-model="heatViewport" :disabled="!viewportOptions.length" placeholder="选择屏宽" aria-label="热图屏宽"><el-option v-for="option in viewportOptions" :key="option.value" :value="option.value" :label="option.label" /></el-select>
          </div>
          <el-alert v-if="layoutHeat?.partial" title="点击热图达到采样或容量上限，请缩短统计时间范围。" type="warning" :closable="false" />
          <dl class="analytics-heat-summary" aria-label="当前页面点击热图摘要" role="status">
            <div><dt>记录点击</dt><dd data-testid="heatmap-clicks">{{heatClicks}}</dd></div>
            <div><dt>有点击的网格</dt><dd data-testid="heatmap-cells">{{heat.length}}</dd></div>
          </dl>
          <template v-if="heat.length">
            <p class="analytics-intro">位置为文档百分比范围，圆点大小表示该网格记录的点击次数。</p>
            <svg class="analytics-heatmap" viewBox="0 0 100 100" role="img" :aria-label="`${heatPath} 点击坐标分布，共 ${heatClicks} 次点击，${heat.length} 个网格`"><rect width="100" height="100" fill="#f3f6fa"/><circle v-for="(p,i) in heat" :key="i" :cx="p.x+2.5" :cy="p.y+2.5" :r="Math.min(5,1+Math.log2(1+p.count))" fill="#f97316" fill-opacity="0.55"><title>水平 {{p.x}}–{{Math.min(100,p.x+5)}}%，垂直 {{p.y}}–{{Math.min(100,p.y+5)}}%：{{p.count}} 次点击</title></circle></svg>
            <AnalyticsHeatmapOverlay v-if="layoutHeat && heatViewport && heatViewport!=='unknown'"
              :key="JSON.stringify([query.key,heatPath,heatViewport])" :points="heat" :page="heatPath" />
            <h4>坐标明细</h4>
            <el-table :data="heatRows" max-height="300" aria-label="点击坐标明细" class="analytics-heat-details">
              <el-table-column label="水平位置" min-width="88"><template #default="{row}">{{row.x}}–{{Math.min(100,row.x+5)}}%</template></el-table-column>
              <el-table-column label="垂直位置" min-width="88"><template #default="{row}">{{row.y}}–{{Math.min(100,row.y+5)}}%</template></el-table-column>
              <el-table-column prop="count" label="点击次数" min-width="88" align="right" />
            </el-table>
            <el-pagination v-if="heat.length>20" v-model:current-page="heatPage" :page-size="20" :total="heat.length" :pager-count="5" layout="prev, pager, next" small class="analytics-heat-pages" aria-label="点击坐标明细分页" />
          </template>
          <el-empty v-else description="当前网站和时间范围没有点击记录。" />
        </template>
        <el-empty v-else :description="selected ? '刷新统计后查看当前范围的点击数据。' : '请选择需要分析的网站。'" />
      </el-tab-pane>
      <el-tab-pane v-if="savedFunnelsSupported" label="漏斗管理" name="saved-funnels" lazy>
        <AnalyticsSavedFunnels v-if="selected" :key="selected" :query="query" :api="api" />
        <el-empty v-else description="请选择统计网站" />
      </el-tab-pane>
      <el-tab-pane label="转化漏斗" name="funnel">
        <p>每行填写一个本网站页面路径，按顺序分析浏览器会话；精确匹配，不填写域名、查询参数或片段。上方时间范围同时用于漏斗。默认路径只是输入示例，不代表已发生转化。</p>
        <el-form label-position="top"><el-form-item label="顺序页面（2–8 步）"><el-input v-model="funnelSteps" type="textarea" :rows="4" :maxlength="16400" aria-label="漏斗顺序页面" /></el-form-item><el-form-item label="从入口到目标的转化时限（分钟）"><el-input-number v-model="funnelWindow" :min="1" :max="1440" aria-label="漏斗转化时限" /></el-form-item><el-button type="primary" :disabled="!selected || funnelBusy || !!query.problem" :loading="funnelBusy" @click="computeFunnel">计算真实漏斗</el-button><el-button :disabled="!funnel || funnelBusy" @click="exportFunnel">导出漏斗</el-button></el-form>
        <el-alert v-if="funnelError" :title="funnelError" type="error" :closable="false" />
        <el-alert v-if="(funnel?.ordering_uncertain_sessions||0)>0" title="漏斗包含顺序待核对的会话，转化结果仅供估计；缺少或冲突的访问序号、网络延迟均可能影响顺序与时限。" type="warning" :closable="false" />
        <template v-if="funnel"><el-alert v-if="funnel.partial" title="漏斗达到 20000 条页面事件或 8 MiB 上限，早期步骤可能缺失；请缩短时间范围，不可据此认定完整转化率。" type="warning" :closable="false" />
          <p>{{funnel.from}} → {{funnel.to}} · {{funnel.sampled_pageviews}} 条页面事件 · {{funnel.unique_pageviews}} 次去重页面访问 · {{funnel.completed_sessions}} 个完成会话</p>
          <el-table :data="funnel.steps" empty-text="没有匹配页面"><el-table-column type="index" label="步骤" width="70" /><el-table-column prop="path" label="页面路径" show-overflow-tooltip /><el-table-column prop="sessions" label="到达会话" width="105" /><el-table-column label="入口转化率" width="125"><template #default="{row}">{{row.overall_rate.toFixed(1)}}%</template></el-table-column><el-table-column label="上步转化率" width="125"><template #default="{row,$index}">{{$index===0?'—':row.previous_rate.toFixed(1)+'%'}}</template></el-table-column><el-table-column label="到下步流失" width="110"><template #default="{row,$index}">{{$index===funnel.steps.length-1?'—':row.drop_off}}</template></el-table-column></el-table>
          <h4>完成转化的耗时（秒）</h4><el-descriptions v-if="funnel.completed_sessions" :column="2" border><el-descriptions-item v-for="(value,key) in funnel.duration_seconds" :key="key" :label="String(key).toUpperCase()">{{value.toFixed(1)}}</el-descriptions-item></el-descriptions><p v-else>没有完成会话，耗时无样本；不显示假零值。</p>
          <ul><li v-for="note in funnel.limitations" :key="note">{{note}}</li></ul>
        </template><el-empty v-else-if="!funnelBusy" description="选择网站并输入业务路径后计算；不会生成演示结果" />
      </el-tab-pane>
      <el-tab-pane v-if="geographySupported" label="地理分布" name="geography">
        <template v-if="report?.geography">
          <p>根据已核实连接的 IP 估算国家或地区。报告按浏览量统计，只保留国家代码和所用数据版本。</p>
          <el-alert v-if="report.geography.partial" title="当前范围只统计已读取的样本。" type="warning" :closable="false" />
          <el-table :data="report.geography.countries" empty-text="当前时间范围没有已定位的浏览记录" aria-label="国家或地区浏览量">
            <el-table-column label="国家或地区"><template #default="{row}">{{regionName(row.name)}}</template></el-table-column>
            <el-table-column label="浏览量" prop="count" width="95" align="right" />
          </el-table>
          <el-table :data="report.geography.statuses" empty-text="当前时间范围没有浏览记录" aria-label="地理分布采集结果">
            <el-table-column label="采集结果"><template #default="{row}">{{geographyStatus[row.name] || row.name}}</template></el-table-column>
            <el-table-column label="浏览量" prop="count" width="95" align="right" />
          </el-table>
          <p v-if="report.geography.data_releases.length && report.geography.attribution_url === 'https://db-ip.com/' && report.geography.license_url === 'https://creativecommons.org/licenses/by/4.0/'">
            数据版本 {{report.geography.data_releases.map(row => row.name).join('、')}}。
            <a :href="report.geography.attribution_url" target="_blank" rel="noopener noreferrer">{{report.geography.attribution}}</a>
            · <a :href="report.geography.license_url" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>
          </p>
        </template>
        <el-empty v-else description="选择网站和统计时间范围后刷新。" />
      </el-tab-pane>
      <el-tab-pane label="页面性能" name="performance">
        <AnalyticsPerformanceReport v-if="report" :document-metrics="report.performance" :pages="report.performance_pages" />
      </el-tab-pane>
      <el-tab-pane label="探针接入" name="settings" lazy>
        <el-alert v-if="settings?.enabled && settings.client_address_mode==='legacy_proxy'" title="当前网站仍使用旧采集代理。保存采集配置后启用受保护的客户端地址传递；历史记录保持原样。" type="info" :closable="false" />
        <AnalyticsHTMLEngine :api="api" :installed="installed" :supported="htmlSupported" @ready="htmlEngineReady=$event" />
        <template v-if="settings"><el-alert title="采集默认关闭。开启前请按你的网站隐私政策设置访客告知或同意机制；采集器尊重 DNT/GPC，且不采集输入内容。" type="info" :closable="false" />
          <el-form label-position="top" class="analytics-settings"><el-form-item label="启用浏览器采集（立即应用）"><el-switch :model-value="settings.enabled" aria-label="启用浏览器采集" :disabled="!installed || busy" @change="setEnabled" /></el-form-item><el-form-item label="HTML 自动接入（立即应用）"><el-switch :model-value="!!settings.auto_inject_html" aria-label="HTML 自动接入" :disabled="!installed || busy || (!settings.auto_inject_html && (!settings.enabled || !htmlSupported || !htmlEngineReady))" @change="setAutoInject" /></el-form-item><el-form-item label="启用点击坐标（可选）"><el-switch v-model="settings.clicks" :disabled="!installed || busy" /></el-form-item><el-form-item v-if="geographySupported" label="统计访客国家或地区"><el-switch v-model="settings.geography" aria-label="统计访客国家或地区" :disabled="!installed || !settings.enabled || busy" /><p>保存后从网站统计 v2 已验签的地理库读取。旧记录保持原样。</p></el-form-item><el-form-item label="事件保留天数（1–90）"><el-input-number v-model="settings.retention_days" :min="1" :max="90" :disabled="!installed || busy" /></el-form-item><el-button type="primary" :disabled="!installed || busy" @click="save()">保存采集设置</el-button></el-form>
          <AnalyticsReplaySettings v-if="activitySupported" :api="api" :site="selected" :collecting="settings.enabled" />
          <AnalyticsRetention :key="settings.site_id" :api="api" :site="settings.site_id" :domain="site?.domain || settings.site_id"
            :revision="settings.revision" @cleaned="refresh" />
          <h4>同源采集代理（自动管理）</h4><p>开启立即自动添加到对应网站配置，关闭立即移除；执行器先备份，再校验 Nginx 并应用，失败恢复旧配置。仅允许 tracker.js、auto.js 和 event，不代理面板管理接口。</p><p>访客入口：{{site?.domain}}/__yunzhan/analytics/ → 本机采集服务。{{settings.proxy_endpoint ? `已应用的内部上游：http://${settings.proxy_endpoint}/collect/analytics/` : '当前没有已应用的受管采集代理。'}}</p>
          <h4>{{settings.auto_inject_html ? '已选择 HTML 自动接入' : '手动添加 JS 采集标签'}}</h4><p v-if="settings.auto_inject_html">无需修改模板。仅本网站启用，关闭自动接入会从 Nginx 配置撤掉响应过滤器，模板文件始终保持原样。已经手动加入的同一采集器会去重，不重复计数。</p><p v-else>将下列代码加入 {{site?.domain}} 的 HTML 模板；或先加载可选引擎，再开启本网站的 HTML 自动接入。</p><p>浏览器始终使用当前网站的域名与协议；内部上游不应换成网站域名，否则可能循环代理。严格 CSP、压缩上游或缺少明确 head 的页面可能需要手动接入；自动接入不改写这些页面。</p><div class="analytics-toolbar">
            <el-button v-if="settings.key" @click="trackerDialog = true">查看统计代码</el-button>
            <el-button v-if="exclusionsSupported" @click="tab = 'exclusions'">配置采集过滤</el-button>
          </div>
          <h4>能力与边界</h4><ul><li v-for="note in report?.limitations || []" :key="note">{{note}}</li><li>全机最多保留 200000 条事件；每个面板进程每秒最多接收 100 个请求。已核实的客户端地址在每个网站每分钟最多接收 1200 个通过格式校验的采集请求；未核实地址的旧代理采集按网站和浏览器访客标识分别计数，每个面板进程每分钟最多核准 6000 次采集处理，独立限额表最多保留 6000 个当分钟计数项；跨分钟的延迟请求会重新核对当前总限额。达到上限会拒绝新采集，不伪造统计。</li></ul>
        </template>
        <el-empty v-else :description="selected ? '当前网站采集设置待核对' : '先选择网站'">
          <el-button v-if="selected" :loading="busy" @click="load">重新读取采集设置</el-button>
        </el-empty>
      </el-tab-pane>
      <el-tab-pane label="版本与更新" name="version"><slot name="version" /></el-tab-pane>
    </el-tabs>
    <el-dialog v-model="trackerDialog" title="统计代码与探针配置" width="min(700px, calc(100vw - 32px))"
      append-to-body @closed="copied = false">
      <template v-if="settings">
        <el-descriptions :column="1" border>
          <el-descriptions-item label="网站">{{ site?.domain }}</el-descriptions-item>
          <el-descriptions-item label="站点 ID"><code class="analytics-code-value">{{ settings.site_id }}</code></el-descriptions-item>
          <el-descriptions-item label="采集路径"><code>/__yunzhan/analytics/event</code></el-descriptions-item>
        </el-descriptions>
        <div v-if="settings.key" class="analytics-toolbar">
          <el-radio-group v-model="codeStyle" aria-label="探针代码类型" @change="copied = false">
            <el-radio-button value="script">异步 Script 标签</el-radio-button>
            <el-radio-button value="module">ESM 接入</el-radio-button>
          </el-radio-group>
          <el-button @click="copyAnalyticsCode">{{ copied ? '已复制' : '复制代码' }}</el-button>
        </div>
        <pre>{{ snippet }}</pre>
        <p>在该网站的浏览器 Network 面板查看上报请求。状态 204 后，刷新统计核对浏览量。若没有请求，检查 CSP、HTTPS 和广告拦截规则。</p>
      </template>
      <template #footer>
        <el-button @click="trackerDialog = false; tab = 'settings'">采集设置</el-button>
        <el-button @click="trackerDialog = false">关闭</el-button>
      </template>
    </el-dialog>
    <el-drawer v-if="visitDetail && report" :model-value="true" title="访客行为轨迹" size="min(640px, 100vw)"
      append-to-body class="software-manager-drawer" @close="visitDetail = undefined">
      <dl><dt>访客标识</dt><dd><code>{{ visitDetail.visitor }}</code></dd><dt>会话标识</dt><dd><code>{{ visitDetail.id }}</code></dd></dl>
      <p>{{ formatPanelDateTime(visitDetail.first * 1000) }} → {{ formatPanelDateTime(visitDetail.last * 1000) }} · {{ visitDetail.duration.toFixed(1) }} 秒</p>
      <ol><li v-for="(path, index) in visitDetail.journey" :key="index"><code>{{ path }}</code></li></ol>
      <p>{{ visitDetail.page_order_uncertain ? '按服务端接收顺序显示' : '按浏览器报告顺序显示' }}</p>
      <AnalyticsSessionActivity v-if="activitySupported" :load="api" :site="selected" :session="visitDetail.id" :visitor="visitDetail.visitor" :from="report.from" :to="report.to" />
      <AnalyticsVisualReplay v-if="activitySupported" :load="api" :site="selected" :session="visitDetail.id" :visitor="visitDetail.visitor" :from="report.from" :to="report.to" />
    </el-drawer>
  </section>
</template>
<style scoped>
.analytics-toolbar{display:flex;gap:12px;flex-wrap:wrap;margin:10px 0 20px}.analytics-toolbar .el-select{width:280px}.analytics-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:18px 0}.analytics-metrics article{border:1px solid var(--el-border-color);border-radius:8px;padding:16px}.analytics-metrics span{display:block;color:var(--el-text-color-secondary);font-size:12px}.analytics-metrics strong{display:block;font-size:28px;margin-top:8px}.analytics-dimension{margin-bottom:24px}.analytics-heatmap{display:block;width:100%;max-width:450px;height:auto;aspect-ratio:1;margin:20px auto}.analytics-settings{display:flex;gap:20px;align-items:end;flex-wrap:wrap;margin-top:16px}pre{padding:16px;background:var(--el-fill-color-light);overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}li{margin-bottom:8px}.analytics-intro{color:var(--el-text-color-secondary)}@media(max-width:650px){.analytics-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.analytics-workspace :deep(.el-tabs--left){display:block}.analytics-workspace :deep(.el-tabs__header){float:none}}
.analytics-main-toolbar{align-items:center;background:var(--store-subtle);border:1px solid var(--store-border);border-radius:8px;padding:10px;margin:0 0 12px}
.analytics-toolbar .analytics-visit-filter{width:120px}.analytics-main-toolbar .el-select{width:220px}.analytics-toolbar .el-input{width:min(320px,100%)}
.analytics-metrics{grid-template-columns:repeat(auto-fit,minmax(125px,1fr))}
.analytics-metrics small{color:var(--el-text-color-secondary)}
.analytics-metrics .growth-up{color:var(--el-color-success-dark-2)}
.analytics-metrics .growth-down{color:var(--el-color-danger)}
.analytics-code-value{overflow-wrap:anywhere}
.analytics-rankings{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:12px 0}
.analytics-custom-dates{align-items:end}.analytics-tabs :deep(.el-tabs__item){font-size:13px}
@media(max-width:650px){.analytics-rankings{grid-template-columns:1fr}.analytics-main-toolbar .el-select{width:100%}}
</style>
<style scoped>
.analytics-workspace :deep(.el-tabs__content){min-width:0}
.analytics-toolbar{align-items:flex-end}
.analytics-site-list-actions,.analytics-range-presets{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.analytics-site-list-actions .el-input{width:min(300px,100%)}
.analytics-range-presets .el-button{margin:0}
.analytics-site-domain{display:block;color:var(--el-text-color-secondary);overflow-wrap:anywhere}
.analytics-mode{display:inline-block;padding:2px 7px;border-radius:5px;color:var(--el-text-color-secondary);background:var(--el-fill-color-light)}
.analytics-mode.is-enabled{color:var(--el-color-success-dark-2);background:var(--el-color-success-light-9)}
.analytics-mode.is-uncertain{color:var(--el-color-warning-dark-2);background:var(--el-color-warning-light-9)}
.analytics-date-field{flex:1 1 220px;min-width:220px}
.analytics-date-field label{display:block;margin-bottom:6px;font-size:13px;color:var(--el-text-color-regular)}
.analytics-date-field :deep(.el-date-editor){width:100%;min-width:0}
.analytics-query-status{font-size:13px;overflow-wrap:anywhere;color:var(--el-text-color-secondary)}
.analytics-heat-summary{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:16px 0}.analytics-heat-summary>div{min-width:0;border:1px solid var(--el-border-color);border-radius:8px;padding:12px}.analytics-heat-summary dt{font-size:12px;color:var(--el-text-color-secondary)}.analytics-heat-summary dd{margin:6px 0 0;font-size:24px;font-weight:600;overflow-wrap:anywhere}.analytics-heat-details{width:100%;min-width:0}.analytics-heat-pages{display:flex;justify-content:center;margin-top:12px;max-width:100%}

@media(max-width:650px){
  .analytics-date-field{flex-basis:100%;min-width:0}
  .analytics-workspace :deep(.el-tabs__header.is-left){width:100%;height:auto;margin:0 0 12px}
  .analytics-workspace :deep(.el-tabs__nav-wrap){overflow:visible;margin-bottom:0}
  .analytics-workspace :deep(.el-tabs__nav-wrap::after),
  .analytics-workspace :deep(.el-tabs__active-bar),
  .analytics-workspace :deep(.el-tabs__nav-prev),
  .analytics-workspace :deep(.el-tabs__nav-next){display:none}
  .analytics-workspace :deep(.el-tabs__nav.is-left){display:flex;flex-direction:row;flex-wrap:wrap;float:none;transform:none!important;gap:2px}
  .analytics-workspace :deep(.el-tabs__item.is-left){height:36px;padding:0 10px;justify-content:center;border-radius:4px}
  .analytics-workspace :deep(.el-tabs__item.is-active){background:var(--el-color-primary-light-9)}
}
</style>
