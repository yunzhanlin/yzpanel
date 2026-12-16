<script setup lang="ts">
import {panelVersionLabel} from "./panelUpdateReminder";
import ThemeCenter from './ThemeCenter.vue'
import MetricTrend from './MetricTrend.vue'
import OverviewTrend from './OverviewTrend.vue'
import {airy,verifyAppearance,classic} from './appearance'
import {MostlyCloudy} from '@element-plus/icons-vue'

import { resourcePercent, resourceSeries } from "./resourceMetrics";

import { panelHealthState, panelSampleIsCurrent } from "./panelHealth";

import { EpochReadGate } from "./epochReadGate";

import { RegistryRequestIdentity, type RegistryPendingRequest, type RegistryRequestOutcome } from "./registryRequestIdentity";

import { RegistryFreshness, type RegistryReadTicket, type RegistryCheckReceipt } from "./registryFreshness";

import { FrontendReleaseWatch, assertFrontendMutationCurrent, type FrontendReleaseStatus } from "./frontendRelease";

import { registryNginxIngressLabel, registryVersionLabel, verifiedRegistryNginxIngress } from "./registryVersionLabel";

import { registryUpdateActionLabel, registryUpdateBadge, registryManualUpdateReview } from "./registryUpdateLabel";

import { canOpenAppModule, menuPermissionIDs } from "./menuPermissions";

import { DeferredWorkspace, WorkspaceCodeLoadError, scopeWorkspaceAPI, scopeWorkspaceOperation } from "./deferredWorkspace";

import { shallowRef } from "vue";

import { Fold, VideoPause, Timer } from "@element-plus/icons-vue";

import { readReminder, reminderKey, resetLoginUpdateReminder, saveReminder, validUpdateRelease, type UpdateRelease } from "./panelUpdateReminder";

import { formatPanelDate, formatPanelDateTime } from "./panelTime";
import { randomId } from "./randomId";
import { publicSiteURL, siteAddressHint } from "./siteAddress";
import { createInventoryRefreshGate, inventoryJobFinished } from "./appRefresh";
import { canOpenView, canReadPath, validAccessPlan, type AccessPlan } from "./menuPermissions";
import { apiURL, panelBase } from "./panelBase";
import {dispatchRegistrySecurityRequest,encodeRegistrySecurityRequests,readRegistrySecurityRequests,registrySecurityPending,type RegistrySecurityRequest} from "./registrySecurityRequest";
import { intrusionPolicyFromStatus } from "./securityPolicyEditor";
import type { BanStatus } from "./serverSummary";
import { fetchPanelResponse, PanelResponseError, readJSONResponse } from "./readJSONResponse";
import SoftwareLogo from "./SoftwareLogo.vue";
import SoftwareStorePage from "./SoftwareStorePage.vue";
import InstalledSoftwareTable from "./InstalledSoftwareTable.vue";
import StoreStreamCheck from "./StoreStreamCheck.vue";
import { streamFullAdmin, streamVersion } from "./loadBalanceStream";
import { MoreFilled, Download, Top } from "@element-plus/icons-vue";
import { databaseServiceView, type DatabaseServiceObservation, type DatabaseServiceRecord } from "./databaseServiceState";
import "./softwareStore.css";
import { registryStoreCategory, storeAppPriority } from "./softwareStoreCatalog";
import NginxManager from "./NginxManager.vue";
import RuntimeInstallRequests from "./RuntimeInstallRequests.vue";
import { registryUnavailableLabel, registryUpdateLabel, registryModuleName, registryInstalledVersionLabel, registryComposeNotice } from "./registryAvailability";
import themeLightPreview from "./assets/panel-theme-light.jpg";
import themeDarkPreview from "./assets/panel-theme-dark.jpg";
import type AppModuleManager from "./AppModuleManager.vue";
import { isSecuritySoftware, softwareManagerKind } from "./softwareRouting";
import { normalizeStoreSearch, sortStoreSearchResults } from "./storeSearch";
import RegistryInspection from "./RegistryInspection.vue";
import { confirmPhpMyAdminInstall, type PhpMyAdminServer } from "./phpMyAdminInstall";
import { useMobileNavigation } from "./mobileNavigation";
import { phpSecurityFor, phpSecurityExposure, type PHPReleaseSafety } from "./phpSecurity";
import { parsePHPSwitchPreview, samePHPSwitchContext, type PHPSwitchContext, type PHPSwitchPreview } from "./phpSwitchPreview";
import { softwareInstallState, uniqueSoftwareStatus, localSoftwareVersionLabel } from "./softwareState";
import { reconcileRuntimeChoices } from "./runtimeSelection";
import type { SecurityAppCatalogItem, SecurityAppStatus } from "./SecurityAppManager.vue";
import PanelIcon from "./PanelIcon.vue";
import SiteTrafficChart from "./SiteTrafficChart.vue";
import WebsiteWorkspace from "./WebsiteWorkspace.vue";
import { formatTrafficBytes, readSiteTrafficDays, type SiteTrafficDay } from "./siteTrafficChart";
import settingsTabIcon from "./assets/bootstrap-icons/gear-fill.svg?raw";
import SiteJobRecovery from "./SiteJobRecovery.vue";
import SiteCreateRequests from "./SiteCreateRequests.vue";
import DatabaseJobRecovery from "./DatabaseJobRecovery.vue";
import BuildLogViewer from "./BuildLogViewer.vue";
import ReleaseUpdateNotice from "./ReleaseUpdateNotice.vue";
import PanelUpdateManager from "./PanelUpdateManager.vue";
import LocalRecoveryProgress from "./LocalRecoveryProgress.vue";
import { computed, defineAsyncComponent, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  Odometer,
  Monitor,
  Box,
  Clock,
  Document,
  Upload,
  Refresh,
  Plus,
  SwitchButton,
  ArrowRight,
  View,
  Connection,
  Folder,
  FullScreen,
  Lock,
  DataLine,
  Calendar,
  DataBoard,
  InfoFilled,
  Search,
  Bell,
  Brush,
  UserFilled,
  Setting,
  Tickets,
  Grid,
  Platform,
  Tools,
  User,
  ArrowDown,
  VideoPlay,
} from "@element-plus/icons-vue";
import { composeHostPortSettings, isComposeHostPort } from "./composeHostPorts";

const AccountManager = defineAsyncComponent(() => import("./AccountManager.vue")) as typeof import("./AccountManager.vue")["default"];
const CertificateManager = defineAsyncComponent(() => import("./CertificateManager.vue")) as typeof import("./CertificateManager.vue")["default"];
const DatabaseManager = defineAsyncComponent(() => import("./DatabaseManager.vue")) as typeof import("./DatabaseManager.vue")["default"];
const MySQLRuntimeManager = defineAsyncComponent(() => import("./MySQLRuntimeManager.vue")) as typeof import("./MySQLRuntimeManager.vue")["default"];
const mysqlRuntimeManager = ref<InstanceType<typeof MySQLRuntimeManager> | null>(null);
const FileManager = defineAsyncComponent(() => import("./FileManager.vue")) as typeof import("./FileManager.vue")["default"];
const SiteSettingsManager = defineAsyncComponent(() => import("./SiteSettingsManager.vue")) as typeof import("./SiteSettingsManager.vue")["default"];
const BatchSSLManager = defineAsyncComponent(() => import("./BatchSSLManager.vue")) as typeof import("./BatchSSLManager.vue")["default"];
const SiteArchiveManager = defineAsyncComponent(() => import("./SiteArchiveManager.vue")) as typeof import("./SiteArchiveManager.vue")["default"];
const ApacheRuntimeManager = defineAsyncComponent(() => import("./ApacheRuntimeManager.vue")) as typeof import("./ApacheRuntimeManager.vue")["default"];
const apacheRuntimeManager = ref<InstanceType<typeof ApacheRuntimeManager>|null>(null);
const RuntimeLifecycleManager = defineAsyncComponent(() => import("./RuntimeLifecycleManager.vue")) as typeof import("./RuntimeLifecycleManager.vue")["default"];
const PHPExtensionManager = defineAsyncComponent(() => import("./PHPExtensionManager.vue")) as typeof import("./PHPExtensionManager.vue")["default"];
const MonitoringManager = defineAsyncComponent(() => import("./MonitoringManager.vue")) as typeof import("./MonitoringManager.vue")["default"];
const ScheduleManager = defineAsyncComponent(() => import("./ScheduleManager.vue")) as typeof import("./ScheduleManager.vue")["default"];
const BackupManager = defineAsyncComponent(() => import("./BackupManager.vue")) as typeof import("./BackupManager.vue")["default"];
const PanelAccessManager = defineAsyncComponent(() => import("./PanelAccessManager.vue")) as typeof import("./PanelAccessManager.vue")["default"];
const NotificationManager = defineAsyncComponent(() => import("./NotificationManager.vue")) as typeof import("./NotificationManager.vue")["default"];
const OutboundNotifications = defineAsyncComponent(() => import("./OutboundNotifications.vue")) as typeof import("./OutboundNotifications.vue")["default"];
const SecurityManager = defineAsyncComponent(() => import("./SecurityManager.vue")) as typeof import("./SecurityManager.vue")["default"];
const TerminalManager = defineAsyncComponent(() => import("./TerminalManager.vue")) as typeof import("./TerminalManager.vue")["default"];
const SystemToolsManager = defineAsyncComponent(() => import("./SystemToolsManager.vue")) as typeof import("./SystemToolsManager.vue")["default"];
const DockerManager = defineAsyncComponent(() => import("./DockerManager.vue")) as typeof import("./DockerManager.vue")["default"];
const MemcachedAppUpdate = defineAsyncComponent(() => import("./MemcachedAppUpdate.vue")) as typeof import("./MemcachedAppUpdate.vue")["default"];

const memcachedAppUpdate = ref<InstanceType<typeof MemcachedAppUpdate> | null>(null);

const MemcachedHistory = defineAsyncComponent(() => import("./MemcachedHistory.vue")) as typeof import("./MemcachedHistory.vue")["default"];

const memcachedHistory = ref<InstanceType<typeof MemcachedHistory> | null>(null);

const memcachedActor = computed(() => (accessPlan.value as (AccessPlan & {
    user_id?: string;
}) | null)?.user_id || "");

const MemcachedUnixManager = defineAsyncComponent(() => import("./MemcachedUnixManager.vue")) as typeof import("./MemcachedUnixManager.vue")["default"];

const memcachedUnixManager = ref<InstanceType<typeof MemcachedUnixManager> | null>(null);

const unscopedAdministrator = computed(() => accessPlan.value?.role === "admin" && menuPermissionIDs.every(id => accessPlan.value?.menu_ids.includes(id)) && !((accessPlan.value as (AccessPlan & {
    site_ids?: string[];
}) | null)?.site_ids?.length));

const RedisManager = defineAsyncComponent(() => import("./RedisManager.vue")) as typeof import("./RedisManager.vue")["default"];
const MariaDBManager = defineAsyncComponent(() => import("./MariaDBManager.vue")) as typeof import("./MariaDBManager.vue")["default"];
const NodeManager = defineAsyncComponent(() => import("./NodeManager.vue")) as typeof import("./NodeManager.vue")["default"];
const SecurityAppManager = defineAsyncComponent(() => import("./SecurityAppManager.vue")) as typeof import("./SecurityAppManager.vue")["default"];
const WafWorkspace = defineAsyncComponent(() => import("./WafWorkspace.vue")) as typeof import("./WafWorkspace.vue")["default"];
interface Site {
  settings: { mode?: string; document_root?: string; domains: string[]; public_ingress?: boolean; tls?: { certificate_id?: string } };
  id: string;
  name: string;
  domain: string;
  slug: string;
  status: string;
  runtime?: { state: string; detail: string; checked_at?: string };
  created_at: string;
  runtime_instance_id: string;
  php_version_id: string;
  settings_revision: number;
}
interface Job {
  id: string;
  site_id: string;
  target_id: string;
  site_name: string;
  kind: string;
  database_name?: string;
  recovery_requested?: boolean;
  whole_instance_restore?: boolean;
  retry_blocked?: boolean;
  state: string;
  error: string;
  created_at: string;
  updated_at: string;
  steps: { time: string; message: string }[];
}
interface SiteCertificate {
  id: string;
  not_after: string;
  status: string;
}
interface SiteTraffic {
  days: SiteTrafficDay[];
  sites: { id: string; today_bytes: number; log_available?:boolean;days?:SiteTrafficDay[] }[];
  partial: boolean;
  updated_at: string;
}
interface Audit {
  id: number;
  actor: string;
  action: string;
  target: string;
  result: string;
  created_at: string;
}
const auditTerm=ref(''),auditResult=ref(''),auditActor=ref('')
const auditResults=computed(()=>Array.from(new Set(audits.value.map(a=>a.result))))
const auditActors=computed(()=>Array.from(new Set(audits.value.map(a=>a.actor))))
const visibleAudits=computed(()=>audits.value.filter(a=>(!auditActor.value||a.actor===auditActor.value)&&(!auditResult.value||a.result===auditResult.value)&&[a.action,auditActionLabel(a.action),a.target].join(' ').toLowerCase().includes(auditTerm.value.trim().toLowerCase())))
const auditJob=(a:Audit)=>jobs.value.find(j=>j.id===a.target)
interface PanelNotification {
  id: string;
  kind: string;
  title: string;
  message: string;
  severity: "info" | "warning" | "critical";
  created_at: number;
  read_at?: number;
}
interface Overview {
  hostname: string;
  os: string;
  kernel?: string;
  arch: string;
  cpu_cores: number;
  cpu_percent: number;
  memory_percent: number;
  memory_used: number;
  memory_total: number;
  disk_percent: number;
  disk_used: number;
  disk_total: number;
  disk_available?: number;
  network_rx: number;
  network_tx: number;
  uptime_seconds: number;
  load: string;
  nginx_active: boolean;
  sampled_at: string;
  counts: {
    sites: number;
    running_sites: number;
    site_runtime_unknown?: number;
    pending_jobs: number;
    attention_jobs: number;
  };

cpu_available?: boolean;
memory_available?: boolean;
disk_percent_available?: boolean;
}
interface Runtimes {
  retired?: { id: string; retired_at: string; architecture: string }[];
  active_nginx?: string;
  nginx_selection_state?: string;
  installed: {
    id: string;
    extensions?: string[];
    source_url?: string;
    sha256?: string;
    family: string;
    version: string;
    source: string;
    binary: string;
    status: string;
  }[];
  catalog: {
    family: string;
    name: string;
    versions: string[];
    description: string;
    state: string;
    releases?: {
      id: string;
      version: string;
      series: string;
      channel: string;
      source_url: string;
      sha256: string;
      installation_allowed?: boolean;
      security?: PHPReleaseSafety["security"];
    }[];
  }[];
}
interface SoftwareApps { catalog: SecurityAppCatalogItem[]; status: SecurityAppStatus[] }
interface RegistryApp {
  id: string;
  name: string;
  category: "deployment" | "professional";
  version: string;
  summary: string;
  stage: "ready" | "integration" | "design";
  risk: "maintained" | "maintenance" | "eol" | "privileged";
  provider: "runtime" | "compose" | "panel-module";
  target: string;
  manage_route: string;
  capabilities: string[];
  package_url: string;
  sha256: string;
}
interface RegistryStatus { health_pending?: boolean; compose_ready?: boolean; compose_stopped?: boolean; waf_package_review?: boolean; installed_runtime_version?: string; installed_package_version?: string; target_runtime_version?: string; package_verified?: boolean; package_state?: string; id: string; state_known?: boolean; installed: boolean; healthy: boolean; detail: string; supported?: boolean; compatibility_detail?: string; installed_version?: string; latest_version?: string; version_known?: boolean; update_available?: boolean; update_supported?: boolean; update_kind?: string; update_detail?: string
version_source?: string;
instances?: { id: string; version?: string; version_source?: string; update_available?: boolean }[];
}
interface AppRegistry {
  catalog: { schema_version: number; generated_at: string; repository: string; apps: RegistryApp[] };
  status: RegistryStatus[];
  source: { source: string; stale: boolean; fetched_at?: string; checked_at?: string; error?: string; resolved_commit?: string; retry_at?: string };
  host?: { platform: string; architecture: string };
}
const user = ref(""),
  csrf = ref(""),
  initialized = ref(true),
  ready = ref(false),
  busy = ref(false),
  error = ref(""),
  authError = ref("");
const accessPlan = ref<AccessPlan | null>(null);
const registryPending = ref<RegistryPendingRequest[]>([]);

const registryRequestIdentity = new RegistryRequestIdentity({
    getItem: key => window.sessionStorage.getItem(key),
    setItem: (key, value) => window.sessionStorage.setItem(key, value),
    removeItem: key => window.sessionStorage.removeItem(key),
}, randomId, () => { registryPending.value = registryRequestIdentity.list(); });

const registryReviewing = ref<string[]>([]);

const registryFreshness = new RegistryFreshness<AppRegistry>();

const registryLastCheck = ref<RegistryCheckReceipt | undefined>();

let accessEpoch = 0;
const canManageSites = computed(() => accessPlan.value?.role === "admin" && canOpenView(accessPlan.value, "sites"));

const accountRoleLabel = computed(() => accessPlan.value?.role === "admin" ? "管理员" : accessPlan.value?.role === "operator" ? "指定网站操作员" : "只读账户");

const inventoryRefreshGate = createInventoryRefreshGate();
let inventoryReadError = "";
const shellReadAt = new Map<string, number>();
const shellReadErrors = new Map<string, string>();
const updateReminder = shallowRef<UpdateRelease | null>(null);
const panelUpdateManager = ref<InstanceType<typeof PanelUpdateManager> | null>(null);
const canManagePanelUpdates = computed(() => accessPlan.value?.role === "admin" && canOpenView(accessPlan.value, "panel-access"));
function clearAccessData(preserveRegistryRequests = false) {
  accessEpoch++;
  verifiedBalance.value = undefined;
  pendingDockerOpen.value = undefined;
  pendingMySQLOpen.value = undefined;
  pendingRedisOpen.value = null;
  pendingPHPOpen.value = undefined;
  inventoryRefreshGate.reset(); inventoryReadError = "";
  shellReadAt.clear(); shellReadErrors.clear();
  updateReminder.value = null;
  resetSiteTraffic();
  creating.value = false; phpOpen.value = false; phpTarget.value = null; submittingPHP.value = false; phpSubmissions.value = new Map();
  registrySecuritySubmissions.value = new Map(); registrySecurityBusy.value = new Set(); registrySecurityReady.value = false; registrySecurityError.value = "";
  runtimeInstallConfirming.value = false; runtimeInstallRefreshing.value = false; buildLogViewer.value?.close();
  pendingDiskDirectory.value = undefined;
  cancelAppModuleLoad();
  appModuleComponent.value = undefined;
  securityWorkspaceScope.value = undefined;
  securityWorkspaceEpoch.value++;
  if (!preserveRegistryRequests) registryRequestIdentity.clear();
  registryReviewing.value = [];
  sites.value = []; jobs.value = []; audits.value = []; siteCertificates.value = [];
  auditTerm.value=auditActor.value=auditResult.value="";
  siteTraffic.value = null; overview.value = null; samples.value = [];
  overviewReadError.value = ""; overviewReceivedAt.value = null;
  notifications.value = []; notificationUnread.value = 0;
  runtimes.value = { installed: [], catalog: [] }; softwareApps.value = { catalog: [], status: [] };
  versions.value = {}; explicitRuntimeVersions.value = {};
  appRegistry.value = { catalog: { schema_version: 1, generated_at: "", repository: "", apps: [] }, status: [], source: { source: "", stale: false } };
  registryFreshness.reset(); registryLastCheck.value = undefined; registryChecking.value = false;
  selectedJob.value = null; jobOpen.value = false; createOpen.value = false;
  siteTrafficLoadedAt = 0;
}
type PanelSession = { username: string; csrf: string };
function applyAccess(value: unknown, restoreRegistryRequests = false, session?: PanelSession) {
  if (!validAccessPlan(value) || (session && (!session.username || !session.csrf))) {
    throw new Error("账户授权未正确加载，请重新登录");
  }
  if (session) {
    user.value = session.username;
    csrf.value = session.csrf;
  }
  accessPlan.value = value; clearAccessData(restoreRegistryRequests);
  const actor = (value as AccessPlan & { user_id?: string }).user_id || "";
  registryRequestIdentity.bind(actor, restoreRegistryRequests);
  loadRegistrySecurityRequests();
  bindSecurityWorkspace();
  if (!canOpenView(value, view.value)) view.value = value.menu_ids[0] || "account";
}
async function permittedRead<T>(path: string): Promise<T | undefined> {
  if (!canReadPath(accessPlan.value, path)) return undefined;
  const epoch = accessEpoch, session = csrf.value;
  const result = await timedPanelRead<T>(path);
  return epoch === accessEpoch && session === csrf.value ? result : undefined;
}
const accountManager = ref<InstanceType<typeof AccountManager> | null>(null);
const databaseManager = ref<InstanceType<typeof DatabaseManager> | null>(null);
const certificateManager = ref<InstanceType<typeof CertificateManager> | null>(
  null,
);
const monitoringManager = ref<InstanceType<typeof MonitoringManager> | null>(
  null,
);
const scheduleManager = ref<InstanceType<typeof ScheduleManager> | null>(null);
const backupManager = ref<InstanceType<typeof BackupManager> | null>(null);
const panelAccessManager = ref<InstanceType<typeof PanelAccessManager> | null>(
  null,
);
const notificationManager = ref<InstanceType<typeof NotificationManager> | null>(null);
const fileManager = ref<InstanceType<typeof FileManager> | null>(null);
const pendingDiskDirectory = ref<{ path: string; epoch: number }>();
const securityManager = ref<InstanceType<typeof SecurityManager> | null>(null);
const terminalManager = ref<InstanceType<typeof TerminalManager> | null>(null);
const dockerManager = ref<InstanceType<typeof DockerManager> | null>(null);
type DockerWorkspace = { id: string; target: string; name: string };
const pendingDockerOpen = ref<{ app?: DockerWorkspace; epoch: number }>();
const redisManager = ref<InstanceType<typeof RedisManager> | null>(null);
const pendingRedisOpen = ref<number | null>(null);
const pendingPHPOpen = ref<{ id: string; epoch: number; initialTab: "overview" | "extensions" | "versions" }>();
const pendingMySQLOpen = ref<{ id: string; epoch: number }>();
const mariadbManager = ref<InstanceType<typeof MariaDBManager> | null>(null);
const nodeManager = ref<InstanceType<typeof NodeManager> | null>(null);
async function manualRefresh() {
  if (view.value === "docker") { await dockerManager.value?.refresh(); await refresh(); }
  else if (view.value === "account") await accountManager.value?.refresh();
  else if (view.value === "monitor") await monitoringManager.value?.refresh();
  else if (view.value === "schedules") await scheduleManager.value?.refresh();
  else if (view.value === "backups") await backupManager.value?.refresh();
  else if (view.value === "panel-access") {
    if (settingsTab.value === "notice") await notificationManager.value?.refresh();
    else await panelAccessManager.value?.refresh();
  }
  else if (view.value === "security") await securityManager.value?.refresh();
  else if (view.value === "certificates")
    await certificateManager.value?.refresh();
  else {
    if (view.value === "sites") await loadSiteTraffic(true);
    await refresh(view.value === "runtimes");
  }
}
const otpCode = ref(""),
  accountChanging = ref(false);
const username = ref("admin"),
  password = ref(""),
  bootstrap = ref(""),
  view = ref("overview"),
  sidebar = ref(false);
const { isMobile: navigationIsMobile, sidebarElement, menuButtonElement, sidebarInert, backgroundInert, openNavigation, closeNavigation } = useMobileNavigation(sidebar);

const settingsTab = ref("basic");
const canConfigureOutbound = computed(() => validAccessPlan(accessPlan.value) && accessPlan.value.role === "admin" && canOpenView(accessPlan.value, "panel-access"));
const outboundNotificationsAPI = computed(() => {
  const epoch = accessEpoch, session = csrf.value, account = user.value;
  return scopeWorkspaceAPI(api, () => epoch === accessEpoch && session === csrf.value && !!session &&
    user.value === account && !!account && !accountChanging.value && canConfigureOutbound.value &&
    view.value === "panel-access" && settingsTab.value === "notice");
});
function openOutboundSettings() {
  if (!user.value || accountChanging.value || !canConfigureOutbound.value) return;
  go("panel-access");
  settingsTab.value = "notice";
}
const theme = ref<"light" | "dark">("light");
const sidebarStyle = ref<"default" | "compact">("default");
const narrowNavigation = ref(window.matchMedia("(max-width: 640px)").matches);
const navigationExpanded = computed(() => narrowNavigation.value ? sidebar.value : sidebarStyle.value !== "compact");
const displayDensity = ref<"comfortable" | "compact">("comfortable");
const searchOpen = ref(false),
  searchText = ref(""),
  searchInput = ref<HTMLInputElement | null>(null);
const overview = ref<Overview | null>(null),
  sites = ref<Site[]>([]),
  siteCertificates = ref<SiteCertificate[]>([]),
  siteTraffic = ref<SiteTraffic | null>(null),
  siteTrafficError = ref(""),
  siteTrafficLoading = ref(false),
  jobs = ref<Job[]>([]),
  audits = ref<Audit[]>([]),
  notifications = ref<PanelNotification[]>([]),
  notificationUnread = ref(0),
  runtimes = ref<Runtimes>({ installed: [], catalog: [] }),
  softwareApps = ref<SoftwareApps>({ catalog: [], status: [] }),
  appRegistry = ref<AppRegistry>({ catalog: { schema_version: 1, generated_at: "", repository: "", apps: [] }, status: [], source: { source: "", stale: false } }),
  registryInstalling = ref<string[]>([]);
type RegistrySecuritySubmission = RegistrySecurityRequest;
const registrySecuritySubmissions=ref(new Map<string,RegistrySecuritySubmission>());
const registrySecurityBusy=ref(new Set<string>()),registrySecurityReady=ref(false),registrySecurityError=ref("");
const pendingRegistrySecurity=(id:string)=>registrySecurityPending(registrySecuritySubmissions.value.get(id));
const registrySecurityStorageKey=()=>`panel:${panelBase()}:registry-security:v1:${user.value}`;
function loadRegistrySecurityRequests(){
  registrySecurityReady.value=false;registrySecurityError.value="";
  try{if(!user.value)throw Error("当前账号尚未核对");const raw=sessionStorage.getItem(registrySecurityStorageKey());registrySecuritySubmissions.value=new Map((raw?readRegistrySecurityRequests(raw,user.value):[]).map(item=>[item.target,item]));registrySecurityReady.value=true;}
  catch(e){registrySecurityError.value=e instanceof Error?e.message:"安全软件原请求记录读取失败";}
}
function saveRegistrySecurityRequests(){
  const raw=encodeRegistrySecurityRequests([...registrySecuritySubmissions.value.values()],user.value);
  sessionStorage.setItem(registrySecurityStorageKey(),raw);
  if(sessionStorage.getItem(registrySecurityStorageKey())!==raw)throw Error("安全软件原请求记录无法读回，未继续提交");
}
const overviewTrend=ref<InstanceType<typeof OverviewTrend>>()
const samples = ref<{ cpu: number | null; memory: number | null; time: number }[]>([]),
  query = ref(""),
  siteStatusFilter = ref("all"),
  sitePHPFilter = ref("all"),
  siteExpiryOnly = ref(false),
  sitePage = ref(1),
  sitePageSize = ref(10),
  creating = ref(false),
  createOpen = ref(false),
  siteName = ref(""),
  slug = ref(""),
  primaryDomain = ref("");
const siteRecoveryRequired = ref(false);
const siteCreateRequests = ref<InstanceType<typeof SiteCreateRequests>>();
const selectedJob = ref<Job | null>(null),
  jobOpen = ref(false),
  configOpen = ref(false),
  siteConfig = ref({ path: "", content: "" }),
  loadingConfig = ref(false);
const versions = ref<Record<string, string>>({
  nginx: "nginx-1.30.4",
  apache: "apache-2.4.68",
  php: "php-8.4.25",
  mysql: "mysql-8.4.11",
  mariadb: "mariadb-11.8.9",
  redis: "redis-8.2.10",
  node: "node-24.21.0",
  docker: "docker-debian-26.1.5",
});
const explicitRuntimeVersions = ref<Record<string, string>>({});

function applyRuntimeChoices(value: Runtimes) {
    const next = reconcileRuntimeChoices(value, versions.value, explicitRuntimeVersions.value);
    versions.value = next.selected;
    explicitRuntimeVersions.value = next.explicit;
}

function rememberRuntimeVersion(family: string) {
    explicitRuntimeVersions.value = { ...explicitRuntimeVersions.value, [family]: versions.value[family] };
    applyRuntimeChoices(runtimes.value);
}

const storeCategory = ref("all"), storeSearch = ref(""), storeStatus = ref("all");
const storeSort = ref("recommended");
const themeMarket=ref(false)
const storeView = ref<"browse" | "installed">("browse");
const storeInstalledSearch = ref("");
const storeDetailsID = ref("");
const storeDetailsOpen = ref(false);
const storeDetailsApp = computed(() => appRegistry.value.catalog.apps.find(app => app.id === storeDetailsID.value));
function showStoreDetails(app: RegistryApp) {
  if (registryStoreInstalled(app)) {
    openRegistryApp(app);
    return;
  }
  storeDetailsID.value = app.id;
  storeDetailsOpen.value = true;
}
const showReferenceRuntimeCards = computed(() =>
  appRegistry.value.catalog.apps.length === 0 && storeCategory.value === "recommended" && !storeSearch.value.trim() && !["updates", "unavailable"].includes(storeStatus.value),
);
function showAllStoreApps() {
  storeCategory.value = "all";
  storeSearch.value = "";
  storeStatus.value = "all";
  storeSort.value = "recommended";
}
async function openStoreJob(id: string) {
  try { await revealJob(id); }
  catch (e) { ElMessage.error((e as Error).message); }
}
const storeFamilies: Record<string, string[]> = {
  web: ["nginx", "apache", "php"],
  database: ["mysql", "mariadb", "redis"],
  monitoring: [],
  tools: ["docker", "node"],
};
type BuiltInStoreApp = { id: string; family: string; name: string; category: string; page: string; description: string; tags: readonly string[]; templateId?: string };
const builtInStoreApps: readonly BuiltInStoreApp[] = [
  { id: "database-admin", family: "mysql", name: "数据库管理中心", category: "database", page: "databases", description: "管理 MySQL 与 MariaDB 实例、数据库、账号权限、SQL 导入、备份和恢复。", tags: ["数据库", "权限", "备份恢复"] },
  { id: "server-monitor", family: "monitoring", name: "服务器监控", category: "monitoring", page: "monitor", description: "读取真实 CPU、内存、磁盘、网络、进程、数据库和站点指标。", tags: ["资源趋势", "进程", "阈值告警"] },
  { id: "memcached-template", family: "memcached", name: "Memcached 缓存", category: "cache", page: "runtimes", templateId: "memcached-cache", description: "使用官方固定版本镜像创建受管实例，只监听主机回环端口。", tags: ["1.6.45", "128 MB", "Docker 模板"] },
  { id: "sftp-manager", family: "sftp", name: "站点 SFTP 管理", category: "tools", page: "files", description: "为受管站点创建隔离的 OpenSSH SFTP 账号，支持改密、停启和删除。", tags: ["目录隔离", "一次性密码", "无 Shell"] },
  { id: "backup-center", family: "backup", name: "备份与恢复", category: "tools", page: "backups", description: "集中备份站点和数据库，支持校验、下载、恢复及失败回滚。", tags: ["站点备份", "数据库备份", "恢复校验"] },
  { id: "task-scheduler", family: "scheduler", name: "计划任务", category: "tools", page: "schedules", description: "按固定周期执行受控备份和维护任务，保留每次执行结果。", tags: ["定时执行", "结果记录", "保留策略"] },
];
function openBuiltInStoreApp(app: BuiltInStoreApp) {
  if (app.templateId) void dockerManager.value?.openTemplate(app.templateId);
  else go(app.page);
}
const filteredBuiltInApps = computed(() => {
  const term = normalizeStoreSearch(storeSearch.value);
  if (storeCategory.value === "recommended" && !term) return [];
  if (["unavailable", "updates"].includes(storeStatus.value)) return [];
  const items = builtInStoreApps.filter((app) => {
    if (appRegistry.value.catalog.apps.length && app.id === "memcached-template") return false;
    if (!["recommended", "all", app.category].includes(storeCategory.value)) return false;
    if (storeStatus.value === "installed" && app.templateId) return false;
    if (storeStatus.value === "installable" && !app.templateId) return false;
    return !term || normalizeStoreSearch(`${app.name} ${app.description} ${app.tags.join(" ")}`).includes(term);
  });
  if (storeSort.value === "name") return [...items].sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
  return storeSort.value === "recommended" ? sortStoreSearchResults(items, term, app => [app.name, app.id]) : items;
});
const filteredCatalog = computed(() => {
  // Runtime version selection is not a signed application update signal.
  if (storeStatus.value === "updates") return [];
  if (appRegistry.value.catalog.apps.length && !showReferenceRuntimeCards.value) return [];
  const term = normalizeStoreSearch(storeSearch.value);
  const items = runtimes.value.catalog.filter((rt) => {
    if (storeCategory.value !== "recommended" && storeCategory.value !== "all" && !storeFamilies[storeCategory.value]?.includes(rt.family)) return false;
    if (term && !normalizeStoreSearch(`${rt.name} ${rt.family} ${rt.description} ${(rt.versions || []).join(" ")}`).includes(term)) return false;
    const installed = runtimeInstalled(versions.value[rt.family] || "");
    if (storeStatus.value === "installed" && !installed) return false;
    if (storeStatus.value === "installable" && (installed || rt.state !== "available")) return false;
    if (storeStatus.value === "unavailable" && rt.state === "available") return false;
    return true;
  });
  if (storeSort.value === "name") items.sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
  if (storeSort.value === "installed") items.sort((a, b) => Number(runtimeInstalled(versions.value[b.family] || "")) - Number(runtimeInstalled(versions.value[a.family] || "")));
  return storeSort.value === "recommended" ? sortStoreSearchResults(items, term, rt => [rt.name, rt.family]) : items;
});
const softwareStatus = (id: string) => uniqueSoftwareStatus(softwareApps.value.status, id);
const softwareState = (id: string) => softwareInstallState(softwareStatus(id));

const hasSecurityRecovery = (id: string) => id === "system-hardening" || id === "intrusion-prevention";
const securityRecoveryBlocked = (id: string) => hasSecurityRecovery(id) && (!softwareStatus(id)?.recovery || softwareStatus(id)?.recovery?.blocked !== false);
const securityRecoveryLabel = (id: string) => softwareStatus(id)?.recovery?.state === "applying" ? "正在处理" : "恢复待核对";
function openRegistryRecovery(app: RegistryApp) {
  const software = softwareApps.value.catalog.find(item => item.id === app.target);
  if (software) openSoftwareApp(software);
}
const softwareManager = ref<InstanceType<typeof SecurityAppManager> | null>(null);
const securityWorkspaceEpoch = ref(0);
const wafPageVisited = ref(false), wafInitialTarget = ref("");
function openNginxWaf(target = "") {
  if (!securityWorkspaceScope.value || !canOpenView(accessPlan.value, "nginx-waf")) {
    ElMessage.error("当前账户没有防火墙管理权限。");
    return;
  }
  wafInitialTarget.value = target;
  go("nginx-waf");
}

const securityWorkspaceScope = shallowRef<{
    actor: string;
    api: typeof api;
    install: typeof queueSoftwareInstall;
    job: typeof lifecycleJob;
}>();

function bindSecurityWorkspace() {
    wafPageVisited.value = false;
    wafInitialTarget.value = "";
    const epoch = accessEpoch, session = csrf.value, account = user.value;
    const current = () => !appModuleScopeDisposed && epoch === accessEpoch && session === csrf.value &&
        !!session && !!account && user.value === account && !accountChanging.value && validAccessPlan(accessPlan.value) && accessPlan.value.role === "admin";
    securityWorkspaceScope.value = {
        actor: (accessPlan.value as (AccessPlan & {
            user_id?: string;
        }) | null)?.user_id || "",
        api: scopeWorkspaceAPI(api, current),
        install: scopeWorkspaceOperation(queueSoftwareInstall, current),
        job: scopeWorkspaceOperation(async (id: string) => {
            await refresh();
            if (!current())
                throw new Error("账户已改变，未打开旧账户的安全软件任务");
            await revealJob(id, current);
        }, current),
    };
}

async function replaceAccountSession(value: {
    username: string;
    csrf: string;
}) {
    user.value = value.username;
    csrf.value = value.csrf;
    clearAccessData(true);
    const epoch = accessEpoch, session = csrf.value;
    try {
        const me = await api<AccessPlan & {
            username: string;
            csrf: string;
        }>("/me");
        if (epoch !== accessEpoch || session !== csrf.value || !user.value)
            return;
        if (me.username !== value.username || me.csrf !== session)
            throw new Error("新会话身份尚未核实，请重新登录");
        applyAccess(me, true);
        bindSecurityWorkspace();
        void refresh();
    }
    catch (cause) {
        if (epoch !== accessEpoch || session !== csrf.value)
            return;
        user.value = "";
        csrf.value = "";
        accessPlan.value = null;
        clearAccessData(true);
        authError.value = cause instanceof Error ? cause.message : "新会话授权尚未核实，请重新登录";
    }
}

const banPolicyOpening = ref(false);
async function openSSHBanPolicy() {
  if (banPolicyOpening.value) return;
  const epoch = accessEpoch;
  const onSecurityPage = () => view.value === "security" || (view.value === "panel-access" && settingsTab.value === "security");
  banPolicyOpening.value = true;
  try {
    const [apps, bans] = await Promise.all([api<SoftwareApps>("/software"), api<BanStatus>("/security/fail2ban")]);
    if (epoch !== accessEpoch || !onSecurityPage()) return;
    const app = apps.catalog.find(item => item.id === "intrusion-prevention");
    const current = apps.status.find(item => item.id === "intrusion-prevention");
    if (!app || !current) throw new Error("防入侵软件信息尚未核对，请刷新后重试");
    const actualPolicy = intrusionPolicyFromStatus(bans);
    softwareApps.value = apps;
    await nextTick();
    if (epoch !== accessEpoch || !onSecurityPage()) return;
    if (!softwareManager.value) throw new Error("防护设置界面尚未就绪，请重试");
    softwareManager.value.show(app, current, "", actualPolicy);
  } catch (e) {
    if (epoch === accessEpoch && onSecurityPage()) ElMessage.error((e as Error).message);
  } finally { banPolicyOpening.value = false; }
}
const appModuleManager = ref<InstanceType<typeof AppModuleManager> | null>(null);
const appModuleComponent = shallowRef<typeof AppModuleManager>();

const appModuleLoading = ref(false), appModuleLoadError = ref(""), appModuleLoadTarget = ref("");

const appModuleReloadRequired = ref(false);

const appModuleLoader = new DeferredWorkspace(async () => (await import("./AppModuleManager.vue")).default);

let appModuleScopeDisposed = false;

const appModuleAPI = shallowRef(scopeWorkspaceAPI(api, () => false));

const appModuleInstall = shallowRef(scopeWorkspaceOperation(queueSoftwareInstall, () => false));

const appModuleJob = shallowRef(scopeWorkspaceOperation(lifecycleJob, () => false));

function cancelAppModuleLoad() {
    appModuleLoader.reset();
    appModuleLoading.value = false;
    appModuleLoadError.value = "";
    appModuleLoadTarget.value = "";
    appModuleReloadRequired.value = false;
}

function reloadAppModuleWorkspace() {
    if (!appModuleReloadRequired.value || !appModuleLoadError.value || appModuleLoading.value)
        return;
    cancelAppModuleLoad();
    // Explicit user action only. Never persist an app/operation intent or
    // automatically replay an installation, update, or configuration request.
    window.location.reload();
}

async function openAppModule(id: string) {
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(id) || !user.value || !canOpenAppModule(accessPlan.value, id)) {
    ElMessage.error("当前账户不能打开该应用，请核对授权后重试"); return;
  }
  const ticket = appModuleLoader.begin(), epoch = accessEpoch, session = csrf.value;
  const current = () => appModuleLoader.current(ticket) && epoch === accessEpoch && session === csrf.value && !!user.value && canOpenAppModule(accessPlan.value, id);
  appModuleLoading.value = true; appModuleLoadError.value = ""; appModuleLoadTarget.value = id;
  appModuleReloadRequired.value = false;
  try {
    const component = await appModuleLoader.load(ticket);
    if (!component || !current()) return;
    if (!appModuleComponent.value) {
      const scopeCurrent = () => !appModuleScopeDisposed && epoch === accessEpoch && session === csrf.value && !!user.value;
      appModuleAPI.value = scopeWorkspaceAPI(api, scopeCurrent);
      appModuleInstall.value = scopeWorkspaceOperation(queueSoftwareInstall, scopeCurrent);
      appModuleJob.value = scopeWorkspaceOperation(async (job: string) => {
        await refresh();
        if (!scopeCurrent()) throw new Error("账户已改变，未打开旧账户任务");
        await revealJob(job, scopeCurrent);
      }, scopeCurrent);
    }
    appModuleComponent.value = component;
    await nextTick();
    if (!current()) return;
    if (!appModuleManager.value) throw new Error("应用界面未完成挂载，请重试");
    appModuleLoading.value = false;
    await appModuleManager.value.show(id);
  } catch (cause) {
    if (current()) {
      appModuleReloadRequired.value = cause instanceof WorkspaceCodeLoadError;
      const detail = cause instanceof Error ? cause.message.slice(0, 512) : "界面读取未完成";
      appModuleLoadError.value = `应用 ${id} 的界面未打开：${detail}。这次打开界面的操作没有提交安装、更新或配置变更。`;
    }
  } finally { if (current()) appModuleLoading.value = false; }
}

function openSoftwareApp(app: SecurityAppCatalogItem) {
  const manager = softwareManagerKind(app);
  if (manager === "security" && (!securityWorkspaceScope.value || accountChanging.value || !user.value || !canOpenAppModule(accessPlan.value, app.id))) {
    ElMessage.error("当前账户不能打开该安全软件，请核对授权后重试"); return;
  }
  if (app.id === "nginx-waf") openNginxWaf();
  else if (manager === "security") softwareManager.value?.show(app, softwareStatus(app.id));
  else if (manager === "module") void openAppModule(app.id);
  else ElMessage.error("当前面板没有该应用的管理界面，请升级面板后重试");
}
function prepareNginxWaf(target: string) { openNginxWaf(target); }
function installSoftwareApp(app: SecurityAppCatalogItem) {
  if (app.id === "nginx-waf") { openNginxWaf(); return; }
  if (softwareState(app.id) === "unknown") {
    ElMessage.warning("安装状态尚未核对；已保留原记录，仅打开状态页，不提交安装");
    openSoftwareApp(app); return;
  }
  if (softwareManagerKind(app) === "security") {
    if (!securityWorkspaceScope.value || accountChanging.value || !user.value || !canOpenAppModule(accessPlan.value, app.id)) {
      ElMessage.error("当前账户不能安装该安全软件，请核对授权后重试"); return;
    }
    void softwareManager.value?.install(app, softwareStatus(app.id));
  }
  else openSoftwareApp(app);
}
function signedRegistrySecurityApp(app: RegistryApp): boolean {
  return app.provider === "panel-module" && isSecuritySoftware(app.target) &&
    app.id === (app.target === "intrusion-prevention" ? "anti-intrusion" : app.target);
}
function newRegistrySecuritySubmission(
  app: RegistryApp,
  action: RegistrySecuritySubmission["action"],
  settings?: Record<string, unknown>,
  reviewPackage = false,
): RegistrySecuritySubmission {
  return {
    format:1,key: randomId(),actor:user.value, appID: app.id, target: app.target as RegistrySecurityRequest["target"], name: registryName(app), action,state:"prepared",job:"",error:"",closed:false,
    body: {
      expected_version: app.version,
      expected_sha256: app.sha256,
      ...(reviewPackage ? { review_package: true } : {}),
      ...(settings === undefined ? {} : { settings: JSON.parse(JSON.stringify(settings)) }),
    },
  };
}
async function submitRegistrySecurity(submission: RegistrySecuritySubmission): Promise<string> {
  if(!registrySecurityReady.value||submission.actor!==user.value)throw Error("请先重新读取并核对当前账号的安全软件原请求");
  encodeRegistrySecurityRequests([submission],user.value);
  const {target,key}=submission,current=registrySecuritySubmissions.value.get(target);
  if(registrySecurityBusy.value.has(target)||(pendingRegistrySecurity(target)&&current?.key!==key))throw Error("请先在软件商店核对该软件的原请求");
  const epoch=accessEpoch;
  if(current?.key!==key)registrySecuritySubmissions.value.set(target,submission);
  const original=registrySecuritySubmissions.value.get(target)!;
  const active=()=>epoch===accessEpoch&&original.actor===user.value&&registrySecuritySubmissions.value.get(target)===original;
  registrySecurityBusy.value.add(target);
  try{
    const job=await dispatchRegistrySecurityRequest(original,{active,save:()=>{if(!active())throw Error("会话或原请求已改变");saveRegistrySecurityRequests();},post:(path,body,requestKey)=>api(path,"POST",body,requestKey)});
    if(!active()||!job)throw Error("会话已变化，请在原账号的任务中心核对");
    registrySecurityError.value="";return job;
  }catch(error){if(active())registrySecurityError.value=error instanceof Error?error.message:"软件原请求待核对";throw error;}
  finally{if(epoch===accessEpoch)registrySecurityBusy.value.delete(target);}
}
async function resumeRegistrySecurity(submission: RegistrySecuritySubmission) {
  if(!pendingRegistrySecurity(submission.target)||registrySecurityBusy.value.has(submission.target)||!registrySecurityReady.value)return;
  const epoch=accessEpoch,key=submission.key;
  try{
    await ElMessageBox.confirm("沿用原请求编号、版本、包摘要和配置。已登记时返回原任务；尚未到达时会首次登记，不会重试任务本身或改用当前目录的新版本。","核对安全软件原请求",{confirmButtonText:"按原请求继续",cancelButtonText:"取消"});
    if(epoch!==accessEpoch||registrySecuritySubmissions.value.get(submission.target)?.key!==key)return;
    const me=await api<{username:string}>("/me");if(epoch!==accessEpoch||me.username!==submission.actor)throw Error("当前账号与原请求不一致");
    const job=await submitRegistrySecurity(submission);if(epoch!==accessEpoch)return;await revealJob(job);void refresh();
  }catch(error){if(epoch===accessEpoch&&error instanceof Error)ElMessage.error(error.message);}
}
async function closeRegistrySecurity(submission: RegistrySecuritySubmission){
  if(!pendingRegistrySecurity(submission.target)||registrySecurityBusy.value.has(submission.target))return;
  const epoch=accessEpoch;
  try{await ElMessageBox.confirm("只结束本页后续提交，不取消服务器任务。原请求可能已经登记；新建请求可能产生另一任务。请保留原编号并先核对任务中心。","结束安全软件后续提交",{confirmButtonText:"保留记录并结束",cancelButtonText:"返回核对"});if(epoch!==accessEpoch||registrySecuritySubmissions.value.get(submission.target)!==submission)return;const previous=submission.closed;submission.closed=true;try{saveRegistrySecurityRequests();}catch(e){submission.closed=previous;throw e;}}
  catch(error){if(epoch===accessEpoch&&error instanceof Error)ElMessage.error(error.message);}
}
async function queueSoftwareInstall(id: string, settings: Record<string, unknown> = {}): Promise<string> {
  if (softwareState(id) === "unknown") throw new Error("安装状态尚未核对；未提交安装");
  if (isSecuritySoftware(id) && (!registrySecurityReady.value || pendingRegistrySecurity(id))) throw new Error("请先在软件商店核对该软件的原请求。");
  const software = softwareApps.value.catalog.find(item => item.id === id);
  if (!software || !softwareManagerKind(software)) throw new Error("当前面板没有该应用的已审核处理器");
  if (securityRecoveryBlocked(id)) throw new Error(softwareStatus(id)?.recovery?.detail || "恢复状态尚未核对，请刷新后重试");
  const app = appRegistry.value.catalog.apps.find(item => item.provider === "panel-module" && item.target === id);
  let result: { job_id: string };
  if (app) {
    const status = registryStatus(app.id);
    if (appRegistry.value.source.stale) throw new Error("仓库目录尚未核对，请检查更新后重试");
    if (app.stage !== "ready" || status?.supported === false || status?.state_known === false) throw new Error(status?.compatibility_detail || "当前应用尚不满足安装条件，请刷新状态");
    if (signedRegistrySecurityApp(app)) {
      return submitRegistrySecurity(newRegistrySecuritySubmission(app, "install", settings));
    }
    result = await api<{ job_id: string }>(`/app-registry/${app.id}/install`, "POST", { settings, expected_version: app.version, expected_sha256: app.sha256 });
  } else {
    // Offline fallback may use only handlers already compiled into this panel.
    result = await api<{ job_id: string }>(`/software/${id}/install`, "POST", { settings });
  }
  return result.job_id;
}
const filteredSoftwareApps = computed(() => {
  if (appRegistry.value.catalog.apps.length) return [];
  const term = normalizeStoreSearch(storeSearch.value);
  if (storeCategory.value === "recommended" && !term) return [];
  if (["updates", "unavailable"].includes(storeStatus.value)) return [];
  const items = softwareApps.value.catalog.filter((app) => {
    const catalogID = app.id === "intrusion-prevention" ? "anti-intrusion" : app.id === "mobile-pwa" ? "mobile" : app.id;
    if (["deployment", "professional"].includes(storeCategory.value) && app.category !== storeCategory.value) return false;
    if (!["recommended", "all", "deployment", "professional"].includes(storeCategory.value) && registryStoreCategory({ id: catalogID }) !== storeCategory.value) return false;
    const status = softwareStatus(app.id);
    if (term && !normalizeStoreSearch(`${app.name} ${app.family} ${app.description} ${app.capabilities.join(" ")}`).includes(term)) return false;
    const state = softwareInstallState(status);
    if (storeStatus.value === "installed" && state !== "installed") return false;
    if (storeStatus.value === "installable" && state !== "absent") return false;
    if (storeStatus.value === "unavailable") return false;
    return true;
  });
  if (storeSort.value === "name") items.sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
  if (storeSort.value === "installed") items.sort((a, b) => Number(softwareState(b.id) === "installed") - Number(softwareState(a.id) === "installed"));
  return storeSort.value === "recommended" ? sortStoreSearchResults(items, term, app => [app.name, app.id, app.family]) : items;
});
const registryStatus = (id: string) => appRegistry.value.status.find((item) => item.id === id);
const dockerEntry = computed(() => appRegistry.value.catalog.apps.find(app => app.id === "docker-manager" && app.manage_route === "docker"));
const dockerInstallable = computed(() => {
  const status = registryStatus("docker-manager"), app = dockerEntry.value;
  return !!app && !!status?.state_known && !status.installed && !storeInstallDisabled(app) && canReadPath(accessPlan.value, "/app-registry");
});
// The catalog reads an installation receipt only. Pair it with the full
// software observation from this refresh, never a previous successful poll.
const verifiedBalance = shallowRef<RegistryStatus>();
const balanceReceipt = computed(() => {
  const status = registryStatus("load-balance");
  if (appRegistry.value.source.stale === false && status?.state_known === true && status.installed === true &&
      status.health_pending === true && status.installed_version === streamVersion &&
      appRegistry.value.status.filter(row => row.id === "load-balance").length === 1) return status;
});
const canCheckStream = computed(() => {
  const access = accessPlan.value as (AccessPlan & { user_id?: string }) | null;
  return !!balanceReceipt.value && !accountChanging.value && access?.host_admin === true &&
    streamFullAdmin(access, access.user_id || "");
});
const registryName = (app: RegistryApp) => registryModuleName(app, softwareApps.value.catalog);
function registryCardLabel(app: RegistryApp) {
  const status = registryStatus(app.id);
  if (securityRecoveryBlocked(app.target)) return securityRecoveryLabel(app.target);
  if (status?.state_known === false) return '状态待核对';
  if (status?.installed) {
    if (status.healthy || status === verifiedBalance.value) return '已安装';
    if (status.health_pending) return '已安装 · 运行待核对';
    return status.compose_stopped ? '已停止' : '待核对';
  }
  if (app.stage === 'ready') {
    if (status?.supported === false) return registryUnavailableLabel(status);
    return registryComposeNotice(app.provider, status)?.label || '可安装';
  }
  return app.stage === 'integration' ? '接入中' : '实现中';
}
const registryVerifiedPackages = computed(() => appRegistry.value.status.filter(item => item.package_verified).length);
const registryChecking = ref(false);
const registryUpdates = computed(() => appRegistry.value.status.filter(item => item.update_available).length);
function applyRegistryRead(ticket: RegistryReadTicket, result: AppRegistry): boolean {
    const accepted = registryFreshness.complete(ticket, result);
    if (!accepted)
        return false;
    appRegistry.value = accepted;
    registryLastCheck.value = registryFreshness.lastSuccessfulCheck();
    return true;
}

function failRegistryRead(ticket: RegistryReadTicket, message: string): boolean {
    const accepted = registryFreshness.failure(ticket, appRegistry.value, message);
    if (!accepted)
        return false;
    verifiedBalance.value = undefined;
    appRegistry.value = accepted;
    registryLastCheck.value = registryFreshness.lastSuccessfulCheck();
    return true;
}

function checkRegistryUpdates() {
  if (registryChecking.value || refreshQueue?.forceRegistry) return;
  void refresh(true);
}
async function reviewRegistryRequest(pending: RegistryPendingRequest) {
  if (registryReviewing.value.includes(pending.key)) return;
  registryReviewing.value = [...registryReviewing.value, pending.key];
  const epoch = accessEpoch;
  try {
    const result = await api<RegistryRequestOutcome>(`/app-registry/${pending.app}/requests/${pending.key}`);
    if (epoch !== accessEpoch) return;
    const finished = registryRequestIdentity.observe(pending, result);
    if (finished) ElMessage.success(result.state === 'closed_without_submission' ? "原请求已安全关闭且未入队，可以修改配置后提交新请求" : `原任务已明确${result.state === 'succeeded' ? '完成' : '失败'}；如需再次安装，请明确提交新任务`);
    else ElMessage.warning(result.state_known ? `原任务状态：${states[result.state] || result.state}；未重复安装` : "原任务结果仍未知，已保留原请求；未重复安装");
    if (result.provider === "compose") {
      const app = appRegistry.value.catalog.apps.find(item => item.id === pending.app && item.provider === "compose");
      openStoreDockerWorkspace(app && { id: app.id, target: app.target, name: registryName(app) });
    }
    else if (result.job_id) await revealJob(result.job_id);
    await refresh();
  } catch (e) { if (epoch === accessEpoch) ElMessage.error((e as Error).message); }
  finally { if (epoch === accessEpoch) registryReviewing.value = registryReviewing.value.filter(key => key !== pending.key); }
}
async function closeUnsubmittedRegistryRequest(pending: RegistryPendingRequest) {
  if (pending.job || registryReviewing.value.includes(pending.key)) return;
  registryReviewing.value = [...registryReviewing.value, pending.key];
  const epoch = accessEpoch;
  try {
    const result = await api<RegistryRequestOutcome>(`/app-registry/${pending.app}/requests/${pending.key}/close`, "POST", {
      action: pending.action, expected_version: pending.version, expected_sha256: pending.sha256,
    });
    if (epoch !== accessEpoch) return;
    registryRequestIdentity.observe(pending, result);
    ElMessage.success("原请求已安全关闭且未入队；迟到的旧请求也不能入队，可修改配置后重新提交");
  } catch (e) { if (epoch === accessEpoch) ElMessage.error((e as Error).message); }
  finally { if (epoch === accessEpoch) registryReviewing.value = registryReviewing.value.filter(key => key !== pending.key); }
}
async function openMemcachedHistory(app: RegistryApp) {
  if (app.id !== "memcached") return;
  if (app.version === "1.6.45-compat4" || registryStatus(app.id)?.instances?.some(v=>v.version==="1.6.45-compat4")) {
    if (!memcachedUnixManager.value) { ElMessage.info("缓存管理界面正在加载；未提交操作"); return; }
    await memcachedUnixManager.value.open(app,"history"); return;
  }
  const manager = memcachedHistory.value;
  if (!manager) { ElMessage.info("记录界面尚在加载；未提交任何更新"); return; }
  await manager.open(registryStatus(app.id)?.instances || []);
}
async function updateRegistryApp(app: RegistryApp) {
  if ((signedRegistrySecurityApp(app) && !registrySecurityReady.value) || pendingRegistrySecurity(app.target)) { ElMessage.warning("请先在软件商店核对该软件的原请求。"); return; }
  if (securityRecoveryBlocked(app.target)) { ElMessage.warning(softwareStatus(app.target)?.recovery?.detail || "安全软件恢复状态尚未核对"); return; }
  const status = registryStatus(app.id);
  if (registryManualUpdateReview(status)) { ElMessage.warning(status?.update_detail || "请先核对原运行环境和迁移方案；未提交更新"); return; }
  if (appRegistry.value.source.stale) { ElMessage.warning("请先完成应用目录检查，再提交更新"); return; }
  if (!status?.update_supported) { ElMessage.warning(status?.update_detail || "请先核对应用版本"); return; }
  if (status.update_kind === "compose-parallel") {
    await installRegistryApp(app, true);
    return;
  }
  if (app.id === "memcached" && status.update_kind === "memcached-original") {
    const manager = memcachedAppUpdate.value;
    if (!manager) { ElMessage.info("更新界面尚在加载，请稍后再打开；尚未提交更新"); return; }
    await manager.open(app, status.instances || []);
    return;
  }
  registryInstalling.value = [...registryInstalling.value, app.id];
  try {
    const job = signedRegistrySecurityApp(app)
      ? await submitRegistrySecurity(newRegistrySecuritySubmission(app, "update", undefined, status.waf_package_review === true))
      : (await api<{ job_id: string }>(`/app-registry/${app.id}/update`, "POST", { expected_version: app.version, expected_sha256: app.sha256 })).job_id;
    await refresh();
    await revealJob(job);
    ElMessage.success(status.waf_package_review ? "已提交 WAF 规则核对，成功后登记签名应用包" : status.update_kind === "runtime-package-review" ? `${app.name} 应用包核对/安装任务已提交；成功完成后才记录版本` : `${app.name} 更新任务已提交；成功完成后才记录新版本`);
  } catch (e) { ElMessage.error((e as Error).message); }
  finally { registryInstalling.value = registryInstalling.value.filter(id => id !== app.id); }
}
const storeCategoryLabels = [
  ["all", "全部应用"], ["web", "运行环境"], ["database", "数据库"], ["building", "建站与工具"],
  ["protection", "安全与监控"], ["tools", "开发与运维"], ["system", "系统组件"],
] as const;
const storeCategoryCounts = computed(() => {
  const registered = appRegistry.value.catalog.apps;
  const apps = registered.length
    ? registered.map(registryStoreCategory)
    : runtimes.value.catalog.map(rt => Object.keys(storeFamilies).find(key => storeFamilies[key].includes(rt.family)) ?? "system");
  return storeCategoryLabels.map(([id, label]) => ({
    id, label, count: id === "all" ? apps.length : apps.filter(category => category === id).length,
  }));
});
const canManageRegistryNginxIngress = computed(() =>
  canReadPath(accessPlan.value, "/runtimes/nginx/inspection") && !!verifiedRegistryNginxIngress(runtimes.value));
const filteredRegistryApps = computed(() => {
  if (showReferenceRuntimeCards.value) return [];
  const term = normalizeStoreSearch(storeSearch.value);
  const items = appRegistry.value.catalog.apps.filter((app) => {
    if (storeCategory.value === "recommended" && storeStatus.value !== "updates" && (app.stage !== "ready" || app.risk === "eol") && !term) return false;
    if (["deployment", "professional"].includes(storeCategory.value) && app.category !== storeCategory.value) return false;
    if (!["recommended", "all", "deployment", "professional"].includes(storeCategory.value) && registryStoreCategory(app) !== storeCategory.value) return false;
    const localName = softwareApps.value.catalog.find(item => item.id === app.target)?.name || "";
    if (term && !normalizeStoreSearch(`${app.name} ${localName} ${app.id} ${app.summary} ${app.capabilities.join(" ")}`).includes(term)
      && !normalizeStoreSearch(registryName(app)).includes(term)) return false;
    const status = registryStatus(app.id);
    if (storeStatus.value === "installed" && !status?.installed &&
        !(app.id === "nginx" && app.provider === "runtime" && canManageRegistryNginxIngress.value)) return false;
    if (storeStatus.value === "updates" && !status?.update_available) return false;
    const composeNotice = registryComposeNotice(app.provider, status);
    if (storeStatus.value === "installable" && (status?.installed || app.stage !== "ready" || status?.supported === false || composeNotice)) return false;
    if (storeStatus.value === "unavailable" && app.stage === "ready" && status?.supported !== false && !composeNotice) return false;
    return true;
  });
  if (storeSort.value === "name") items.sort((a, b) => registryName(a).localeCompare(registryName(b), "zh-CN"));
  if (storeSort.value === "installed") items.sort((a, b) => Number(Boolean(registryStatus(b.id)?.installed)) - Number(Boolean(registryStatus(a.id)?.installed)));
  if (storeSort.value === "recommended" && storeStatus.value === "all" && storeCategory.value === "all" && !term)
    return items.sort((a, b) => storeAppPriority(a.id) - storeAppPriority(b.id));
  return storeSort.value === "recommended" ? sortStoreSearchResults(items, term, app => [
    registryName(app), app.name, app.id, softwareApps.value.catalog.find(item => item.id === app.target)?.name || "",
  ]) : items;
});
function openRegistryApp(app: RegistryApp) {
  if (app.id === "nginx" && app.provider === "runtime") {
    if (!canReadPath(accessPlan.value, "/runtimes/nginx/inspection")) return;
    nginxManager.value?.inspect();
    return;
  }
  if (app.provider === "runtime" && (app.id === "mysql" || /^php-8[0-5]$/.test(app.id))) {
    openStoreRuntimeSettings(app);
    return;
  }
  if (app.id === "redis" && app.provider === "runtime") {
    if (!canOpenView(accessPlan.value, "databases")) return;
    pendingRedisOpen.value = accessEpoch;
    if (view.value !== "runtimes" && view.value !== "databases") go("databases");
    return;
  }
 if (app.id === "apache") { void apacheRuntimeManager.value?.open(); return; }
  if (app.id === "memcached" && (app.version === "1.6.45-compat4" || registryStatus(app.id)?.instances?.some(v=>v.version==="1.6.45-compat4"))) {
    if (!memcachedUnixManager.value) { ElMessage.info("缓存管理界面正在加载；未提交操作"); return; }
    void memcachedUnixManager.value.open(app);return;
  }
  if (app.provider === "panel-module") {
    const software = softwareApps.value.catalog.find(item => item.id === app.target);
    if (software) openSoftwareApp(software);
    else if (!isSecuritySoftware(app.target)) void openAppModule(app.target);
    else ElMessage.warning("安全软件目录尚未加载，请刷新后重试");
  }
  else if (app.provider === "compose") {
    openStoreDockerWorkspace({ id: app.id, target: app.target, name: registryName(app) });
  }
  else if (app.manage_route === "docker") openStoreDockerWorkspace();
  else go(app.manage_route || "runtimes");
}
function openRegistryUpdateReview(app: RegistryApp) {
  const status = registryStatus(app.id);
  if (app.id !== "docker-manager" || status?.update_kind !== "runtime-host-review") {
    openRegistryApp(app);
    return;
  }
  const current = appRegistry.value.catalog.apps.find(row => row.id === app.id);
  if (appRegistry.value.source.stale || !status.state_known || !status.update_available ||
      current?.version !== app.version || current.sha256 !== app.sha256 || status.latest_version !== app.version) {
    ElMessage.warning("请重新检查签名应用目录和 Docker 宿主状态");
    return;
  }
  dockerManager.value?.openHostReview(app.version, status.target_runtime_version);
}
async function installRegistryApp(app: RegistryApp, parallel = false) {
  const status = registryStatus(app.id);
  if (parallel && (!status?.update_supported || status.update_kind !== "compose-parallel")) return;
  if (status?.state_known === false) { ElMessage.warning("当前安装状态尚未确认，请刷新后再试"); return; }
  if (status?.installed && !parallel) {
    openRegistryApp(app);
    return;
  }
  if (status?.supported === false) { ElMessage.warning(status.compatibility_detail || "该应用不支持当前系统或 CPU 架构"); return; }
  const composeNotice = registryComposeNotice(app.provider, status);
  if (composeNotice) { ElMessage.warning(composeNotice.detail); return; }
  if (app.stage !== "ready") {
    ElMessage.warning(app.stage === "integration" ? "该应用正在接入安装器" : "该功能正在实现中");
    return;
  }
  if (app.provider === "panel-module") {
    openRegistryApp(app);
    return;
  }
  if (app.id === "memcached" && app.provider === "compose" && app.version === "1.6.45-compat4") {
    if (!memcachedUnixManager.value) { ElMessage.info("缓存安装界面正在加载；未提交安装"); return; }
    await memcachedUnixManager.value.open(app,"install");return;
  }
  const body: Record<string, unknown> = { expected_version: app.version, expected_sha256: app.sha256 };
  try {
    if (app.id === "phpmyadmin" && app.provider === "compose") {
      const epoch = accessEpoch;
      let servers: PhpMyAdminServer[] = [];
      let localUnavailable = false;
      if (accessPlan.value?.role === "admin" && canOpenView(accessPlan.value, "databases")) {
        try {
          const result = await api<{ servers: (PhpMyAdminServer & { status: string })[] }>("/databases");
          servers = result.servers.filter(server => server.status === "running" && /^[0-9a-f]{32}$/.test(server.id));
        } catch { localUnavailable = true; }
      }
      if (epoch !== accessEpoch) return;
      const answer = await confirmPhpMyAdminInstall(composeHostPortSettings(app.target).preferred, servers, localUnavailable, parallel);
      if (epoch !== accessEpoch) return;
      body.host_port = answer.hostPort;
      if (answer.serverID) body.settings = { mysql_server_id: answer.serverID };
    } else if (app.provider === "compose") {
      const ports = composeHostPortSettings(app.target);
      const preferred = parallel && app.target === "mongodb-8038" ? 27018 : ports.preferred;
      const range = `请输入 1024–${ports.max} 之间的本机端口。`;
      const answer = await ElMessageBox.prompt(
        `应用只会绑定到主机回环地址。${range}${ports.detail}${parallel ? " 新容器使用独立数据卷，旧容器继续运行。" : ""}`,
        `安装 ${app.name}`,
        {
          inputValue: String(preferred),
          inputValidator: (value: string) => isComposeHostPort(app.target, Number(value)) || range,
          confirmButtonText: "验签并安装",
          cancelButtonText: "取消",
        },
      );
      body.host_port = Number(answer.value);
    } else {
      await ElMessageBox.confirm(`面板将从云栈官方 GitHub 仓库拉取 ${app.name} ${app.version} 清单，验证 Ed25519 目录签名和应用包 SHA-256 后再执行受限安装。`, `安装 ${app.name}`, {
        confirmButtonText: "验签并安装",
        cancelButtonText: "取消",
        type: app.risk === "privileged" ? "warning" : "info",
      });
    }
    registryInstalling.value = [...registryInstalling.value, app.id];
    const result = await api<{ job_id?: string }>(`/app-registry/${app.id}/install`, "POST", body);
    await refresh();
    if (result.job_id && app.provider !== "compose") await revealJob(result.job_id);
    else if (app.provider === "compose") openStoreDockerWorkspace({ id: app.id, target: app.target, name: registryName(app) });
    ElMessage.success(`${app.name} 安装任务已提交`);
  } catch (e) {
    if (e instanceof Error && e.message !== "cancel") ElMessage.error(e.message);
  } finally {
    registryInstalling.value = registryInstalling.value.filter((id) => id !== app.id);
  }
}
const showPanelRuntime = computed(() =>
  ["recommended", "all", "tools"].includes(storeCategory.value) &&
  ["all", "installed"].includes(storeStatus.value) &&
  (!normalizeStoreSearch(storeSearch.value) || normalizeStoreSearch("云栈面板 panel 运维").includes(normalizeStoreSearch(storeSearch.value))),
);
const fileSiteID = ref("");
const settingsOpen = ref(false),
  settingsSiteID = ref(""),
  settingsInitialTab = ref("basic");
function openSiteSettings(id: string, tab = "basic") {
  settingsSiteID.value = id;
  settingsInitialTab.value = tab;
  settingsOpen.value = true;
}
function openStatisticsSiteLogs(id: string) {
  if (!canReadPath(accessPlan.value, `/sites/${id}/logs`) || !sites.value.some(site => site.id === id)) return;
  openSiteSettings(id, "logs");
}
const batchSSLOpen = ref(false),
  selectedSiteIDs = ref<string[]>([]);
const siteArchivesOpen = ref(false);
const websiteOverviewOpen = ref(false);
function siteMoreCommand(command: string) {
  if (command === "archives") siteArchivesOpen.value = true;
  else go(command);
}
function selectVisibleSites(checked: boolean) {
  const ids = new Set(selectedSiteIDs.value);
  for (const site of pagedSites.value) checked ? ids.add(site.id) : ids.delete(site.id);
  selectedSiteIDs.value = [...ids];
}
const createPHP = ref("");
const createPHPManager = ref<"dynamic" | "ondemand">("dynamic");
const phpOpen = ref(false),
  phpTarget = ref<Site | null>(null),
  phpSelection = ref(""),
  submittingPHP = ref(false);
const phpPreview = shallowRef<PHPSwitchPreview>();

let phpPreviewEpoch = 0;

function phpSwitchContext(): PHPSwitchContext | null {
    const site = sites.value.find(item => item.id === phpTarget.value?.id);
    if (!phpOpen.value || !site || !accessPlan.value || !["admin", "operator"].includes(accessPlan.value.role) || !canOpenView(accessPlan.value, "sites"))
        return null;
    return { site_id: site.id, release_id: phpSelection.value, current_release_id: site.php_version_id,
        revision: site.settings_revision, access: JSON.stringify(accessPlan.value) };
}

watch(() => JSON.stringify(phpSwitchContext()), () => { phpPreviewEpoch++; phpPreview.value = undefined; }, {flush:"sync"});
const phpSubmissions = ref(new Map<string, { key: string; site: Site; release: string; configSHA: string }>());
const pendingPHPSwitch = computed(() => phpTarget.value && phpSubmissions.value.get(phpTarget.value.id));
const installedPHP = computed(() =>
  runtimes.value.installed.filter(
    (r) => r.family === "php" && r.status === "installed",
  ),
);
const phpSwitchBlockReason = computed(() => {
  const original = phpTarget.value;
  if (!original) return "";
  const current = sites.value.find(site => site.id === original.id);
  if (!current || current.php_version_id !== original.php_version_id ||
      current.settings_revision !== original.settings_revision) {
    return "站点环境已更新，请关闭后重新打开。";
  }
  if (!["running", "stopped"].includes(current.status) || siteBusy(current)) {
    return "请等待该站点的任务处理完成。";
  }
  if (phpSelection.value === (current.php_version_id || "")) {
    return "请选择与当前环境不同的目标。";
  }
  if (phpSelection.value && !installedPHP.value.some(runtime => runtime.id === phpSelection.value)) {
    return "所选 PHP 版本尚未安装。";
  }
  return "";
});
const lifecycleManager = ref<InstanceType<
  typeof RuntimeLifecycleManager
> | null>(null);
const runtimeInstallRequests = ref<InstanceType<typeof RuntimeInstallRequests>>();
const runtimeInstallConfirming = ref(false), runtimeInstallRefreshing = ref(false);
const runtimeInstallBlocked = computed(()=>runtimeInstallConfirming.value || runtimeInstallRefreshing.value || !runtimeInstallRequests.value?.canBegin);
async function runtimeInstallRegistered(ids: string[]) {
  const epoch = accessEpoch; runtimeInstallRefreshing.value=true;
  try { await refresh(); if(epoch !== accessEpoch)return; if(ids.length===1)await revealJob(ids[0]);else go('jobs'); }
  catch(e){if(epoch===accessEpoch)ElMessage.warning(`原安装任务已登记，刷新未完成，请在任务中心核对：${(e as Error).message}`);}
  finally{if(epoch===accessEpoch)runtimeInstallRefreshing.value=false;}
}
async function lifecycleJob(id: string) {
  await refresh();
  await revealJob(id);
}
const extensionManager = ref<InstanceType<typeof PHPExtensionManager> | null>(
  null,
);
const runtimeBusy = (id: string) =>
  jobs.value.some(
    (j) =>
      j.target_id === id &&
      ["queued", "running", "needs_attention"].includes(j.state),
  );
const runtimeInstalled = (id: string) =>
  runtimes.value.installed.some((r) => r.id === id && r.status === "installed");
const runtimeInstallLabels: Record<string, string> = {
  queued: "排队中", running: "安装中", needs_attention: "待核对",
};
function runtimeInstallLabel(id: string) {
  const job = jobs.value.find(item => item.target_id === id && item.kind === "install_runtime");
  return job ? runtimeInstallLabels[job.state] : undefined;
}
function runtimeCardStatus(id: string, available: boolean) {
  const pending = runtimeInstallLabel(id);
  if (pending) return { label: pending, type: pending === "排队中" ? "info" : "warning" } as const;
  if (runtimeInstalled(id)) return { label: "已安装", type: "success" } as const;
  return { label: available ? "可安装" : "待适配", type: "info" } as const;
}
function runtimeCardAction(id: string) {
  return runtimeInstallLabel(id) || (runtimeBusy(id) ? "处理中" : runtimeInstalled(id) ? "版本管理" : "安装");
}
const phpReleaseChoices = computed(() => runtimes.value.catalog.find(row => row.family === "php")?.releases || []);
const phpExposure = computed(() => phpSecurityExposure(phpReleaseChoices.value, runtimes.value.installed, sites.value));
const phpSecurity = (id: string) => phpSecurityFor(phpReleaseChoices.value, id);
function runtimeInstallable(id: string) {
  const catalog = runtimes.value.catalog.find(row => row.releases?.some(release => release.id === id));
  const release = catalog?.releases?.find(row => row.id === id);
  return !!release && (!["php", "apache"].includes(catalog?.family || "") || release.installation_allowed === true);
}
const versionManagerOpen = ref(false), versionManagerFamily = ref(""), versionManagerSelection = ref("");
const versionManagerRuntime = computed(() => runtimes.value.catalog.find(item => item.family === versionManagerFamily.value));
const versionManagerAvailable = computed(() => versionManagerRuntime.value?.releases?.filter(item => !runtimeInstalled(item.id) && runtimeInstallable(item.id) && !runtimeBusy(item.id)) || []);
function openVersionManager(family: string) {
  versionManagerFamily.value = family;
  versionManagerSelection.value = versionManagerAvailable.value[0]?.id || "";
  versionManagerOpen.value = true;
}
function openStoreRuntimeSettings(app: RegistryApp) {
  if (app.id === "mysql") {
    if (!canOpenView(accessPlan.value, "databases")) return;
    const installedVersion = registryStatus(app.id)?.installed_runtime_version;
    const installed = runtimes.value.installed.find(item => item.family === "mysql" && item.version === installedVersion);
    pendingMySQLOpen.value = { id: installed?.id || app.target, epoch: accessEpoch };
    return;
  }
  if (!canReadPath(accessPlan.value, "/runtimes")) return;
  const series = app.id.slice(4);
  const currentVersion = registryStatus(app.id)?.installed_runtime_version;
  const candidates = runtimes.value.installed.filter(item => item.family === "php" &&
    (item.status === "installed" || item.status === "verified_base") &&
    item.version.startsWith(`${series[0]}.${series[1]}.`))
    .sort((a, b) => b.version.localeCompare(a.version, "en", { numeric: true }));
  const selected = candidates.find(item => item.version === currentVersion) ||
    candidates.find(item => item.id === app.target) ||
    candidates[0];
  if (!selected) { ElMessage.warning("未找到该 PHP 分支下可管理的已装版本，请核对运行环境"); return; }
  pendingPHPOpen.value = { id: selected.id, epoch: accessEpoch, initialTab: "versions" };
}
function openRuntimeSettings(family: string, id: string) {
  if (family === "mysql") {
    if (canOpenView(accessPlan.value, "databases")) pendingMySQLOpen.value = { id, epoch: accessEpoch };
  }
  else if (family === "nginx") nginxManager.value?.inspect(id);
  else if (family === "apache") void apacheRuntimeManager.value?.open();
  else if (family === "php") pendingPHPOpen.value = { id, epoch: accessEpoch, initialTab: "extensions" };
  else lifecycleManager.value?.inspect(id);
}
const nginxManager = ref<InstanceType<typeof NginxManager> | null>(null);
type StoreState = "running" | "stopped" | "installed" | "unknown";
type StoreRuntime = Runtimes["installed"][number];
type StoreMySQL = { servers: DatabaseServiceRecord[]; actual: { servers: DatabaseServiceObservation[] } };
type StoreRedis = { id: string; release_id: string; status: string; port: number; php_session_site_id?: string };
type StoreNginx = { selected_id: string; selection_state?: string; service_state: string;
  selection_matches_process: boolean; reload_revision?: string; service_actions?: ("start" | "stop" | "restart")[] };
const storeNginx = ref<StoreNginx>();
const storeMySQL = ref<StoreMySQL>();
const storeRedis = ref<StoreRedis[]>([]);
const storeNginxReloading = ref(false);
let storeRead = 0;
async function readStoreServices() {
  const request = ++storeRead;
  if (view.value !== "runtimes") {
    storeNginx.value = storeMySQL.value = undefined;
    storeRedis.value = [];
    return;
  }
  const jobs = await Promise.allSettled([
    canReadPath(accessPlan.value, "/runtimes/nginx/inspection") ? api<StoreNginx>("/runtimes/nginx/inspection") : undefined,
    canReadPath(accessPlan.value, "/databases") ? api<StoreMySQL>("/databases") : undefined,
    canReadPath(accessPlan.value, "/redis/instances") ? api<{ instances: StoreRedis[] }>("/redis/instances") : undefined,
  ] as const);
  if (request !== storeRead) return;
  storeNginx.value = jobs[0].status === "fulfilled" ? jobs[0].value : undefined;
  storeMySQL.value = jobs[1].status === "fulfilled" ? jobs[1].value : undefined;
  storeRedis.value = jobs[2].status === "fulfilled" && Array.isArray(jobs[2].value?.instances) ? jobs[2].value.instances : [];
}
watch([view, accessPlan, () => runtimes.value.active_nginx], () => { void readStoreServices(); }, { flush: "post" });
const storeCheckedAt = computed(() => {
  const stamp = registryLastCheck.value?.checked_at || appRegistry.value.source.fetched_at;
  return stamp ? formatPanelDateTime(stamp) : undefined;
});
async function refreshStoreView() {
  if (registryChecking.value) return;
  await Promise.allSettled([
    canReadPath(accessPlan.value, "/app-registry") ? checkRegistryUpdates() : refresh(),
    readStoreServices(),
  ]);
}
function runtimeServiceInfo(rt: StoreRuntime): { state: StoreState; listen: string } {
  if (!["installed", "verified_base"].includes(rt.status)) return { state: "unknown", listen: "" };
  if (rt.family === "nginx" && storeNginx.value?.selected_id === rt.id) {
    const read = storeNginx.value;
    if (read.selection_matches_process && read.service_state === "active") return { state: "running", listen: "" };
    if (read.service_state === "inactive") return { state: "stopped", listen: "" };
    return { state: "unknown", listen: "" };
  }
  if (rt.family === "mysql") {
    const inventory = storeMySQL.value;
    const servers = inventory?.servers?.filter(row => row.release_id === rt.id) ?? [];
    const observations = servers.map(server =>
      databaseServiceView(server, inventory?.actual?.servers.find(row => row.id === server.id), !!inventory).state);
    const state = observations.includes("running") ? "running" : observations.length && observations.every(value => value === "stopped") ? "stopped" : "installed";
    return { state, listen: servers.filter(row => row.port > 0).map(row => row.port).join(", ") };
  }
  if (rt.family === "redis") {
    const instances = storeRedis.value.filter(row => row.release_id === rt.id);
    const state = instances.some(row => row.status === "running") ? "running" : instances.length && instances.every(row => row.status === "stopped") ? "stopped" : "installed";
    return { state, listen: instances.map(row => row.port > 0 ? `127.0.0.1:${row.port}` : row.php_session_site_id ? "Unix socket" : "").filter(Boolean).join(", ") };
  }
  return { state: "installed", listen: "" };
}
function registryStoreInstalled(app: RegistryApp) {
  return registryStatus(app.id)?.installed === true ||
    app.id === "nginx" && app.provider === "runtime" && canManageRegistryNginxIngress.value;
}
function storeAppRuntime(app: RegistryApp) {
  if (app.provider !== "runtime") return;
  const status = registryStatus(app.id);
  return runtimes.value.installed.find(rt => rt.id === app.target && rt.version === status?.installed_runtime_version) ??
    (app.id === "nginx" && canManageRegistryNginxIngress.value
      ? runtimes.value.installed.find(rt => rt.id === runtimes.value.active_nginx)
      : runtimes.value.installed.find(rt => rt.id === app.target));
}
function storeAppVersionDetails(app: RegistryApp) {
  return registryVersionLabel(app.provider, app.version, registryStatus(app.id));
}
function storeAppVersion(app: RegistryApp) {
  const status = registryStatus(app.id);
  return status?.installed_runtime_version || status?.installed_package_version ||
    (app.id === "nginx" ? verifiedRegistryNginxIngress(runtimes.value)?.version : undefined) ||
    (status?.installed && status.version_known ? status.installed_version : undefined) || app.version;
}
function storeAppState(app: RegistryApp): StoreState {
  const rt = storeAppRuntime(app);
  if (rt) return runtimeServiceInfo(rt).state;
  const state = registryStatus(app.id);
  if (state && state === verifiedBalance.value) return "installed";
  if (state?.state_known === false || state?.health_pending) return "unknown";
  if (app.provider === "compose" && state?.compose_stopped) return "stopped";
  if (app.provider === "compose" && state?.compose_ready && state.healthy) return "running";
  return state?.installed && state.healthy ? "installed" : "unknown";
}
function storeAppStateLabel(app: RegistryApp) {
  const state = storeAppState(app);
  return state === "running" ? "运行中" : state === "stopped" ? "已停止" : registryCardLabel(app);
}
function registryStoreInstallLabel(app: RegistryApp) {
  if (registryInstalling.value.includes(app.id)) return "验签与提交中";
  if (!registryStatus(app.id)?.installed && registryStatus(app.id)?.supported === false)
    return registryUnavailableLabel(registryStatus(app.id));
  return registryComposeNotice(app.provider, registryStatus(app.id))?.label || "安装";
}
function storeInstallDisabled(app: RegistryApp) {
  const status = registryStatus(app.id);
  return (signedRegistrySecurityApp(app) && !registrySecurityReady.value) ||
    pendingRegistrySecurity(app.target) || securityRecoveryBlocked(app.target) || app.stage !== "ready" ||
    status?.state_known === false || status?.supported === false || !!registryComposeNotice(app.provider, status) ||
    registryInstalling.value.includes(app.id);
}
function storeUpdateDisabled(app: RegistryApp) {
  const status = registryStatus(app.id);
  return (signedRegistrySecurityApp(app) && !registrySecurityReady.value) ||
    pendingRegistrySecurity(app.target) || securityRecoveryBlocked(app.target) || registryInstalling.value.includes(app.id) || appRegistry.value.source.stale || (status?.update_kind === "compose-parallel" && !!registryComposeNotice(app.provider, status)) ||
    ["package-incompatible", "package-unverified", "module-prerequisite"].includes(status?.update_kind || "");
}
function submitStoreUpdate(app: RegistryApp) {
  const status = registryStatus(app.id);
  if (storeUpdateDisabled(app) || status?.update_available !== true) return;
  if (status.update_supported) void updateRegistryApp(app);
  else if (registryManualUpdateReview(status)) openRegistryUpdateReview(app);
  else ElMessage.warning(status.update_detail || "请先升级面板");
}
async function reloadStoreNginx() {
  if (storeNginxReloading.value || !storeNginx.value?.reload_revision || !nginxManager.value) return;
  storeNginxReloading.value = true;
  try { await nginxManager.value.openReload(); }
  finally {
    storeNginxReloading.value = false;
    void readStoreServices();
  }
}
function canRetireStoreRuntime(rt?: StoreRuntime) {
  return !!rt && unscopedAdministrator.value && rt.id !== "nginx-system" && rt.family !== "docker" &&
    rt.status === "installed" && !runtimeBusy(rt.id);
}
function storeAppMenu(app: RegistryApp, action: string) {
  if (action === "recovery") openRegistryRecovery(app);
  if (action === "info") { storeDetailsID.value = app.id; storeDetailsOpen.value = true; }
  if (action === "retire") {
    const rt = storeAppRuntime(app);
    if (rt && canRetireStoreRuntime(rt)) void lifecycleManager.value?.retire(rt.id);
  }
}
const storeInstalledRows = computed(() => {
  const catalog = appRegistry.value.catalog.apps;
  const releases = runtimes.value.installed.map(rt => {
    const entry = catalog.find(app => app.provider === "runtime" && storeAppRuntime(app)?.id === rt.id);
    return {
      id: rt.id, name: runtimes.value.catalog.find(item => item.family === rt.family)?.name || rt.family,
      family: rt.family,
      version: rt.id === "nginx-system" ? verifiedRegistryNginxIngress(runtimes.value)?.version || rt.version : rt.version,
      ...runtimeServiceInfo(rt), path: rt.binary?.replace(/\/(?:bin|sbin)\/[^/]+$/, "") || "", runtime: rt,
      app: entry ? { entry, update: registryStatus(entry.id)?.update_available === true } : undefined,
      update: entry ? registryStatus(entry.id)?.update_available === true : false,
    };
  });
  const modules = catalog.filter(app => app.provider !== "runtime" && registryStoreInstalled(app)).map(app => ({
    id: `app:${app.id}`, name: registryName(app), family: app.id, version: storeAppVersion(app), state: storeAppState(app),
    listen: "", path: "", runtime: undefined, app: { entry: app, update: registryStatus(app.id)?.update_available === true },
    update: registryStatus(app.id)?.update_available === true,
  }));
  const query = normalizeStoreSearch(storeInstalledSearch.value);
  if (!query) return [...releases, ...modules];
  const matches = (row: { name: string; id: string; version: string }) =>
    normalizeStoreSearch(`${row.name} ${row.id} ${row.version}`).includes(query);
  const families = new Set(releases.filter(matches).map(row => row.family));
  return [...releases.filter(row => families.has(row.family)), ...modules.filter(matches)];
});
function openInstalledSoftware(id: string, versions = false) {
  const row = storeInstalledRows.value.find(item => item.id === id);
  if (row?.runtime?.family === "php" && canReadPath(accessPlan.value, "/runtimes"))
    pendingPHPOpen.value = { id: row.runtime.id, epoch: accessEpoch, initialTab: "versions" };
  else if (versions && row?.runtime?.family === "nginx") {
    if (canReadPath(accessPlan.value, "/runtimes/nginx/inspection"))
      void nginxManager.value?.inspect(id, "versions");
  } else if (versions && row?.runtime?.family === "mysql") openRuntimeSettings("mysql", id);
  else if (row?.app) openRegistryApp(row.app.entry);
  else if (row?.runtime) openRuntimeSettings(row.runtime.family, row.runtime.id);
}
async function installedSoftwareMenu(id: string, action: string) {
  const row = storeInstalledRows.value.find(item => item.id === id);
  if (!row) return;
  if (action === "info" && row.app) storeAppMenu(row.app.entry, "info");
  if (action === "references" && row.runtime) void lifecycleManager.value?.inspect(row.runtime.id);
  if (action === "retire" && row.runtime && canRetireStoreRuntime(row.runtime)) void lifecycleManager.value?.retire(row.runtime.id);
  if (action === "copy" && row.path) {
    try { await navigator.clipboard.writeText(row.path); ElMessage.success("已复制安装路径"); }
    catch (cause) { ElMessage.error((cause as Error).message); }
  }
}
async function installPHPVersionFromManager(id: string) {
  if (runtimeInstallBlocked.value || runtimeInstalled(id) || !runtimeInstallable(id) || !id.startsWith("php-8.")) return;
  versions.value.php = id;
  await installRuntime("php");
}
async function installSelectedVersion() {
  if(runtimeInstallBlocked.value)return;
  const family = versionManagerFamily.value, id = versionManagerSelection.value;
  if (!versionManagerAvailable.value.some(item => item.id === id)) return;
  versions.value[family] = id;
  versionManagerOpen.value = false;
  await installRuntime(family);
}
async function installRuntime(family: string) {
  const id = versions.value[family];
  const release = runtimes.value.catalog.find(r => r.family === family)?.releases?.find(r => r.id === id);
  if (!release || runtimeInstalled(id) || runtimeBusy(id) || runtimeInstallConfirming.value) return;
  if (!runtimeInstallable(id)) { ElMessage.warning("该精确版本不允许新安装；历史运行环境保留，请选择维护版本"); return; }
  if (!runtimeInstallRequests.value?.canBegin) { ElMessage.warning("请先在软件商店核对原安装请求"); return; }
  const epoch=accessEpoch;runtimeInstallConfirming.value=true;
  try {
    await ElMessageBox.confirm(
      `安装 ${{ php: "PHP", mysql: "MySQL", mariadb: "MariaDB", docker: "Docker", redis: "Redis", node: "Node.js", nginx: "Nginx", apache: "Apache" }[family] || family} ${release.version}。${family === "docker" ? "使用 Debian 签名仓库中的固定 Engine 与 Compose 软件包。" : ["node", "mariadb"].includes(family) ? "使用官方架构二进制并校验 SHA-256。" : "使用固定官方源码并校验 SHA-256。安装后可以单独选择生效范围。"}`,
      "安装运行环境", { confirmButtonText: "开始安装", cancelButtonText: "取消" },
    );
    if(epoch!==accessEpoch || runtimeInstalled(id) || runtimeBusy(id))return;
    if(!runtimeInstallRequests.value)throw Error("软件商店已离开，未提交安装");
    await runtimeInstallRequests.value.submit(`${family} ${release.version}`,'single',[id]);
  } catch(e) { if(epoch===accessEpoch && e instanceof Error)ElMessage.error(e.message); }
  finally { if(epoch===accessEpoch)runtimeInstallConfirming.value=false; }
}
async function installBundle(name: string, families: string[]) {
  if(runtimeInstallConfirming.value)return;
  if(!runtimeInstallRequests.value?.canBegin){ElMessage.warning("请先在软件商店核对原安装请求");return;}
  const selected=families.map(family=>{const id=versions.value[family];const catalog=runtimes.value.catalog.find(item=>item.family===family);const release=catalog?.releases?.find(item=>item.id===id);return release?{family,id,version:release.version,name:catalog?.name||family}:null;}).filter((item):item is NonNullable<typeof item>=>!!item);
  if(selected.length!==families.length){ElMessage.error("组合中有版本尚未进入可安装目录，请重新选择");return;}
  const releases=selected.filter(item=>!runtimeInstalled(item.id));
  if(!releases.length){ElMessage.success(`${name} 所需运行环境均已安装`);return;}
  const epoch=accessEpoch;runtimeInstallConfirming.value=true;
  try {
    await ElMessageBox.confirm(`将按当前选择安装：${releases.map(item=>`${item.name} ${item.version}`).join('、')}。任务会进入安全安装队列并逐项校验。`,`一键安装 ${name}`,{confirmButtonText:"开始安装",cancelButtonText:"取消"});
    if(epoch!==accessEpoch)return;
    if(!runtimeInstallRequests.value)throw Error("软件商店已离开，未提交安装");
    await runtimeInstallRequests.value.submit(name,'bundle',selected.map(item=>item.id));
  }catch(e){if(epoch===accessEpoch&&e instanceof Error)ElMessage.error(e.message);}
  finally{if(epoch===accessEpoch)runtimeInstallConfirming.value=false;}
}
async function activateNginx(id: string) {
  try {
    await ElMessageBox.confirm(
      "这会切换全机网站入口。先核对全部网站和模块，再重启 Nginx 并逐站验证；失败将恢复原版本。切换期间新连接可能短暂重试。",
      "切换 Nginx 入口",
      {
        confirmButtonText: "预检并切换",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    const result = await api<{ job_id: string }>(
      "/runtimes/nginx/switch",
      "POST",
      { release_id: id },
    );
    await refresh();
    await revealJob(result.job_id);
  } catch (e) {
    if (e instanceof Error) ElMessage.error(e.message);
  }
}
function choosePHP(site: Site) {
  if (submittingPHP.value) return;
  const pending = phpSubmissions.value.get(site.id);
  phpTarget.value = pending?.site ?? site;
  phpSelection.value = pending?.release ?? site.php_version_id ?? "";
  phpOpen.value = true;
}
async function readPHPPreview() {
    const context = phpSwitchContext(), epoch = phpPreviewEpoch;
    if (!context)
        throw Error("网站或账户权限已变化，请重新打开 PHP 切换");
    const value = await api<unknown>(`/sites/${context.site_id}/php/preview`, "POST", { release_id: context.release_id });
    if (epoch !== phpPreviewEpoch || !samePHPSwitchContext(context, phpSwitchContext()))
        throw Error("PHP 选择或网站状态已变化，原预览已失效");
    const preview = parsePHPSwitchPreview(value, context);
    phpPreview.value = preview;
    return { context, preview, epoch };
}

async function previewPHP() {
    if (submittingPHP.value)
        return;
    submittingPHP.value = true;
    try {
        await readPHPPreview();
    }
    catch (e) {
        ElMessage.error((e as Error).message);
    }
    finally {
        submittingPHP.value = false;
    }
}

async function switchPHP() {
  const site = phpTarget.value;
  const pending = pendingPHPSwitch.value;
  if (!site || submittingPHP.value || (!pending && phpSwitchBlockReason.value)) return;
  const epoch = accessEpoch;
  submittingPHP.value = true;
  try {
    let submission = pending;
    if (!submission) {
      const {context, preview, epoch: previewEpoch} = await readPHPPreview();
      if (epoch !== accessEpoch || previewEpoch !== phpPreviewEpoch || !samePHPSwitchContext(context, phpSwitchContext())) throw Error("网站状态已变化，请重新预览");
      submission = Object.freeze({key: randomId(), site: {...site}, release: context.release_id, configSHA: preview.config_sha});
      phpSubmissions.value.set(site.id, submission);
    }
    const result = await api<{ job_id: string }>(
      `/sites/${site.id}/php`,
      "POST",
      {
        release_id: submission.release,
        expected_release_id: submission.site.php_version_id || "",
        expected_settings_revision: submission.site.settings_revision,
        expected_config_sha: submission.configSHA,
      },
      submission.key,
    );
    if (epoch !== accessEpoch) return;
    if (!/^[a-f0-9]{32}$/.test(result.job_id)) throw new Error("面板未返回可核对的任务编号。");
    phpSubmissions.value.delete(site.id);
    phpOpen.value = false;
    await refresh();
    await revealJob(result.job_id);
  } catch (e) {
    if (epoch !== accessEpoch) return;
    if (e instanceof PanelResponseError && [400, 403, 409].includes(e.status)) phpSubmissions.value.delete(site.id);
    ElMessage.error((e as Error).message);
  } finally {
    if (epoch === accessEpoch) submittingPHP.value = false;
  }
}

const allNav = [
  { key: "overview", label: "概览", icon: Odometer },
  { key: "sites", label: "网站", icon: Monitor },
  { key: "databases", label: "数据库", icon: Connection },
  { key: "docker", label: "Docker", icon: Grid },
  { key: "files", label: "文件", icon: Folder },
  { key: "security", label: "安全", icon: Lock },
  { key: "nginx-waf", label: "网站防火墙", icon: FullScreen },
  { key: "runtimes", label: "软件商店", icon: Grid },
  { key: "schedules", label: "计划任务", icon: Calendar },
  { key: "monitor", label: "监控", icon: DataLine },
  { key: "terminal", label: "终端", icon: Platform },
  { key: "panel-access", label: "面板设置", icon: Setting },
  { key: "audit", label: "日志", icon: Tickets },
  { key: "system-tools", label: "系统工具", icon: Tools },
];
const nav = computed(() => allNav.filter(item => canOpenView(accessPlan.value, item.key)));
const panelVersion = import.meta.env.VITE_PANEL_VERSION || "0.1.0-dev";
const frontendReleaseStatus = shallowRef<FrontendReleaseStatus>({ kind: "idle" });

const frontendReleaseWatch = new FrontendReleaseWatch({
    // Go's FileServer redirects /index.html to ./; use the canonical document
    // URL directly, and refuse redirects instead of following arbitrary targets.
    indexURL: new URL("./", document.baseURI).href,
    loadedEntry: document.querySelector<HTMLScriptElement>('script[type="module"][src]')?.src || "",
    publish: value => { frontendReleaseStatus.value = value; },
});

function reloadFrontend() { window.location.reload(); }

const runtimeCardTags: Record<string, string[]> = {
  nginx: ["Web 服务", "反向代理", "高性能"],
  apache: ["Web 服务", "开源", "跨平台"],
  mysql: ["数据库", "关系型", "开源"],
  mariadb: ["数据库", "开源", "高性能"],
  redis: ["缓存", "键值存储", "高性能"],
  docker: ["容器", "虚拟化", "DevOps"],
  php: ["开发语言", "Web 开发"],
  node: ["开发环境", "前端工具", "高性能"],
  waf: ["WAF", "Nginx", "请求防护"],
  hardening: ["系统安全", "sysctl", "偏差检测"],
  intrusion: ["Fail2ban", "SSH", "自动封禁"],
};
const pageTitles: Record<string, string> = {
  "nginx-waf": "网站防火墙",
  overview: "服务器总览",
  sites: "网站管理",
  runtimes: "软件商店",
  databases: "数据库管理",
  docker: "Docker",
  files: "文件管理",
  monitor: "系统监控",
  certificates: "SSL 证书",
  "panel-access": "面板设置",
  security: "安全中心",
  schedules: "计划任务",
  backups: "备份管理",
  jobs: "任务中心",
  audit: "操作日志",
  account: "账户安全",
  terminal: "在线终端",
  "system-tools": "系统工具",
};
const title = computed(() => pageTitles[view.value] || "服务器总览");
const siteRuntimeState = (site: Site) => site.runtime?.state || (site.status === "stopped" ? "paused" : site.status === "running" ? "unknown" : site.status);
const siteRuntimeLabels: Record<string, string> = { running: "运行中", paused: "已暂停", service_stopped: "服务停止", unknown: "待检查", provisioning: "配置中", needs_attention: "需处理" };
const siteRuntimeLabel = (site: Site) => siteRuntimeLabels[siteRuntimeState(site)] || "待检查";
const siteRuntimeClass = (site: Site) => siteRuntimeState(site) === "running" ? "site-ok" : siteRuntimeState(site) === "needs_attention" ? "site-alert" : "site-warn";
const runningSiteCount = computed(() => sites.value.filter(site => siteRuntimeState(site) === "running").length);
const pausedSiteCount = computed(() => sites.value.filter(site => site.status === "stopped").length);
const unknownSiteCount = computed(() => sites.value.filter(site => siteRuntimeState(site) === "unknown").length);
const runningSiteSummary = computed(() => !sites.value.length ? "暂无站点" : unknownSiteCount.value ? `${unknownSiteCount.value} 个站点待检查` : `服务运行比例 ${(runningSiteCount.value / sites.value.length * 100).toFixed(1)}%`);
const filteredSites = computed(() =>
  sites.value.filter((s) => {
    const matchesText = (s.name + " " + s.domain + " " + (s.settings?.domains || []).join(" "))
      .toLowerCase().includes(query.value.trim().toLowerCase());
    const matchesStatus = siteStatusFilter.value === "all" ||
      siteRuntimeState(s) === siteStatusFilter.value;
    return matchesText && matchesStatus &&
      (!siteExpiryOnly.value || expiringSites.value.some(site => site.id === s.id)) &&
      (sitePHPFilter.value === "all" ||
        (sitePHPFilter.value === "static" ? !s.php_version_id : s.php_version_id === sitePHPFilter.value));
  }),
);
const siteTableScroll = ref<HTMLElement | null>(null);
const sitePageDraft = ref("1");
const sitePageCount = computed(() => Math.max(1, Math.ceil(filteredSites.value.length / sitePageSize.value)));
const pagedSites = computed(() => filteredSites.value.slice((sitePage.value - 1) * sitePageSize.value, sitePage.value * sitePageSize.value));
const pagedSitesSelected = computed(() => pagedSites.value.filter(site => selectedSiteIDs.value.includes(site.id)).length);
watch([query, siteStatusFilter, sitePHPFilter, siteExpiryOnly, sitePageSize], () => {
  sitePage.value = 1;
  sitePageDraft.value = "1";
  if (siteTableScroll.value) siteTableScroll.value.scrollTop = 0;
});
watch(sitePageCount, (count) => { sitePage.value = Math.min(sitePage.value, count); });
watch(sitePage, (page) => {
  sitePageDraft.value = String(page);
  if (siteTableScroll.value) siteTableScroll.value.scrollTop = 0;
});
function jumpToSitePage() {
  const requested = Number(sitePageDraft.value);
  if (/^\d+$/.test(sitePageDraft.value) && Number.isFinite(requested)) {
    sitePage.value = Math.min(sitePageCount.value, Math.max(1, requested));
  }
  sitePageDraft.value = String(sitePage.value);
}
const sitePHPOptions = computed(() => [...new Set(sites.value.map((s) => s.php_version_id).filter(Boolean))].sort());
const siteCertificate = (site: Site) => siteCertificates.value.find((cert) => cert.id === site.settings?.tls?.certificate_id);
const siteExpiry = (site: Site) => siteCertificate(site)?.not_after || "";
const siteTLSState = (site: Site) => {
  if (!site.settings.tls?.certificate_id) return { label: "未部署", kind: "site-alert" };
  const cert = siteCertificate(site);
  if (!cert) return { label: "需核对", kind: "site-alert" };
  if (cert.status === "expired") return { label: "已过期", kind: "site-alert" };
  if (cert.status === "not_yet_valid") return { label: "未生效", kind: "site-alert" };
  if (cert.status === "expiring") return { label: "即将到期", kind: "site-warn" };
  if (cert.status === "valid") return { label: "已部署", kind: "site-ok" };
  return { label: "需核对", kind: "site-alert" };
};
const siteURL = (site: Site) => site.settings.public_ingress
    ? `${site.settings.tls?.certificate_id ? "https" : "http"}://${site.domain}`
    : `http://${site.domain}:19101`;

const expiringSites = computed(() => sites.value.filter((site) => {
  const expiry = siteExpiry(site);
  return expiry && new Date(expiry).getTime() - Date.now() <= 30 * 86400000;
}));
function filterSiteSummary(mode: "all" | "running" | "paused" | "expiring") {
  query.value = "";
  sitePHPFilter.value = "all";
  siteStatusFilter.value = mode === "running" || mode === "paused" ? mode : "all";
  siteExpiryOnly.value = mode === "expiring";
  sitePage.value = 1;
}
const siteDate = (value: string) => value ? formatPanelDate(value, { year: "numeric", month: "2-digit", day: "2-digit" }).replaceAll("/", "-") : "—";
const siteTodayBytes = (site: Site) => {
  const record = siteTraffic.value?.sites.find((item) => item.id === site.id);
  return record && record.log_available!==false ? `${formatTrafficBytes(record.today_bytes, 1)}${siteTrafficError.value ? '（上次）' : ''}` : "—";
};
const siteTrafficDays = computed(() => siteTraffic.value?.days || []);
const siteTrafficFocus = ref<number | null>(null);

const focusedTrafficDay = computed(() => siteTrafficFocus.value === null ? null : siteTrafficDays.value[siteTrafficFocus.value] || null);

const siteTrafficAmount = (value: number) => value < 1024 ? `${value} B` : value < 1048576 ? `${(value / 1024).toFixed(2)} KB` : value < 1073741824 ? `${(value / 1048576).toFixed(2)} MB` : `${(value / 1073741824).toFixed(2)} GB`;

const siteTrafficMaxBytes = computed(() => Math.max(0, ...siteTrafficDays.value.map(day => day.bytes)));

const siteTrafficUnit = computed(() => siteTrafficMaxBytes.value >= 1073741824 ? { label: "GB", divisor: 1073741824 } : siteTrafficMaxBytes.value >= 1048576 ? { label: "MB", divisor: 1048576 } : siteTrafficMaxBytes.value >= 1024 ? { label: "KB", divisor: 1024 } : { label: "B", divisor: 1 });

const siteTrafficTick = (fraction: number) => {
    const value = siteTrafficMaxBytes.value * fraction / siteTrafficUnit.value.divisor;
    return siteTrafficUnit.value.label === "B" ? Math.round(value).toString() : value.toFixed(value >= 10 ? 1 : 2);
};

const siteTrafficY = (field: "bytes" | "requests", index: number) => {
    const days = siteTrafficDays.value;
    const max = Math.max(1, ...days.map((day) => day[field]));
    return 133 - ((days[index]?.[field] || 0) / max) * 100;
};

const siteTrafficLine = (field: "bytes" | "requests") => {
    const days = siteTrafficDays.value;
    return days.map((_, index) => `${42 + index * 91},${siteTrafficY(field, index)}`).join(" ");
};

const siteReminders = computed(() => {
  const reminders: { title: string; detail: string; severity: string; date: string }[] = [];
  for (const site of sites.value) {
    const cert = siteCertificate(site);
    const expiry = siteExpiry(site);
    if (site.settings.tls?.certificate_id && !cert) reminders.push({ title: site.domain, detail: "SSL 证书记录无法读取", severity: "danger", date: "—" });
    else if (cert?.status === "not_yet_valid") reminders.push({ title: site.domain, detail: "SSL 证书尚未生效", severity: "warning", date: "—" });
    else if (expiry) {
      const days = Math.ceil((new Date(expiry).getTime() - Date.now()) / 86400000);
      if (days <= 30) reminders.push({ title: site.domain, detail: days < 0 ? "SSL 证书已过期" : `SSL 证书将在 ${days} 天后到期`, severity: days < 0 ? "danger" : "warning", date: siteDate(expiry) });
    } else reminders.push({ title: site.domain, detail: "尚未部署 SSL 证书", severity: "info", date: "—" });
  }
  return reminders.sort((a, b) => (a.severity === "danger" ? -1 : a.severity === "warning" ? 0 : 1) - (b.severity === "danger" ? -1 : b.severity === "warning" ? 0 : 1)).slice(0, 5);
});
const pending = computed(
  () =>
    jobs.value.filter((j) => ["queued", "running"].includes(j.state)).length,
);
const jobNames: Record<string,string> = {
acme_certificate: "申请 / 续期证书",
create_site: "创建网站",
configure_site: "更新网站配置",
enable_site: "启用网站",
disable_site: "停用网站",
archive_site: "归档网站",
restore_archive: "恢复归档网站",
install_runtime: "安装运行环境",
docker_metrics_review: "核对 Docker 资源监控应用包",
software_install: "安装安全软件",
software_configure: "更新安全软件配置",
software_uninstall: "卸载安全软件",
software_update: "更新应用版本 · 保留配置",
waf_engine_build: "Nginx WAF 引擎构建",
install_php_extension: "安装 PHP 独立扩展",
switch_php: "切换 PHP 版本",
switch_nginx: "切换 Nginx 入口",
control_nginx: "管理 Nginx 服务",
switch_apache: "切换 Apache 运行版本",
retire_runtime: "卸载运行环境",
restore_runtime: "恢复运行环境",
purge_runtime_copy: "清理恢复副本",
create_instance: "创建 MySQL 实例",
start_instance: "启动 MySQL 实例",
stop_instance: "停止 MySQL 实例",
restart_instance: "重启 MySQL 实例",
change_instance_port: "修改 MySQL 端口",
move_instance_storage: "迁移 MySQL 数据目录",
create_database: "创建数据库",
import_database: "导入 SQL",
overwrite_database: "覆盖导入 SQL",
create_account: "创建数据库账号",
update_account: "修改数据库权限",
rotate_account: "更新数据库账号密码",
enable_account: "启用数据库账号",
disable_account: "停用数据库账号",
quarantine_account: "回收数据库账号",
restore_account: "恢复数据库账号",
quarantine_database: "回收数据库",
recover_database: "恢复回收数据库",
backup_database: "备份数据库",
restore_database: "恢复数据库",
backup_site: "备份网站文件",
restore_site: "恢复网站文件",
migrate_database: "迁移 MySQL 数据库",
statistics_geodata: "已签名离线城市库任务",
network_ids_rulefeed_install: "网络威胁规则库任务",
apache_body_build: "Apache 请求检测引擎构建",
analytics_html_build: "网站分析采集引擎构建"
};
function canRetryJob(job: Pick<Job, "kind" | "state" | "retry_blocked">) {
  return !job.retry_blocked && ["failed", "needs_attention"].includes(job.state) && Object.hasOwn(jobNames, job.kind) && !["statistics_geodata", "network_ids_rulefeed_install", "waf_engine_build", "apache_body_build", "analytics_html_build"].includes(job.kind);
}
function emptyJobSteps(job: Pick<Job, "state">) {
  const states: Record<string, string> = {
    queued: "任务已持久化，等待执行。",
    running: "执行服务正在处理，结果会自动更新。",
    succeeded: "任务记录为已完成；原记录未包含分步骤信息。",
    failed: "任务已失败；保留原错误与证据，不代表仍在执行。",
    needs_attention: "原任务结果待核对；保留原编号与证据，不能据此认定未执行。",
    cancelled: "任务已取消；请核对原记录中已发生的变更，不自动重发。",
  };
  return states[job.state] || "任务状态无法确认；请核对原记录。";
}
const isStoreInstallJob = (job: Job) =>
  job.kind === "install_runtime" || job.kind === "waf_engine_build" || job.kind.startsWith("software_");
const storeInstallQueue = computed(() =>
  jobs.value.filter(job => isStoreInstallJob(job) && (job.state === "queued" || job.state === "running")),
);
function storeQueueStage(job: Job) {
  return job.steps?.at(-1)?.message || (job.state === "running" ? "等待执行器回报步骤" : "等待执行");
}
function jobResult(job: Job) {
  if (job.error) return job.error;
  const step = job.steps?.at(-1)?.message;
  if (step) return step;
  return ({
    queued: "等待执行服务处理",
    running: "执行中，等待步骤回报",
    succeeded: "执行已完成，暂无详细步骤",
    failed: "执行失败，暂无详细错误",
    needs_attention: "结果待核对，请查看任务详情",
    canceled: "任务已取消",
  } as Record<string, string>)[job.state] || "暂无执行结果";
}
const jobTarget = (job: Job) => {
  if (job.kind === "waf_engine_build") return "Nginx 请求体引擎";
  if (job.database_name) return `${job.database_name} · ${job.site_name}`;
  if (job.kind.startsWith("software_")) {
    return softwareApps.value.catalog.find((item) => item.id === job.target_id)?.name || job.target_id;
  }
  return job.site_name || job.target_id;
};
type GlobalSearchResult = {
  key: string;
  category: string;
  label: string;
  detail: string;
  target: string;
  value?: string;
};
const searchResults = computed<GlobalSearchResult[]>(() => {
  const term = searchText.value.trim().toLowerCase();
  const pages = [
    ...nav.value.map((item) => ({ key: item.key, label: item.label })),
    ...["backups", "jobs", "certificates", "account"].filter(key => canOpenView(accessPlan.value, key)).map((key) => ({ key, label: pageTitles[key] })),
  ];
  if (!term) {
    return ["sites", "databases", "files", "runtimes", "schedules", "monitor"].filter(key => canOpenView(accessPlan.value, key)).map((key) => ({
      key: `page:${key}`, category: "常用功能", label: pageTitles[key], detail: "打开管理页面", target: "page", value: key,
    }));
  }
  const results: GlobalSearchResult[] = pages
    .filter((item) => `${item.label} ${item.key}`.toLowerCase().includes(term))
    .map((item) => ({ key: `page:${item.key}`, category: "功能", label: item.label, detail: "打开管理页面", target: "page", value: item.key }));
  for (const site of sites.value) {
    if (`${site.name} ${site.domain} ${(site.settings?.domains || []).join(" ")}`.toLowerCase().includes(term)) {
      results.push({ key: `site:${site.id}`, category: "网站", label: site.name, detail: site.domain, target: "site", value: site.id });
    }
  }
  for (const runtime of runtimes.value.catalog) {
    if (`${runtime.name} ${runtime.family} ${(runtime.versions || []).join(" ")}`.toLowerCase().includes(term)) {
      results.push({ key: `runtime:${runtime.family}`, category: "软件", label: runtime.name, detail: runtime.versions?.join(" / ") || "查看可用版本", target: "runtime", value: runtime.family });
    }
  }
  for (const app of softwareApps.value.catalog) {
    if (`${app.name} ${app.family} ${app.capabilities.join(" ")}`.toLowerCase().includes(term)) results.push({ key: `software:${app.id}`, category: "安全软件", label: app.name, detail: app.description, target: "software", value: app.id });
  }
  for (const job of jobs.value.slice(0, 40)) {
    if (`${jobNames[job.kind] || job.kind} ${jobTarget(job)} ${job.state} ${job.id}`.toLowerCase().includes(term)) {
      results.push({ key: `job:${job.id}`, category: "任务", label: jobNames[job.kind] || job.kind, detail: `${jobTarget(job) || "系统任务"} · ${states[job.state] || job.state}`, target: "job", value: job.id });
    }
  }
  if ("刷新当前页面".includes(term) || "refresh".includes(term)) {
    results.push({ key: "command:refresh", category: "命令", label: "刷新当前页面", detail: pageTitles[view.value] || "当前页面", target: "refresh" });
  }
  if (canManageSites.value && ("创建网站".includes(term) || "新建站点".includes(term))) {
    results.push({ key: "command:create-site", category: "命令", label: "创建网站", detail: "打开新建网站表单", target: "create-site" });
  }
  if (canOpenView(accessPlan.value, "files")) results.push({ key: "file:search", category: "文件", label: `在网站文件中搜索“${searchText.value.trim()}”`, detail: "搜索所选站点的根目录", target: "file", value: searchText.value.trim() });
  return results.slice(0, 14);
});
const states: Record<string, string> = {
  running: "运行中",
  stopped: "已停用",
  provisioning: "创建中",
  needs_attention: "待核对",
  queued: "排队中",
  succeeded: "已完成",
  failed: "失败",
  canceled: "已取消",
  success: "成功",
  denied: "拒绝",
  requested: "已请求",
  submitted: "已提交",
  uncertain: "结果未确认",
};
const label = (s: string) => states[s] || (s==='pending'?'已提交':s);
const rebootAuditActions: Record<string, string> = {
  "host.reboot.authorize": "重启授权",
  "host.reboot.request": "请求重启服务器",
  "host.reboot.command": "发送重启命令",
};
const themeActions:Record<string,string>={'theme.install':'安装主题','theme.update':'更新主题','theme.rollback':'回退主题','theme.uninstall':'卸载主题'}
const auditActionLabel = (action: string) => themeActions[action]||rebootAuditActions[action] || action;
const statusType = (s: string): "success" | "warning" | "danger" | "info" =>
  ["running", "succeeded", "success"].includes(s)
    ? "success"
    : ["failed", "denied"].includes(s)
      ? "danger"
      : ["queued", "provisioning", "needs_attention", "uncertain"].includes(s)
        ? "warning"
        : "info";
const date = (s: string) =>
  formatPanelDateTime(s, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
const bytes = (v?: number | null) =>
  typeof v !== 'number' || !Number.isFinite(v) || v<0 ? '待核对' : v >= 1073741824
    ? (v / 1073741824).toFixed(1) + " GB"
    : v >= 1048576
      ? (v / 1048576).toFixed(0) + " MB"
      : (v / 1024).toFixed(0) + " KB";
const percent = (v: number | null) => v===null?'待核对':v.toFixed(1);
const overviewMetric = (field: 'cpu_percent' | 'memory_percent' | 'disk_percent') => resourcePercent(overview.value?.[field], overview.value?.[field === 'cpu_percent' ? 'cpu_available' : field === 'memory_percent' ? 'memory_available' : 'disk_percent_available'], field === 'cpu_percent');

const uptime = computed(() => {
  const s = overview.value?.uptime_seconds;
  if (typeof s !== "number" || !Number.isFinite(s) || s < 0 || s > Number.MAX_SAFE_INTEGER) return "—";
  const hours = Math.floor((s % 86400) / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  return (s >= 86400 ? Math.floor(s / 86400) + " 天 " : "")
    + hours + " 小时 " + minutes + " 分";
});
const serverSampleTime = computed(() => overview.value?.sampled_at ? formatPanelDateTime(overview.value.sampled_at) : "—");
const overviewReadError = ref("");

const overviewReceivedAt = ref<number | null>(null);

const healthClock = ref({ monotonic: performance.now(), wall: Date.now() });

const healthInput = computed(() => ({
    permitted: canReadPath(accessPlan.value, "/overview"), overview: overview.value,
    readError: overviewReadError.value, receivedAt: overviewReceivedAt.value,
    monotonicNow: healthClock.value.monotonic, wallNow: healthClock.value.wall,
}));

const healthState = computed(() => panelHealthState(healthInput.value));
const sampleIsCurrent = computed(() => panelSampleIsCurrent(healthInput.value));

const series = (field: "cpu" | "memory") => resourceSeries(samples.value.map(s=>s[field]));
const overviewStatus = computed(() => {
  if (!healthInput.value.permitted) return "未授权";
  if (overviewReadError.value) return "读取失败";
  return sampleIsCurrent.value ? "已连接" : "待核对";
});
const go = (key: string) => {
  if (!canOpenView(accessPlan.value, key)) return;
  themeMarket.value=false; const previousView = view.value;
  if (key === "nginx-waf") wafPageVisited.value = true;
  else if (previousView === "nginx-waf") wafInitialTarget.value = "";
  view.value = key;
  query.value = "";
  closeNavigation();
  void nextTick(() => window.scrollTo({ top: 0, left: 0, behavior: "instant" }));
  if (key === "sites") void loadSiteTraffic(true);
  if (key !== previousView && ["sites", "runtimes", "jobs", "audit"].includes(key)) void refresh();
};
// Open only after the async manager has mounted for the same actor and view.
watch([redisManager, view, pendingRedisOpen, () => canOpenView(accessPlan.value, "databases")] as const, ([manager, target, epoch, permitted]) => {
  if (epoch === null) return;
  if (!permitted || (target !== "runtimes" && target !== "databases") || epoch !== accessEpoch) {
    pendingRedisOpen.value = null;
    return;
  }
  if (manager) {
    pendingRedisOpen.value = null;
    void manager.open();
  }
}, { flush: "post" });
function openStoreDockerWorkspace(app?: DockerWorkspace) {
  if (view.value !== "runtimes" || !canOpenAppModule(accessPlan.value, "docker-manager")) return;
  pendingDockerOpen.value = { app, epoch: accessEpoch };
}
watch([dockerManager, view, pendingDockerOpen, () => canOpenAppModule(accessPlan.value, "docker-manager")] as const,
  ([manager, target, request, permitted]) => {
    if (!request) return;
    if (!permitted || target !== "runtimes" || request.epoch !== accessEpoch) {
      pendingDockerOpen.value = undefined;
      return;
    }
    if (manager) {
      pendingDockerOpen.value = undefined;
      void manager.open(request.app);
    }
  }, { flush: "post" });
watch([extensionManager, view, pendingPHPOpen, () => canReadPath(accessPlan.value, "/runtimes")] as const,
  ([manager, target, request, permitted]) => {
    if (!request) return;
    if (!permitted || target !== "runtimes" || request.epoch !== accessEpoch) {
      pendingPHPOpen.value = undefined;
      return;
    }
    if (!manager) return;
    pendingPHPOpen.value = undefined;
    if (runtimes.value.installed.some(runtime => runtime.family === "php" && runtime.id === request.id &&
        (runtime.status === "installed" || runtime.status === "verified_base"))) {
      void manager.inspect(request.id, request.initialTab);
    } else {
      ElMessage.warning("所选 PHP 版本已变化，请刷新后重新打开");
    }
  }, { flush: "post" });
watch([mysqlRuntimeManager, view, pendingMySQLOpen, () => canOpenView(accessPlan.value, "databases")] as const,
  ([manager, target, request, permitted]) => {
    if (!request) return;
    if (!permitted || target !== "runtimes" || request.epoch !== accessEpoch) {
      pendingMySQLOpen.value = undefined;
      return;
    }
    if (manager) {
      pendingMySQLOpen.value = undefined;
      manager.inspect(request.id);
    }
  }, { flush: "post" });
async function openSiteBackup(siteID = "") {
  go("backups");
  await nextTick();
  backupManager.value?.openSiteBackup(siteID);
}
let siteTrafficLoadedAt = 0;
let siteTrafficEpoch = 0;
function resetSiteTraffic() {
  siteTrafficEpoch++;
  siteTraffic.value = null;
  siteTrafficError.value = "";
  siteTrafficLoading.value = false;
  siteTrafficLoadedAt = 0;
}
async function loadSiteTraffic(force = false) {
  if (!user.value || siteTrafficLoading.value || !canReadPath(accessPlan.value, "/sites/traffic")) return;
  if (!force && Date.now() - siteTrafficLoadedAt < 60000) return;
  const epoch = siteTrafficEpoch, actor = user.value;
  siteTrafficLoading.value = true;
  try {
    const traffic = await timedPanelRead<SiteTraffic>("/sites/traffic");
    if (epoch !== siteTrafficEpoch || actor !== user.value) return;
    siteTraffic.value = { ...traffic, days: readSiteTrafficDays(traffic.days) };
    siteTrafficError.value = "";
    siteTrafficLoadedAt = Date.now();
  } catch {
    if (epoch !== siteTrafficEpoch || actor !== user.value) return;
    siteTrafficError.value = "流量数据暂时无法读取，请稍后重试。";
    siteTrafficLoadedAt = 0;
  } finally {
    if (epoch === siteTrafficEpoch) siteTrafficLoading.value = false;
  }
}
const readErrorTitle = computed(() => /http:\/\/executor|\/run\/panel-executor|执行服务连接失败/.test(error.value) ? "服务器数据暂时无法读取，请稍后重试。" : error.value);
function openSearch() {
  searchOpen.value = true;
  void nextTick(() => searchInput.value?.focus());
}
function onGlobalShortcut(event: KeyboardEvent) {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k" && user.value) {
    event.preventDefault();
    openSearch();
  }
}
function setTheme(value: "light" | "dark") {
  theme.value = value;
  document.documentElement.classList.toggle("dark", value === "dark");
  localStorage.setItem("panel-theme", value);
}
function setSidebarStyle(value: "default" | "compact") {
  sidebarStyle.value = value;
  localStorage.setItem("panel-sidebar-style", value);
}
function syncNavigationViewport() {
  narrowNavigation.value = window.matchMedia("(max-width: 640px)").matches;
  if (!narrowNavigation.value) sidebar.value = false;
}
function toggleNavigation() {
  syncNavigationViewport();
  if (narrowNavigation.value) { if (sidebar.value) closeNavigation(); else openNavigation(); }
  else setSidebarStyle(sidebarStyle.value === "compact" ? "default" : "compact");
}
function setDisplayDensity(value: "comfortable" | "compact") {
  displayDensity.value = value;
  localStorage.setItem("panel-display-density", value);
}
async function chooseSearchResult(result: GlobalSearchResult) {
  searchOpen.value = false;
  searchText.value = "";
  if (result.target === "page" && result.value) go(result.value);
  else if (result.target === "site" && result.value) {
    const site = sites.value.find((item) => item.id === result.value);
    go("sites");
    query.value = site?.domain || site?.name || "";
  } else if (result.target === "runtime") {
    storeCategory.value = "all";
    storeStatus.value = "all";
    storeSearch.value = runtimes.value.catalog.find((item) => item.family === result.value)?.name || result.value || "";
    go("runtimes");
  } else if (result.target === "software") {
    storeCategory.value = "all";
    storeStatus.value = "all";
    const registryApp = appRegistry.value.catalog.apps.find(item => item.provider === "panel-module" && item.target === result.value);
    storeSearch.value = registryApp?.name || softwareApps.value.catalog.find((item) => item.id === result.value)?.name || result.value || "";
    go("runtimes");
  }
  else if (result.target === "job" && result.value) {
    const job = jobs.value.find((item) => item.id === result.value);
    go("jobs");
    if (job) openJob(job);
  } else if (result.target === "file" && result.value) {
    go("files");
    await nextTick();
    fileManager.value?.searchFor(result.value);
  } else if (result.target === "refresh") await manualRefresh();
  else if (result.target === "create-site" && canManageSites.value) createOpen.value = true;
}
function submitSearch() {
  const first = searchResults.value[0];
  if (first) void chooseSearchResult(first);
}
const notificationTime = (value: number) =>
  formatPanelDateTime(value * 1000);
async function readNotification(item: PanelNotification) {
  try {
    if (!item.read_at) {
      await api(`/notifications/${item.id}/read`, "POST", {});
      item.read_at = Math.floor(Date.now() / 1000);
      notificationUnread.value = Math.max(0, notificationUnread.value - 1);
    }
    if (item.kind === "schedule") go("schedules");
    else if (item.kind === "remote") go("backups");
    else if (item.kind === "monitor") go("monitor");
    else if (item.kind === "login") go("security");
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
async function readAllNotifications() {
  try {
    await api("/notifications/read-all", "POST", {});
    const now = Math.floor(Date.now() / 1000);
    notifications.value.forEach((item) => (item.read_at ||= now));
    notificationUnread.value = 0;
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
const rabbitMQMigrationManifestSHA = computed(() => {
  if (appRegistry.value.source.stale) return "";
  const item = appRegistry.value.catalog.apps.find(entry =>
    entry.id === "rabbitmq" && entry.target === "rabbitmq-440" && entry.version === "4.4.0-compat1");
  return item?.sha256 || "";
});

async function api<T>(
  path: string,
  method = "GET",
  body?: unknown,
  idempotencyKey?: string,
  signal?: AbortSignal,
): Promise<T> {
  assertFrontendMutationCurrent(frontendReleaseStatus.value, method, path);
  const requestCSRF = csrf.value;
  const requestEpoch = accessEpoch;
  const wire = body === undefined ? undefined : JSON.stringify(body);
  // Only signed-store install/update calls participate. No automatic POST retry
  // and no key reuse for unrelated mutations or an explicitly supplied key.
  const registryTicket = method === "POST" && !idempotencyKey && /^\/app-registry\/[a-z0-9-]{2,64}\/(install|update)$/.test(path)
    ? registryRequestIdentity.begin(path, wire || "") : undefined;
  const r = await fetchPanelResponse(apiURL(path), {
    method,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrf.value,
      ...(method === "POST" ? { "Idempotency-Key": idempotencyKey || registryTicket?.key || randomId() } : {}),
    },
    body: wire,
    ...(signal ? { signal } : {}),
  });
  let data: T;
  try { data = await readJSONResponse<T>(r); }
  catch (failure) {
    if (r.status === 401 && path !== "/login" && requestCSRF === csrf.value && requestEpoch === accessEpoch && !accountChanging.value) {
      user.value = ""; csrf.value = ""; accessPlan.value = null; clearAccessData();
    }
    throw failure;
  }
  if (requestEpoch !== accessEpoch || requestCSRF !== csrf.value) throw new Error("账户会话已改变，未采用旧账户的任务结果");
  if (registryTicket) {
    if (r.status !== 202) throw new Error("安装响应未包含已接受的任务回执；已保留原请求，请核对原任务");
    registryRequestIdentity.accepted(registryTicket, data);
  }
  return data;
}
async function timedPanelRead<T>(path: string): Promise<T> {
  const controller = new AbortController();
  const limit = path.startsWith("/app-registry") || path === "/panel-update/check" ? 30_000 : 12_000;
  const deadline = setTimeout(() => controller.abort(), limit);
  try {
    return await api<T>(path, "GET", undefined, undefined, controller.signal);
  } catch (cause) {
    if (controller.signal.aborted) throw new Error("读取超时，请重试");
    throw cause;
  } finally {
    clearTimeout(deadline);
  }
}

async function checkLoginUpdate(actor: string) {
  if (!canManagePanelUpdates.value) return;
  const epoch = accessEpoch;
  const key = reminderKey(actor);
  resetLoginUpdateReminder(actor);
  try {
    const candidate = await timedPanelRead<unknown>("/panel-update/check");
    if (epoch !== accessEpoch || !canManagePanelUpdates.value) return;
    if (!validUpdateRelease(candidate) || !candidate.update_available) return;
    if (readReminder(localStorage, key + ":ignore") !== candidate.version &&
        readReminder(sessionStorage, key + ":later") !== candidate.version) {
      updateReminder.value = candidate;
    }
  } catch {
    // 手动检查仍可从面板设置使用。
  }
}

function dismissUpdateReminder(action: "ignore" | "later") {
  const candidate = updateReminder.value;
  if (candidate) {
    const key = reminderKey(user.value);
    try { saveReminder(action === "ignore" ? localStorage : sessionStorage, key + ":" + action, candidate.version); } catch {}
  }
  updateReminder.value = null;
}

async function openUpdateFromReminder() {
  const candidate = updateReminder.value;
  if (!candidate || candidate.blocked_reason || !canManagePanelUpdates.value) return;
  const epoch = accessEpoch;
  updateReminder.value = null;
  settingsTab.value = "basic";
  go("panel-access");
  await nextTick();
  if (epoch === accessEpoch && canManagePanelUpdates.value) {
    panelUpdateManager.value?.presentRelease(candidate);
  }
}

const overviewReadGate = new EpochReadGate();

async function refreshOverview() {
    if (!user.value || accountChanging.value || view.value === "account" || !canReadPath(accessPlan.value, "/overview"))
        return;
    const epoch = accessEpoch, session = csrf.value;
    const release = overviewReadGate.acquire(epoch);
    if (!release)
        return;
    try {
        const d = await permittedRead<Overview>("/overview");
        if (!d || epoch !== accessEpoch || session !== csrf.value)
            return;
        overview.value = d;
        overviewReadError.value = "";
        overviewReceivedAt.value = performance.now();
        healthClock.value = { monotonic: performance.now(), wall: Date.now() };
        samples.value = [
            ...samples.value,
            { cpu: resourcePercent(d.cpu_percent, d.cpu_available, true), memory: resourcePercent(d.memory_percent, d.memory_available), time: Date.now() },
        ].slice(-36);
    }
    catch (e) {
        if (epoch === accessEpoch && session === csrf.value)
            overviewReadError.value = (e as Error).message;
    }
    finally {
        release();
    }
}

async function loadOverview() {
  await refreshOverview();
}

type RefreshRun = { epoch: number; promise: Promise<void> };
type QueuedRefresh = RefreshRun & { forceRegistry: boolean };
let refreshRun: RefreshRun | undefined;
let refreshQueue: QueuedRefresh | undefined;

function refresh(forceRegistry = false, background = false): Promise<void> {
  if (!user.value || accountChanging.value || view.value === "account" ||
      (background && document.visibilityState === "hidden")) return Promise.resolve();
  void refreshOverview();
  const epoch = accessEpoch;
  if (refreshRun?.epoch !== epoch) return startRefresh(epoch, forceRegistry, background);
  if (background) return refreshRun.promise;
  if (refreshQueue?.epoch !== epoch) {
    const queued: QueuedRefresh = {
      epoch, forceRegistry,
      promise: refreshRun.promise.then(() => {
        if (refreshQueue === queued) refreshQueue = undefined;
        if (epoch !== accessEpoch || !user.value || accountChanging.value || view.value === "account") return;
        return startRefresh(epoch, queued.forceRegistry, false);
      }),
    };
    refreshQueue = queued;
    return queued.promise;
  }
  refreshQueue.forceRegistry ||= forceRegistry;
  return refreshQueue.promise;
}

function startRefresh(epoch: number, forceRegistry: boolean, background: boolean): Promise<void> {
  const run = {
    epoch,
    promise: refreshData(epoch, forceRegistry, background).finally(() => {
      if (refreshRun === run) refreshRun = undefined;
    }),
  };
  refreshRun = run;
  return run.promise;
}

async function refreshData(epoch: number, forceRegistry: boolean, background: boolean) {
  const page = view.value;
  const now = performance.now();
  const includeInventory = !background || inventoryRefreshGate.due(Date.now());
  const registryTicket = includeInventory && canReadPath(accessPlan.value, "/app-registry")
    ? registryFreshness.begin(forceRegistry ? "check" : "poll") : undefined;
  if (registryTicket?.kind === "check") registryChecking.value = true;
  let observedBalance: SecurityAppStatus | undefined;
  const inventoryErrors: string[] = [];
  let inventoryFailed = false;

  function read<T>(path: string, interval: number, receive: (value: T) => void | Promise<void>, failed?: () => void) {
    if (!canReadPath(accessPlan.value, path)) return;
    if (background && now - (shellReadAt.get(path) ?? -Infinity) < interval) return;
    shellReadAt.set(path, now);
    return permittedRead<T>(path).then(async (value) => {
      if (value === undefined || epoch !== accessEpoch) return;
      await receive(value);
      if (epoch === accessEpoch) shellReadErrors.delete(path);
    }).catch((cause: Error) => {
      if (epoch !== accessEpoch) return;
      failed?.();
      shellReadErrors.set(path, cause.message);
    });
  }

  await Promise.allSettled([
    read<Site[]>("/sites", page === "sites" ? 5_000 : 30_000, (value) => { sites.value = value; }, () => {
      sites.value = sites.value.map(site => site.status === "running"
        ? { ...site, runtime: { state: "unknown", detail: "读取网站状态失败，请刷新后重试" } }
        : site);
    }),
    read<SiteCertificate[]>("/certificates", 30_000, (value) => { siteCertificates.value = value; }),
    ...(page === "sites" ? [loadSiteTraffic()] : []),
    read<Job[]>("/jobs", jobOpen.value || page === "jobs" || jobs.value.some(job => ["queued", "running"].includes(job.state)) ? 5_000 : 15_000, async (value) => {
      if (inventoryJobFinished(jobs.value, value)) void refresh();
      jobs.value = value;
      registryRequestIdentity.terminalJobs(value);
      if (!selectedJob.value) return;
      const id = selectedJob.value.id;
      const found = value.find(item => item.id === id);
      if (found) selectedJob.value = found;
      else if (jobOpen.value) {
        const latest = await permittedRead<Job>("/jobs/" + id);
        if (latest && epoch === accessEpoch && selectedJob.value?.id === id) selectedJob.value = latest;
      }
    }),
    ...(!background || page === "audit" ? [read<Audit[]>("/audit", 15_000, (value) => { audits.value = value; })] : []),
    read<{notifications: PanelNotification[]; unread: number}>("/notifications?limit=30", 15_000, (value) => {
      notifications.value = value.notifications;
      notificationUnread.value = value.unread;
    }),
    ...(includeInventory ? [
      permittedRead<Runtimes>("/runtimes").then((value) => {
        if (!value || epoch !== accessEpoch) return;
        runtimes.value = value;
        applyRuntimeChoices(value);
      }).catch((cause: Error) => {
        if (epoch === accessEpoch) runtimes.value = { ...runtimes.value, nginx_selection_state: undefined };
        inventoryFailed = true;
        inventoryErrors.push(cause.message);
      }),
      permittedRead<SoftwareApps>("/software")
        .then(value => {
          if (!value || epoch !== accessEpoch) return;
          softwareApps.value = value;
          if (Array.isArray(value.status)) observedBalance = uniqueSoftwareStatus(value.status, "load-balance");
        })
        .catch((cause: Error) => { inventoryFailed = true; inventoryErrors.push(cause.message); })
        // Both endpoints share the executor's software inventory lock.
        .then(() => epoch === accessEpoch && registryTicket
          ? permittedRead<AppRegistry>(forceRegistry ? "/app-registry?refresh=1" : "/app-registry")
          : undefined)
        .then(value => {
          if (!value || !registryTicket || epoch !== accessEpoch || !applyRegistryRead(registryTicket, value)) return;
          verifiedBalance.value = observedBalance?.healthy === true && observedBalance.enabled === true &&
            softwareInstallState(observedBalance) === "installed" && observedBalance.version === streamVersion
            ? balanceReceipt.value : undefined;
          if (registryTicket.kind !== "check") return;
          if (value.source.stale) ElMessage.warning("仓库检查失败，当前显示已验签缓存；尚未确认最新版本");
          else ElMessage.success(`已检查 GitHub 应用目录，${registryUpdates.value} 个应用有新版`);
        })
        .catch((cause: Error) => {
          inventoryFailed = true;
          if (epoch === accessEpoch && registryTicket &&
              failRegistryRead(registryTicket, cause.message) && registryTicket.kind === "check") {
            ElMessage.error(cause.message);
          }
        }).finally(() => {
          if (registryTicket && registryFreshness.isCurrentCheck(registryTicket)) registryChecking.value = false;
        }),
    ] : []),
  ]);
  if (epoch !== accessEpoch) return;
  if (includeInventory) {
    inventoryRefreshGate.finish(Date.now(), !inventoryFailed);
    inventoryReadError = inventoryErrors[0] || "";
  }
  error.value = shellReadErrors.values().next().value || inventoryReadError;
}
async function login() {
  busy.value = true;
  authError.value = "";
  try {
    if (!initialized.value) {
      await api("/bootstrap", "POST", {
        username: username.value,
        password: password.value,
        token: bootstrap.value,
      });
      initialized.value = true;
    }
    const me = await api<{ username: string; csrf: string }>("/login", "POST", {
      username: username.value,
      password: password.value,
      code: otpCode.value,
    });
    const account = await timedPanelRead<AccessPlan & PanelSession>("/me");
    if (account.username !== me.username || account.csrf !== me.csrf) {
      throw new Error("登录会话尚未核实，请重新登录");
    }
    applyAccess(account, false, account);
    lastSessionActivitySentAt = Date.now();
    password.value = "";
    otpCode.value = "";
    bootstrap.value = "";
    void checkLoginUpdate(me.username);
    void refresh();
  } catch (e) {
    authError.value = (e as Error).message;
  } finally {
    busy.value = false;
  }
}
async function logout() {
  try {
    await api("/logout", "POST", {});
    user.value = "";
    csrf.value = ""; accessPlan.value = null; clearAccessData();
    lastSessionActivitySentAt = 0;
    sites.value = [];
    jobs.value = [];
    audits.value = [];
    overview.value = null;
    resetSiteTraffic();
    samples.value = [];
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
async function create() {
  if (creating.value || !siteCreateRequests.value?.canBegin) return;
  const epoch = accessEpoch;
  creating.value = true;
  try {
    await siteCreateRequests.value.begin({
      name: siteName.value.trim(),
      slug: slug.value,
      domain: primaryDomain.value.trim(),
      php_version_id: createPHP.value,
      ...(createPHP.value ? { php_settings: {
        memory_mb: 128, max_execution_seconds: 60, upload_mb: 2, post_mb: 8,
        timezone: "UTC", display_errors: false, max_children: 3, max_requests: 500,
        process_manager: createPHPManager.value,
      } } : {}),
    });
  } catch (e) {
    if (epoch === accessEpoch) ElMessage.error((e as Error).message);
  } finally {
    if (epoch === accessEpoch) creating.value = false;
  }
}
async function siteCreateRegistered(id: string) {
  const epoch = accessEpoch;
  createOpen.value = false;
  siteName.value = ""; slug.value = ""; primaryDomain.value = "";
  ElMessage.success("创建任务已登记");
  try {
    await refresh();
    if (epoch === accessEpoch) await revealJob(id);
  } catch (e) {
    if (epoch === accessEpoch) ElMessage.warning(`原创建任务 ${id} 已登记，暂时无法读取进度，请稍后在任务中心核对。`);
  }
}
async function action(s: Site) {
  const act = s.status === "running" ? "disable" : "enable";
  try {
    if (act === "disable")
      await ElMessageBox.confirm(
        `停用后 ${s.domain} 将停止提供页面，网站文件会保留。`,
        "停用网站",
        {
          confirmButtonText: "停用",
          cancelButtonText: "取消",
          type: "warning",
        },
      );
    await api(`/sites/${s.id}/${act}`, "POST", {});
    await refresh();
    ElMessage.success("操作已加入任务队列");
  } catch (e) {
    if (e instanceof Error) ElMessage.error(e.message);
  }
}
async function archiveSite(s: Site) {
  try {
    const confirmation = await ElMessageBox.prompt(
      `归档后将停止 ${s.domain} 的服务并释放域名，网站目录会保存在服务器归档区。请输入完整主域名确认。`,
      "归档网站",
      {
        inputPlaceholder: s.domain,
        inputValidator: (value: string) => value === s.domain || "主域名不匹配",
        confirmButtonText: "归档网站",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    const result = await api<{ job_id: string }>(`/sites/${s.id}`, "DELETE", { confirm_domain: confirmation.value });
    await refresh();
    await revealJob(result.job_id);
    ElMessage.success("网站归档任务已提交");
  } catch (e) {
    if (e instanceof Error && e.message !== "cancel") ElMessage.error(e.message);
  }
}
const canOpenDiskResultDirectory = computed(() => canOpenView(accessPlan.value, "files") && accessPlan.value?.role === "admin");
watch([fileManager, view, pendingDiskDirectory, canOpenDiskResultDirectory] as const, ([manager, currentView, request, permitted]) => {
  if (!request) return;
  if (!permitted || currentView !== "files" || request.epoch !== accessEpoch) {
    pendingDiskDirectory.value = undefined;
    return;
  }
  if (manager) {
    pendingDiskDirectory.value = undefined;
    manager.navigateSystem(request.path);
  }
}, { flush: "post" });
function openDiskResultDirectory(path: string) {
  if (!canOpenDiskResultDirectory.value) return;
  fileSiteID.value = "";
  pendingDiskDirectory.value = { path, epoch: accessEpoch };
  go("files");
}
function siteCommand(site: Site, command: string) {
  if (command === "files") {
    fileSiteID.value = site.id;
    go("files");
  } else if (command === "config") void config(site);
  else if (command === "waf") openSiteSettings(site.id, "waf");
  else if (command === "php") choosePHP(site);
  else if (command === "toggle") void action(site);
  else if (command === "archive") void archiveSite(site);
}
async function config(s: Site) {
  loadingConfig.value = true;
  try {
    siteConfig.value = await api(`/sites/${s.id}/config`);
    configOpen.value = true;
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    loadingConfig.value = false;
  }
}
const buildLog = ref(""), buildLogOpen = ref(false);

const buildLogViewer = ref<InstanceType<typeof BuildLogViewer>>();
function showBuildLog(j: Job) {
  void buildLogViewer.value?.open({ id: j.id, kind: j.kind, title: jobTarget(j) });
}
async function retry(j: Job) {
  if (!canRetryJob(j)) {
    ElMessage.warning("该原任务不允许重发；保留原编号、错误与证据，请在对应应用中核对。");
    return;
  }
  try {
    await api(`/jobs/${j.id}/retry`, "POST", {});
    await refresh();
    ElMessage.success("将核对已有资源并重试");
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
const siteBusy = (s: Site) =>
  jobs.value.some(
    (j) => j.site_id === s.id && ["queued", "running"].includes(j.state),
  );
async function revealJob(id: string, scopeCurrent: () => boolean = () => true) {
  const epoch = accessEpoch, session = csrf.value;
  const current = () => epoch === accessEpoch && session === csrf.value && !!user.value && scopeCurrent();
  if (!current()) return;
  const list = await api<Job[]>("/jobs");
  if (!current()) return;
  const found =
    list.find((j) => j.id === id) || (await api<Job>("/jobs/" + id));
  if (!current()) return;
  const completed = inventoryJobFinished(jobs.value, list) || !["queued", "running"].includes(found.state);
  jobs.value = list;
  openJob(found);
  if (completed) {
    // A short install may finish before its drawer first reads the job.
    // Refresh here before polling loses the active-to-terminal transition.
    inventoryRefreshGate.reset();
    void refresh();
  }
}
function openJob(j: Job) {
  siteRecoveryRequired.value = false;
  selectedJob.value = j;
  jobOpen.value = true;
}
let timer: ReturnType<typeof setInterval>;
let lastSessionActivitySentAt = 0;
function onAppVisibilityChange() {
  if (document.visibilityState === "visible") void refresh();
}
function onSessionActivity() {
  if (!user.value || document.visibilityState !== "visible") return;
  const now = Date.now();
  if (now - lastSessionActivitySentAt < 60_000) return;
  lastSessionActivitySentAt = now;
  void api("/session/activity", "POST", {}).catch(() => {
    // A failed ping is retried on the next real user interaction.
    lastSessionActivitySentAt = 0;
  });
}
onMounted(async () => {
  void verifyAppearance();
  setTheme(localStorage.getItem("panel-theme") === "dark" ? "dark" : "light");
  setSidebarStyle(localStorage.getItem("panel-sidebar-style") === "compact" ? "compact" : "default");
  setDisplayDensity(localStorage.getItem("panel-display-density") === "compact" ? "compact" : "comfortable");
  void frontendReleaseWatch.check();
  window.addEventListener("keydown", onGlobalShortcut);
  window.addEventListener("resize", syncNavigationViewport);
  window.addEventListener("pointerdown", onSessionActivity);
  window.addEventListener("keydown", onSessionActivity);
  window.addEventListener("scroll", onSessionActivity, true);
  document.addEventListener("visibilitychange", onAppVisibilityChange);
  try {
    const b = await timedPanelRead<{ initialized: boolean }>("/bootstrap");
    initialized.value = b.initialized;
    if (b.initialized) {
      try {
        const me = await timedPanelRead<AccessPlan & PanelSession>("/me");
        applyAccess(me, false, me);
        void refresh();
      } catch {}
    }
  } catch (e) {
    authError.value = (e as Error).message;
  } finally {
    ready.value = true;
  }
  timer = setInterval(() => { healthClock.value = {monotonic:performance.now(),wall:Date.now()}; void frontendReleaseWatch.check(); void refresh(false, true); }, 5000);
});
onUnmounted(() => {
  frontendReleaseWatch.dispose(); appModuleScopeDisposed = true; appModuleLoader.dispose();
  clearInterval(timer);
  window.removeEventListener("keydown", onGlobalShortcut);
  window.removeEventListener("resize", syncNavigationViewport);
  window.removeEventListener("pointerdown", onSessionActivity);
  window.removeEventListener("keydown", onSessionActivity);
  window.removeEventListener("scroll", onSessionActivity, true);
  document.removeEventListener("visibilitychange", onAppVisibilityChange);
});
</script>

<template>
  <ReleaseUpdateNotice />
  <LocalRecoveryProgress v-if="!user" />
  <div v-if="!ready" class="boot">
    <span class="brand-mark"
      ><el-icon><DataBoard /></el-icon
    ></span>
    <p>正在连接面板…</p>
  </div>
  <main v-else-if="!user" class="auth-page">
    <button v-if="airy" class="qy-recover" type="button" @click="classic">恢复经典界面</button>
    <section class="auth-box" aria-labelledby="auth-title">
      <header class="wordmark">
        <span class="brand-mark" aria-hidden="true"><el-icon v-if="airy"><MostlyCloudy/></el-icon><PanelIcon v-else name="brand" /></span>
        <h1 id="auth-title">云栈面板</h1>
      </header>
      <el-alert v-if="frontendReleaseStatus.kind === 'updated'" title="面板界面已有新版" type="warning" :closable="false" role="status" data-testid="frontend-release-notice">
        <p>刷新后继续登录。</p>
        <el-button type="primary" @click="reloadFrontend">加载新版界面</el-button>
      </el-alert>
      <h2 v-if="!initialized">创建管理员</h2><h2 v-else-if="airy">登录工作台</h2>
      <form @submit.prevent="login">
        <label v-if="!initialized" for="bootstrap">初始化令牌</label
        ><input
          v-if="!initialized"
          id="bootstrap"
          v-model="bootstrap"
          required
          autocomplete="off"
          type="password"
        />
        <label for="username">用户名</label
        ><input
          id="username"
          v-model="username"
          required
          autocomplete="username"
        />
        <label for="password">密码</label
        ><input
          id="password"
          v-model="password"
          required
          :autocomplete="initialized ? 'current-password' : 'new-password'"
          type="password"
          :minlength="initialized ? undefined : 12"
        />
        <template v-if="initialized"
          ><label for="otp-code">动态码或恢复码</label
          ><input
            id="otp-code"
            v-model="otpCode"
            autocomplete="one-time-code"
            maxlength="40"
            placeholder="仅在启用双重验证时填写"
        /></template>
        <el-alert
          v-if="authError"
          :title="authError"
          type="error"
          :closable="false"
          show-icon
        />
        <el-button
          type="primary"
          native-type="submit"
          size="large"
          :loading="busy"
          class="auth-submit"
          >{{ initialized ? "登录" : "创建管理员并登录" }}</el-button>
      </form>
    </section>
  </main>
  <div v-else class="app-shell" :class="{ 'sidebar-compact': sidebarStyle === 'compact', 'density-compact': displayDensity === 'compact', 'files-page': view === 'files', 'terminal-view': view === 'terminal' }">
    <div v-if="sidebar && navigationIsMobile" class="sidebar-scrim" aria-hidden="true" @click="closeNavigation"></div>
    <aside id="panel-navigation" ref="sidebarElement" :class="['sidebar', { open: sidebar }]" :inert="sidebarInert" tabindex="-1" aria-label="主导航">
      <button class="sidebar-close" type="button" aria-label="关闭导航" @click="closeNavigation">关闭导航 <span aria-hidden="true">×</span></button>
      <div class="wordmark">
        <span class="brand-mark"
          ><el-icon v-if="airy"><MostlyCloudy/></el-icon><PanelIcon v-else name="brand" /></span
        ><span class="brand-copy"
          ><strong>云栈面板</strong><small>服务器运维面板</small></span
        >
      </div>
      <nav aria-label="服务器管理">
        <button
          v-for="n in nav"
          :key="n.key"
          :class="{ active: view === n.key }"
          :aria-label="n.label"
          :aria-current="view === n.key ? 'page' : undefined"
          :title="sidebarStyle === 'compact' ? n.label : undefined"
          @click="go(n.key)"
        >
          <PanelIcon :name="n.key" /><span class="nav-label">{{ n.label }}</span
          ><span v-if="n.key === 'jobs' && pending" class="nav-count">{{
            pending
          }}</span
          ><span v-if="view === n.key" class="nav-dot"></span>
        </button>
      </nav>
      <div class="sidebar-bottom">
        <button
          class="account"
          aria-label="退出登录"
          title="退出登录"
          @click="logout"
        >
          <span class="avatar"><el-icon><UserFilled /></el-icon></span
          ><span
            ><strong>{{ user }}</strong
            ><small>{{ accessPlan?.role === "viewer" ? "只读账户" : accessPlan?.role === "operator" ? "操作账户" : "管理员" }}</small></span
          ><el-icon><SwitchButton /></el-icon>
        </button>
      </div>
    </aside>
    <main class="main" :inert="backgroundInert">
      <header class="topbar">
        <div class="topbar-left">
          <button
            ref="menuButtonElement"
            type="button"
            class="mobile-menu"
            :aria-label="navigationExpanded ? '收起导航' : '展开导航'"
            aria-controls="panel-navigation"
            :aria-expanded="navigationExpanded"
            @click="toggleNavigation"
          >
            <PanelIcon name="navigation" />
          </button>
          <div v-if="airy" class="qy-host"><strong :title="healthState.label">{{overview?.hostname||'云栈面板'}}</strong><span>{{overview?.os}}</span></div><div v-else class="breadcrumb">
            <span>首页</span><span class="slash">/</span
            ><strong :title="title">{{ title }}</strong>
          </div>
          <span v-if="!airy" :class="['health-badge', healthState.kind]"
            ><span class="live-dot"></span>{{ healthState.label }}</span
          ><span v-if="canReadPath(accessPlan, '/overview')" class="uptime-text" :title="`${sampleIsCurrent ? '运行时间：' : '最近记录的运行时间：'}${overview ? uptime : '等待核对'}`">{{ sampleIsCurrent ? "运行时间：" : "最近记录的运行时间：" }}{{ overview ? uptime : "等待核对" }}</span>
        </div>
        <div class="qy-mobile-brand" v-if="airy"><el-icon><MostlyCloudy/></el-icon>云栈面板</div>
        <div class="topbar-right">
          <button class="global-search" type="button" aria-label="全局搜索" @click="openSearch">
            <span>搜索功能、站点、文件或命令...</span
            ><el-icon><Search /></el-icon>
          </button>
          <el-popover placement="bottom-end" :width="390" trigger="click">
            <template #reference>
              <button class="icon-button notification-button" aria-label="通知">
                <el-icon><Bell /></el-icon
                ><span v-if="notificationUnread" class="notification-count">{{
                  notificationUnread > 99 ? "99+" : notificationUnread
                }}</span>
              </button>
            </template>
            <div class="notification-panel">
              <div class="notification-panel-head">
                <div><strong>站内通知</strong><small>{{ notificationUnread }} 条未读</small></div>
                <el-button v-if="notificationUnread" link type="primary" @click="readAllNotifications">全部已读</el-button>
              </div>
              <div class="notification-list">
                <button
                  v-for="item in notifications"
                  :key="item.id"
                  :class="['notification-item', { unread: !item.read_at }]"
                  @click="readNotification(item)"
                >
                  <i :class="item.severity"></i>
                  <span><strong>{{ item.title }}</strong><small>{{ item.message }}</small><time>{{ notificationTime(item.created_at) }}</time></span>
                </button>
                <el-empty v-if="!notifications.length" description="暂无通知" :image-size="48" />
              </div>
            </div>
          </el-popover>
          <button class="icon-button" aria-label="主题与显示" @click="go('panel-access'); settingsTab = 'theme'">
            <PanelIcon name="theme" />
          </button>
          <el-dropdown trigger="click" @command="(command: string) => command === 'logout' ? logout() : (go(canOpenView(accessPlan, 'panel-access') ? 'panel-access' : 'account'), settingsTab = 'account')">
            <button class="topbar-account" type="button" aria-label="账户菜单"><span class="avatar small"><el-icon><UserFilled /></el-icon></span><strong class="topbar-user" :title="user">{{ user }}</strong><el-icon><ArrowDown /></el-icon></button>
            <template #dropdown><el-dropdown-menu><el-dropdown-item command="account">账户设置</el-dropdown-item><el-dropdown-item command="logout" divided>退出登录</el-dropdown-item></el-dropdown-menu></template>
          </el-dropdown>
        </div>
      </header>
      <el-dialog v-model="searchOpen" title="全局搜索" width="620px" class="global-search-dialog" @opened="searchInput?.focus()">
        <div class="global-search-panel">
          <div class="global-search-entry">
            <el-icon><Search /></el-icon>
            <input ref="searchInput" v-model="searchText" aria-label="搜索功能、站点、文件或命令" placeholder="搜索功能、站点、文件或命令..." autocomplete="off" @keydown.enter.prevent="submitSearch" />
            <kbd>⌘ K</kbd>
          </div>
          <div class="global-search-results">
            <button v-for="result in searchResults" :key="result.key" type="button" @click="chooseSearchResult(result)">
              <span class="global-search-result-type">{{ result.category }}</span>
              <span><strong>{{ result.label }}</strong><small>{{ result.detail }}</small></span>
              <el-icon><ArrowRight /></el-icon>
            </button>
            <p v-if="!searchResults.length" class="global-search-empty">没有匹配的功能或资源</p>
          </div>
          <p class="global-search-hint">按 Enter 打开首项 · 文件搜索作用于所选站点根目录</p>
        </div>
      </el-dialog>
      <div class="page-content">
      <el-alert v-if="frontendReleaseStatus.kind === 'updated'" title="面板已升级，请刷新界面" type="warning" :closable="false" role="status" data-testid="frontend-release-notice" style="margin-bottom: 16px">
          <p>刷新会丢弃未保存的修改，后台任务继续执行。</p>
          <el-button type="primary" @click="reloadFrontend">加载新版界面</el-button>
        </el-alert>
        <div
          v-if="view !== 'nginx-waf' && view !== 'runtimes'"
          :class="[
            'page-heading',
            {
              'monitor-heading': view === 'monitor',
              'security-heading': view === 'security',
              'plain-heading': [
                'sites',
                'databases',
                'monitor',
                'security',
              'panel-access',
              ].includes(view),
              'settings-heading': view === 'panel-access',
              'files-heading': view === 'files',
              'terminal-heading': view === 'terminal',
              'database-heading': view === 'databases',
              'site-heading': view === 'sites',
              'schedule-heading': view === 'schedules',
            },
          ]"
        >
          <div>
            <h1>{{ title === "总览" ? "服务器总览" : title }}</h1>

          </div>
          <div v-if="view === 'databases'" class="site-heading-actions">
            <el-button type="primary" :icon="Plus" @click="databaseManager?.newDatabase()">创建数据库</el-button>
            <el-button :icon="Upload" @click="databaseManager?.openImport()">导入</el-button>
            <el-button :icon="Box" @click="go('backups')">备份</el-button>
            <el-button :icon="User" @click="databaseManager?.openPermissions()">权限管理</el-button>
          </div>
          <el-button
            v-else-if="(view === 'overview' || (airy && view === 'sites')) && canManageSites"
            type="primary"
            :icon="Plus"
            @click="createOpen = true"
            >创建网站</el-button
          ><div v-else-if="view === 'schedules'" class="site-heading-actions">
            <el-button type="primary" :icon="Plus" @click="scheduleManager?.createSchedule()">添加任务</el-button>
            <el-button :icon="VideoPlay" :disabled="!scheduleManager?.canRunNow" @click="scheduleManager?.openRunPicker()">立即执行</el-button>
            <el-button :icon="Setting" @click="scheduleManager?.openTaskSettings()">任务设置</el-button>
          </div><el-dropdown
            v-else-if="view === 'terminal'"
            class="terminal-heading-actions"
            split-button
            type="primary"
            :disabled="!terminalManager"
            @click="terminalManager?.start()"
            @command="(mode: string) => mode === 'root' ? terminalManager?.startRoot() : terminalManager?.start()"
            ><el-icon><Plus /></el-icon>新建会话
            <template #dropdown><el-dropdown-menu>
              <el-dropdown-item command="restricted">受限会话 · panel-task</el-dropdown-item>
              <el-dropdown-item command="root">Root 会话 · 单独授权</el-dropdown-item>
            </el-dropdown-menu></template>
          </el-dropdown
          ><el-button
            v-else-if="!['system-tools', 'panel-access', 'files', 'monitor', 'security'].includes(view)"
            :icon="Refresh"
            @click="manualRefresh"
            >刷新</el-button
          >
        </div>
        <el-alert
          v-if="error"
          class="page-alert"
          :title="readErrorTitle"
          description="显示上次读取的数据。"
          type="error"
          :closable="false"
          show-icon
        />
        <template v-if="view === 'overview'">
          <div v-if="!airy" class="summary-strip">
            <div>
              <span :class="['server-status', healthState.kind]"
                ><span class="live-dot"></span
                >{{ healthState.label }}</span
              ><span class="strip-separator"></span
              ><span>{{ overview?.hostname || "—" }}</span
              ><span class="subtle">{{ overview?.os || "正在读取系统信息" }}</span>
            </div>
            <small>{{ sampleIsCurrent ? "已运行" : "最近记录已运行" }} {{ overview ? uptime : "等待核对" }}</small>
          </div>
          <small v-if="airy" class="qy-status" :class="healthState.kind">{{healthState.label}} · {{overview ? uptime : '等待采样'}}</small>
          <div class="metric-grid">
            <article class="metric">
              <div class="metric-title">
                <span>CPU 使用率</span><el-icon><Odometer /></el-icon>
                <MetricTrend v-if="airy&&overviewTrend" :points="overviewTrend.list" field="cpu_percent"/>
              </div>
              <div class="metric-number">
                {{ percent(overviewMetric('cpu_percent')) }}<span v-if="overviewMetric('cpu_percent')!==null">%</span>
              </div>
              <el-progress
                v-if="(!airy||!overviewTrend?.list?.length)&&overviewMetric('cpu_percent')!==null"
                :percentage="overviewMetric('cpu_percent')!"
                :show-text="false"
                :stroke-width="5"
                color="#0f766e"
              />
              <div class="metric-footer">
                {{ overview?.cpu_cores || "—" }} 核处理器 <span>{{ sampleIsCurrent ? "新鲜采样" : overview ? "最近结果 · 待核对" : "等待采样" }}</span>
              </div>
            </article>
            <article class="metric">
              <div class="metric-title">
                <span>内存使用</span><el-icon><Box /></el-icon>
                <MetricTrend v-if="airy&&overviewTrend" :points="overviewTrend.list" field="memory_percent"/>
              </div>
              <div class="metric-number">
                {{ percent(overviewMetric('memory_percent')) }}<span v-if="overviewMetric('memory_percent')!==null">%</span>
              </div>
              <el-progress
                v-if="(!airy||!overviewTrend?.list?.length)&&overviewMetric('memory_percent')!==null"
                :percentage="overviewMetric('memory_percent')!"
                :show-text="false"
                :stroke-width="5"
                color="#7e9b78"
              />
              <div class="metric-footer">
                {{ overview ? bytes(overview.memory_used) : "—" }}
                <span>/ {{ overview ? bytes(overview.memory_total) : "—" }}</span>
              </div>
            </article>
            <article class="metric">
              <div class="metric-title">
                <span>磁盘使用</span><el-icon><Document /></el-icon>
              </div>
              <div class="metric-number">
                {{ percent(overviewMetric('disk_percent')) }}<span v-if="overviewMetric('disk_percent')!==null">%</span>
              </div>
              <el-progress
                v-if="overviewMetric('disk_percent')!==null"
                :percentage="overviewMetric('disk_percent')!"
                :show-text="false"
                :stroke-width="5"
                color="#c49a61"
              />
              <div class="metric-footer">
                {{ overview ? bytes(overview.disk_used) : "—" }}
                <span>/ {{ overview ? bytes(overview.disk_total) : "—" }}</span>
              </div>
            </article>
            <article class="metric website-metric">
              <div class="metric-title">
                <span>托管网站</span><el-icon><Monitor /></el-icon>
              </div>
              <div class="metric-number">
                {{ overview?.counts?.sites ?? "—" }}<span v-if="overview?.counts?.sites != null">个</span>
              </div>
              <div v-if="canReadPath(accessPlan,'/sites')" class="site-count-detail">
                <span v-if="runningSiteCount" class="live-dot"></span>{{ runningSiteCount }} 个运行中<span v-if="unknownSiteCount"> · {{ unknownSiteCount }} 个待检查</span>
              </div>
              <button v-if="canOpenView(accessPlan, 'sites')" class="text-link metric-footer" @click="go('sites')">
                查看全部网站 <el-icon><ArrowRight /></el-icon>
              </button>
            </article>
          </div>
          <div class="dashboard-grid">
            <OverviewTrend ref="overviewTrend" v-if="airy" :key="accessEpoch" :api="timedPanelRead" :samples="samples" :history-allowed="canReadPath(accessPlan,'/monitor')"/>
            <section v-else class="panel-card resource-chart">
              <div class="card-heading">
                <h2>资源趋势</h2>
                <div class="legend">
                  <span><i class="cpu-line"></i>CPU</span
                  ><span><i class="memory-line"></i>内存</span>
                </div>
              </div>
              <div class="chart-wrap">
                <div class="chart-axis">
                  <span>100%</span><span>50%</span><span>0%</span>
                </div>
                <svg
                  viewBox="0 0 720 210"
                  role="img"
                  aria-label="本次会话 CPU 和内存使用趋势"
                  preserveAspectRatio="none"
                >
                  <line
                    v-for="y in [20, 100, 180]"
                    :key="y"
                    x1="0"
                    :y1="y"
                    x2="720"
                    :y2="y"
                    stroke="#e8eeeb"
                    stroke-dasharray="4 4"
                  />
                  <polyline
                    v-for="(points,index) in series('memory')"
                    :key="'memory-' + index"
                    :points="points"
                    fill="none"
                    stroke="#8ca681"
                    stroke-width="2"
                  />
                  <polyline
                    v-for="(points,index) in series('cpu')"
                    :key="'cpu-' + index"
                    :points="points"
                    fill="none"
                    stroke="#0f766e"
                    stroke-width="2.5"
                  />
                  <text
                    v-if="!series('cpu').length && !series('memory').length"
                    x="360"
                    y="105"
                    text-anchor="middle"
                    fill="#8c9993"
                    font-size="13"
                  >
                    {{ overviewReadError ? "采样读取失败" : samples.length < 2 ? "等待采样" : "暂无连续采样" }}
                  </text>
                </svg>
              </div>
              <div class="chart-bottom">
                <span>本次会话开始</span
                ><span>{{
                  overview?.sampled_at ? date(overview.sampled_at) : "等待数据"
                }}</span>
              </div>
            </section>
            <section class="panel-card services">
              <div class="card-heading">
                <h2>服务状态</h2>
                <el-icon><Connection /></el-icon>
              </div>
              <div class="service-row">
                <SoftwareLogo family="nginx" />
                <div><strong>Nginx</strong><small>网站入口</small></div>
                <el-tag
                  disable-transitions
                  :type="!sampleIsCurrent ? 'info' : overview?.nginx_active ? 'success' : 'warning'"
                  effect="light"
                  round
                  >{{ !sampleIsCurrent ? "待核对" : overview?.nginx_active ? "运行中" : "待检查" }}</el-tag
                >
              </div>
              <div class="service-row">
                <span class="software-icon panel-icon"><el-icon v-if="airy"><MostlyCloudy/></el-icon><PanelIcon v-else name="brand" /></span>
                <div>
                  <strong>面板 API</strong><small>总览数据读取</small>
                </div>
                <el-tag disable-transitions :type="sampleIsCurrent ? 'success' : overviewReadError ? 'danger' : 'info'" effect="light" round>
                  {{ overviewStatus }}
                </el-tag>
              </div>
              <template v-if="airy&&canReadPath(accessPlan,'/runtimes')">
                <div v-for="rt in runtimes.installed.filter(r=>['php','mysql','redis'].includes(r.family)).slice(0,4)" :key="rt.id" class="service-row">
                  <SoftwareLogo :family="rt.family"/><div><strong>{{rt.family==='php'?'PHP':rt.family==='mysql'?'MySQL':'Redis'}} {{rt.version}}</strong></div>
                  <button class="text-link" :disabled="rt.family==='mysql'&&!canOpenView(accessPlan,'databases')" @click="go('runtimes');openRuntimeSettings(rt.family,rt.id)">{{rt.status==='installed'||rt.status==='verified_base'?'已安装':'待核对'}}</button>
                </div>
              </template>
              <div class="network-box">
                <span
                  >累计接收
                  <strong>{{ bytes(overview?.network_rx) }}</strong></span
                ><span
                  >累计发送
                  <strong>{{ bytes(overview?.network_tx) }}</strong></span
                >
              </div>
              <button v-if="canOpenView(accessPlan, 'runtimes')" class="text-link" @click="go('runtimes')">
                管理运行环境 <el-icon><ArrowRight /></el-icon>
              </button>
            </section>
          </div>
          <section v-if="canOpenView(accessPlan, 'jobs')" class="panel-card recent-jobs">
            <div class="card-heading">
              <h2>最近任务 <span class="count-badge">{{ jobs.length }}</span></h2>
              <button class="text-link" @click="go('jobs')">
                全部任务 <el-icon><ArrowRight /></el-icon>
              </button>
            </div>
            <el-table
              :data="jobs.slice(0, 5)"
              empty-text="暂无任务"
              @row-click="openJob"
              ><el-table-column label="任务" min-width="160"
                ><template #default="{ row }"
                  ><strong>{{ jobNames[row.kind] }}</strong
                  ><span class="table-secondary">{{
                    jobTarget(row)
                  }}</span></template
                ></el-table-column
              ><el-table-column label="状态" width="110"
                ><template #default="{ row }"
                  ><el-tag
                    disable-transitions
                    :type="statusType(row.state)"
                    size="small"
                    >{{ label(row.state) }}</el-tag
                  ></template
                ></el-table-column
              ><el-table-column label="提交时间" min-width="160"
                ><template #default="{ row }">{{
                  date(row.created_at)
                }}</template></el-table-column
              ><el-table-column width="80"
                ><template #default>详情 →</template></el-table-column
              ></el-table
            >
          </section>
        </template>
        <template v-if="view === 'sites'">
          <WebsiteWorkspace :key="securityWorkspaceEpoch" :access="accessPlan" :sites="sites" v-model:selected="selectedSiteIDs" :busy="siteBusy" :api="api"
            :nginx="runtimes.installed.find(r => r.id === runtimes.active_nginx)?.version || runtimes.installed.find(r => r.family === 'nginx')?.version || ''"
            :traffic="siteTodayBytes" :traffic-summary="siteTraffic" :traffic-stale="siteTrafficError?date(siteTraffic?.updated_at||''):''" :state="siteRuntimeLabel" :state-class="siteRuntimeClass" :tls="siteTLSState"
            @create="createOpen = true" @refresh="refresh(); loadSiteTraffic(true)" @settings="openSiteSettings"
            @files="siteCommand($event as Site, 'files')" @php="choosePHP($event as Site)" @backup="openSiteBackup"
            @toggle="action($event as Site)" @archive="archiveSite($event as Site)" @overview="websiteOverviewOpen = true"
            @security="go('security')" @runtimes="go('runtimes')" @archives="siteArchivesOpen = true"
            @jobs="go('jobs')" @certificates="batchSSLOpen = true" @node="nodeManager?.open()" />
          <el-dialog v-model="websiteOverviewOpen" title="网站统计总览" width="min(1080px, 95vw)" class="website-statistics-dialog">
          <div class="site-bottom-grid">
            <section class="panel-card site-traffic-chart">
              <div class="site-bottom-heading"><h2>近7日网站流量趋势</h2><button v-if="siteTrafficError" class="text-link" aria-label="重试流量读取" :disabled="siteTrafficLoading" @click="loadSiteTraffic(true)">{{ siteTrafficLoading ? '正在重试…' : '重试' }}</button><div v-else-if="sites.length" class="site-chart-legend"><span><i class="green-dot"></i>总流量</span><span><i class="blue-dot"></i>请求次数</span></div></div>
              <div class="site-chart-shell">
                <div v-if="!sites.length" class="site-chart-empty">添加站点后，这里会显示最近七天的真实访问流量。</div>
                <div v-else-if="!siteTraffic || !siteTrafficDays.length" class="site-chart-empty" role="status">{{ siteTrafficLoading ? '正在读取流量数据…' : siteTrafficError || '暂无可用流量数据。' }}</div>
                <SiteTrafficChart v-else :days="siteTrafficDays" :partial="siteTraffic.partial" :stale-label="siteTrafficError ? date(siteTraffic.updated_at) : ''" />
              </div>
            </section>
            <section class="panel-card site-expiry-card">
              <div class="site-bottom-heading"><h2>近期到期提醒</h2><button class="text-link" @click="go('certificates')">查看更多 <el-icon><ArrowRight /></el-icon></button></div>
              <div v-if="siteReminders.length" class="site-expiry-list"><div v-for="(reminder, index) in siteReminders" :key="`${reminder.title}-${index}`"><span :class="['site-reminder-mark', reminder.severity]">!</span><span>域名 {{ reminder.title }} 的 {{ reminder.detail }}</span><time>{{ reminder.date }}</time></div></div>
              <div v-else class="site-expiry-empty">暂无证书到期或未部署提醒</div>
            </section>
          </div>
          </el-dialog>
        </template>
        <ApacheRuntimeManager ref="apacheRuntimeManager" :api="api" :on-job="revealJob" :on-install="() => { const app=appRegistry.catalog.apps.find(row=>row.id==='apache'); if(app) void installRegistryApp(app); }"/>
        <DockerManager v-if="view === 'runtimes' || (view === 'docker' && canOpenAppModule(accessPlan, 'docker-manager'))" ref="dockerManager" :key="view + accessEpoch" :embedded="view === 'docker'"
          :api="api" :csrf="csrf" :access="accessPlan" :installable="dockerInstallable"
          :registered="registryStatus('docker-manager')?.installed" :rabbitMQTargetSHA="rabbitMQMigrationManifestSHA"
          :canMigrateRabbitMQ="unscopedAdministrator" @rabbitmq-changed="refresh()"
          @install="dockerEntry && dockerInstallable && installRegistryApp(dockerEntry)" @recheck="refresh(true)" />
        <template v-if="view === 'runtimes'">
          <NginxManager :key="securityWorkspaceEpoch" ref="nginxManager" :api="api" :installed="runtimes.installed" :active-nginx="runtimes.active_nginx" :busy="runtimeBusy" @activate="activateNginx" @waf="prepareNginxWaf" @references="lifecycleManager?.inspect($event)" @sites="go('sites')" />
          <MySQLRuntimeManager v-if="canOpenView(accessPlan, 'databases')" :key="accessEpoch" ref="mysqlRuntimeManager"
            :api="api" :on-job="lifecycleJob" :can-manage-transport="unscopedAdministrator" @databases="go('databases')" />
          <PHPExtensionManager
            ref="extensionManager"
            :key="accessEpoch"
            :api="api"
            :on-job="lifecycleJob"
            :busy="runtimeBusy"
            :installed="runtimes.installed"
            :available="phpReleaseChoices.filter(item => runtimeInstallable(item.id))"
            :install-blocked="runtimeInstallBlocked"
            :sites="sites"
            :can-edit-site="canManageSites"
            :can-read-configuration="unscopedAdministrator"
            @install-version="installPHPVersionFromManager"
            @retire="lifecycleManager?.retire($event)"
            @site="openSiteSettings($event, 'php')"
          />
          <RuntimeLifecycleManager
            ref="lifecycleManager"
            :api="api"
            :on-job="lifecycleJob"
            :retired="runtimes.retired || []"
            :busy="runtimeBusy"
          />
          <RuntimeInstallRequests ref="runtimeInstallRequests" :actor="user" :csrf="csrf" :api="api" @registered="runtimeInstallRegistered" @showjobs="go('jobs')" />
          <SoftwareStorePage v-model:market="themeMarket" v-model:mode="storeView" v-model:search="storeSearch" v-model:installed-search="storeInstalledSearch"
            v-model:category="storeCategory" v-model:filter="storeStatus" :categories="storeCategoryCounts" :updates="registryUpdates"
            :checked-at="storeCheckedAt" :stale="appRegistry.source.stale" :refreshing="registryChecking"
            :can-install-stack="!runtimeInstallBlocked" @refresh="refreshStoreView" @install-stack="installBundle('LNMP', ['nginx', 'php', 'mysql'])">
            <template #themes><ThemeCenter market :api="api" :admin="accessPlan?.host_admin===true" can-store/></template>
            <template #notices>
              <div class="software-store-notice">
              <section v-if="registrySecurityError || registrySecuritySubmissions.size" class="store-pending" aria-label="签名软件原请求">
                <el-alert v-if="registrySecurityError" :title="registrySecurityError" type="warning" :closable="false" />
                <div v-for="submission in registrySecuritySubmissions.values()" :key="submission.key" class="store-pending-item">
                  <div><strong>{{submission.name}} {{submission.body.expected_version}}</strong><small role="status">{{registrySecurityBusy.has(submission.target)?'正在确认原请求':submission.state==='registered'?'原任务已登记，请查看实际执行结果':submission.closed?'本页已结束后续提交，原任务仍需核对':`原${submission.action==='install'?'安装':'更新'}请求待确认`}}</small><small>原请求：{{submission.key}}</small><small>原包摘要：{{submission.body.expected_sha256}}</small><small v-if="submission.job">任务：{{submission.job}}</small><small v-if="submission.error">{{submission.error}}</small></div>
                  <el-button v-if="pendingRegistrySecurity(submission.target)" size="small" :loading="registrySecurityBusy.has(submission.target)" :disabled="!registrySecurityReady || registrySecurityBusy.has(submission.target)" @click="resumeRegistrySecurity(submission)">核对原请求</el-button>
                  <el-button v-if="pendingRegistrySecurity(submission.target)" size="small" :disabled="registrySecurityBusy.has(submission.target)" @click="closeRegistrySecurity(submission)">结束后续提交</el-button>
                  <el-button v-if="submission.job" size="small" @click="revealJob(submission.job)">查看原任务</el-button>
                </div>
                <el-button v-if="!registrySecurityReady" @click="loadRegistrySecurityRequests">重新读取安全软件原请求</el-button>
              </section>
              <el-alert v-if="appRegistry.source.stale && !showReferenceRuntimeCards" type="warning" :closable="false" :title="appRegistry.catalog.apps.length ? '未能确认仓库最新版本，当前显示已验签缓存' : '无法连接应用仓库，尚未加载签名目录'" :description="appRegistry.source.error" />
              <div v-if="!appRegistry.catalog.apps.length && softwareApps.catalog.length && !showReferenceRuntimeCards" class="software-fallback-notice">
                <el-alert type="warning" :closable="false" title="仓库目录尚未加载：当前仅提供本机已审核的应用管理与安装，尚未确认在线版本。" />
                <el-button size="small" :loading="registryChecking" @click="checkRegistryUpdates">重新加载仓库</el-button>
              </div>
              <section v-if="registryPending.length" class="registry-pending" aria-label="待确认应用请求">
                <el-alert type="warning" :closable="false" title="以下应用已有待确认请求。相同配置再次提交会找回原任务，不会重新安装；不同配置请先核对原任务。" />
                <div v-for="pending in registryPending" :key="pending.key">
                  <span>{{ appRegistry.catalog.apps.find(app => app.id === pending.app)?.name || pending.app }} · {{ pending.action === 'install' ? '安装' : '更新' }} v{{ pending.version }}</span>
                  <small>{{ pending.job ? `原任务 ${pending.job}` : '尚未收到任务回执，不代表没有提交' }}</small>
                  <el-button size="small" :loading="registryReviewing.includes(pending.key)" @click="reviewRegistryRequest(pending)">核对原任务</el-button>
                  <el-button v-if="!pending.job" size="small" :disabled="registryReviewing.includes(pending.key)" @click="closeUnsubmittedRegistryRequest(pending)">安全关闭未入队请求</el-button>
                </div>
              </section>
              <el-alert v-if="phpExposure.installed.length || phpExposure.sites" type="error" :closable="false" show-icon title="PHP 官方安全更新可用" data-testid="php-security-exposure">
                当前已安装 {{ phpExposure.installed.length }} 个受影响的历史 PHP 版本，当前可见网站中 {{ phpExposure.sites }} 个仍绑定受影响版本。请安装对应官方补丁、逐站切换并验证；新版本安装成功不代表旧网站已修复。旧版本、网站配置和回退文件不会自动删除。
              </el-alert>
              </div>
            </template>
            <template #source>
              <details v-if="appRegistry.catalog.apps.length" class="software-store-source">
                <summary>{{ appRegistry.source.stale ? '查看已验签缓存' : '查看仓库验签状态' }}</summary>
                <p>Ed25519 已验签 · 清单已核对 {{ registryVerifiedPackages }}/{{ appRegistry.catalog.apps.length }}</p>
                <small v-if="appRegistry.host">{{ appRegistry.host.platform || '未支持的系统' }} / {{ appRegistry.host.architecture }}</small>
                <small v-if="registryLastCheck">最近成功核对 {{ formatPanelDateTime(registryLastCheck.checked_at) }}</small>
                <small v-if="!appRegistry.source.stale && registryLastCheck?.resolved_commit">最近成功定位提交 {{ registryLastCheck.resolved_commit.slice(0, 12) }}</small>
                <small v-if="appRegistry.source.stale && appRegistry.source.checked_at">最近失败检查 {{ formatPanelDateTime(appRegistry.source.checked_at) }}</small>
                <small v-if="appRegistry.source.stale && appRegistry.source.retry_at">下次可检查 {{ formatPanelDateTime(appRegistry.source.retry_at) }}。到期后仍须重新检查。</small>
              </details>
            </template>
            <div class="runtime-grid software-card-grid">
              <article v-for="app in filteredRegistryApps" :key="'registry-' + app.id" class="panel-card runtime-card registry-runtime-card"
                @click.self="showStoreDetails(app)">
                <div class="runtime-card-head" @click="showStoreDetails(app)">
                  <SoftwareLogo :family="app.id.startsWith('php-') ? 'php' : app.id" />
                  <div class="runtime-product">
                    <h2 :title="app.name">{{ registryName(app) }}</h2>
                    <code class="software-version">{{ storeAppVersion(app) }}</code>
                  </div>
                  <span v-if="registryStatus(app.id)?.update_available" class="software-state is-update">{{ registryUpdateBadge(registryStatus(app.id)) }}</span>
                  <span v-else-if="registryStoreInstalled(app) || app.stage !== 'ready' || registryStatus(app.id)?.supported === false"
                    class="software-state" :class="`is-${storeAppState(app)}`">{{ storeAppStateLabel(app) }}</span>
                </div>
                <p class="registry-summary" :title="app.summary" @click="showStoreDetails(app)">{{ app.summary }}</p>
                <div class="registry-card-actions">
                  <el-button v-if="registryStatus(app.id)?.update_available" class="registry-update-button"
                    size="small" type="warning" :icon="Top" :disabled="storeUpdateDisabled(app)" @click="submitStoreUpdate(app)">
                    {{ registryStatus(app.id)?.update_supported ? '升级' : registryUpdateActionLabel(registryStatus(app.id)) }}
                  </el-button>
                  <el-button
                    v-if="app.target === 'intrusion-prevention' && registryStatus(app.id)?.state_known === false"
                    class="runtime-install-button"
                    @click="openRegistryApp(app)"
                  >查看防入侵状态</el-button>
                  <el-button v-else-if="registryStoreInstalled(app)" size="small" :icon="Setting" aria-label="打开管理" @click="openRegistryApp(app)">设置</el-button>
                  <el-button v-else size="small" type="primary" :icon="Download" :disabled="storeInstallDisabled(app)"
                    @click="installRegistryApp(app)">{{ registryStoreInstallLabel(app) }}</el-button>
                  <StoreStreamCheck v-if="app.id === 'load-balance' && canCheckStream" :receipt="balanceReceipt" :read="permittedRead" />
                  <el-button v-if="!registryStoreInstalled(app)" size="small" :icon="InfoFilled" @click="showStoreDetails(app)">详情</el-button>
                  <el-button v-else-if="app.id === 'nginx' && storeNginx?.reload_revision && storeAppState(app) === 'running'"
                    size="small" :icon="Refresh" :loading="storeNginxReloading" @click="reloadStoreNginx">重载</el-button>
                  <el-dropdown class="registry-card-more" trigger="click" @command="(command: string) => storeAppMenu(app, command)">
                    <el-button size="small" :icon="MoreFilled" :aria-label="`${registryName(app)}更多操作`" />
                    <template #dropdown><el-dropdown-menu>
                      <el-dropdown-item command="info">安装与兼容信息</el-dropdown-item>
                      <el-dropdown-item v-if="hasSecurityRecovery(app.target)" command="recovery">恢复记录</el-dropdown-item>
                      <el-dropdown-item v-if="app.id === 'memcached'" @click="openMemcachedHistory(app)">实例与更新记录</el-dropdown-item>
                      <el-dropdown-item v-if="canRetireStoreRuntime(storeAppRuntime(app))" command="retire">卸载</el-dropdown-item>
                    </el-dropdown-menu></template>
                  </el-dropdown>
                </div>
              </article>
                <article
                  v-for="rt in filteredCatalog"
                  :key="rt.family"
                  class="panel-card runtime-card"
                >
                  <div class="runtime-card-head">
                    <SoftwareLogo :family="rt.family" />
                    <div class="runtime-product">
                      <h2>{{ rt.name }}</h2>
                      <el-select
                        v-model="versions[rt.family]"
                        class="runtime-version-select"
                        :id="'version-' + rt.family"
                        :aria-label="rt.name + ' 版本'"
                      >
                        <template v-if="rt.releases"><el-option v-for="v in rt.releases" :key="v.id" :value="v.id" :label="v.version" :disabled="!runtimeInstalled(v.id) && !runtimeInstallable(v.id)" :data-php-security="rt.family==='php' ? phpSecurityFor(rt.releases,v.id)?.status : undefined">{{ v.version }}<template v-if="runtimeInstallLabel(v.id) || runtimeInstalled(v.id)"> · {{ runtimeCardStatus(v.id, true).label }}</template> · {{ { security: '安全维护', active: '常规维护', stable: 'Stable', mainline: 'Mainline', eol: '维护已结束 · 兼容迁移', lts: 'LTS', maintenance: '维护版本' }[v.channel] || v.channel }}</el-option></template>
                        <template v-else><el-option v-for="v in rt.versions" :key="v" :value="v" :label="v" /></template>
                      </el-select>
                    </div>
                    <el-tag disable-transitions :type="runtimeCardStatus(versions[rt.family] || '', rt.state === 'available').type" size="small">{{
                      runtimeCardStatus(versions[rt.family] || '', rt.state === 'available').label
                    }}</el-tag>
                  </div>
                  <p>{{ rt.description }}</p>
                  <div class="runtime-card-footer">
                  <div class="runtime-card-tags"><span v-for="tag in runtimeCardTags[rt.family] || []" :key="tag">{{ tag }}</span></div>
                  <template v-if="rt.state === 'available'">
                    <el-button
                      v-if="
                        rt.family === 'docker' &&
                        runtimeInstalled(versions[rt.family] || '')
                      "
                      class="runtime-install-button"
                      type="primary"
                      @click="dockerManager?.open()"
                      >打开管理</el-button
                    >
                    <el-button
                      v-else-if="
                        rt.family === 'redis' &&
                        runtimeInstalled(versions[rt.family] || '')
                      "
                      class="runtime-install-button"
                      type="primary"
                      @click="redisManager?.open()"
                      >实例管理</el-button
                    >
                    <el-button
                      v-else-if="
                        rt.family === 'node' &&
                        runtimeInstalled(versions[rt.family] || '')
                      "
                      class="runtime-install-button"
                      type="primary"
                      @click="nodeManager?.open()"
                      >项目管理</el-button
                    >
                    <el-button
                      v-else-if="
                        rt.family === 'mariadb' &&
                        runtimeInstalled(versions[rt.family] || '')
                      "
                      class="runtime-install-button"
                      type="primary"
                      @click="mariadbManager?.open()"
                      >实例管理</el-button
                    >
                    <div v-else class="runtime-card-actions">
                      <el-button v-if="runtimeInstalled(versions[rt.family] || '')" @click="openRuntimeSettings(rt.family, versions[rt.family])">设置</el-button>
                      <el-button
                        type="primary"
                        :disabled="runtimeBusy(versions[rt.family] || '') || (!runtimeInstalled(versions[rt.family] || '') && runtimeInstallBlocked)"
                        @click="runtimeInstalled(versions[rt.family] || '') ? openVersionManager(rt.family) : installRuntime(rt.family)"
                      >{{ runtimeCardAction(versions[rt.family] || '') }}</el-button>
                    </div>
                    <div class="runtime-note">
                      {{
                        rt.family === "docker"
                          ? "Debian 签名仓库 · 固定 Engine 与 Compose 版本"
                          : rt.family === "mysql"
                            ? "官方二进制 · PGP 与 SHA-256 校验"
                            : rt.family === "mariadb"
                              ? "MariaDB Foundation 官方 x86_64 二进制 · SHA-256 校验"
                              : rt.family === "node"
                                ? "官方二进制 · 官方 SHA-256 清单"
                                : rt.family === "apache"
                                  ? "Apache 官方源码 · 官方 SHA-256 清单"
                                  : "官方源码 · SHA-256 校验"
                      }}<br />{{
                        rt.family === "php"
                          ? "CLI、FPM 与常用扩展一并构建"
                          : rt.family === "mysql"
                            ? "安装程序后，在数据库页面创建独立实例"
                            : rt.family === "mariadb"
                              ? "11.4 与 11.8 LTS 可在独立目录中并存"
                              : rt.family === "docker"
                                ? "安装后在此页管理容器、镜像和 Compose 项目"
                                : rt.family === "redis"
                                  ? "服务端与客户端共存，下一步创建独立实例"
                                  : rt.family === "node"
                                    ? "node 与 npm 随精确版本独立共存"
                                    : rt.family === "apache"
                                      ? "独立安装，不替换当前 Nginx 全局入口"
                                      : "独立安装，入口切换将单独验证"
                      }}
                    </div>
                  </template>
                  <div v-else class="runtime-note">
                    实际安装与兼容性验证将按版本逐项接入。
                  </div>
                  </div>
                </article>
                <article v-if="showPanelRuntime" class="panel-card runtime-card panel-runtime-card">
                  <div class="runtime-card-head">
                    <span class="software-icon panel-icon"><el-icon v-if="airy"><MostlyCloudy/></el-icon><PanelIcon v-else name="brand" /></span>
                    <div class="runtime-product">
                      <h2>云栈面板</h2>
                      <span class="runtime-panel-version" :title="panelVersion" :aria-label="`当前面板版本：${panelVersionLabel(panelVersion)}`" tabindex="0">{{ panelVersionLabel(panelVersion) }}</span>
                    </div>
                    <el-tag disable-transitions type="success" size="small"
                      >已安装</el-tag
                    >
                  </div>
                  <div class="runtime-card-footer">
                  <div class="runtime-card-tags"><span>运维工具</span><span>服务器管理</span></div>
                  <el-button
                    class="runtime-install-button"
                    type="primary"
                    @click="go('overview')"
                    >打开面板</el-button
                  >
                  <div class="runtime-note">
                    运维工具 · 服务器管理<br />当前控制台已连接实际 Linux
                    执行服务
                  </div>
                  </div>
                </article>
                <article v-for="app in filteredSoftwareApps" :key="app.id" class="panel-card runtime-card security-runtime-card">
                  <div class="runtime-card-head">
                    <SoftwareLogo :family="app.family === 'module' ? app.id : app.family" />
                    <div class="runtime-product"><h2>{{ app.name }}</h2><span>{{ localSoftwareVersionLabel(app, softwareStatus(app.id)) }} · {{ app.source }}</span></div>
                    <el-tag disable-transitions :type="securityRecoveryBlocked(app.id) ? 'warning' : softwareStatus(app.id)?.installed ? (softwareStatus(app.id)?.healthy ? 'success' : 'warning') : 'info'" size="small">{{ softwareState(app.id) === 'unknown' ? '状态待核对' : securityRecoveryBlocked(app.id) ? securityRecoveryLabel(app.id) : softwareStatus(app.id)?.installed ? (softwareStatus(app.id)?.healthy ? '已安装' : '待核对') : '可安装' }}</el-tag>
                  </div>
                  <p>{{ app.description }}</p>
                  <div class="runtime-card-tags"><span v-for="tag in runtimeCardTags[app.family] || app.capabilities.slice(0, 3)" :key="tag">{{ tag }}</span></div>
                  <div class="runtime-card-actions">
                    <el-button v-if="softwareStatus(app.id)?.installed" @click="openSoftwareApp(app)">设置</el-button>
                    <el-button v-if="hasSecurityRecovery(app.id)" @click="openSoftwareApp(app)">恢复记录</el-button>
                    <el-button type="primary" :disabled="(isSecuritySoftware(app.id) && !registrySecurityReady) || (pendingRegistrySecurity(app.id) && !softwareStatus(app.id)?.installed) || runtimeBusy(app.id) || securityRecoveryBlocked(app.id)" @click="softwareStatus(app.id)?.installed ? openSoftwareApp(app) : installSoftwareApp(app)">{{ softwareState(app.id) === 'unknown' ? '核对状态' : pendingRegistrySecurity(app.id) && !softwareStatus(app.id)?.installed ? '等待原请求' : securityRecoveryBlocked(app.id) ? '等待恢复核对' : runtimeBusy(app.id) ? '执行中' : softwareStatus(app.id)?.installed ? '打开管理' : '安装' }}</el-button>
                  </div>
                </article>
                <article v-for="app in filteredBuiltInApps" :key="app.id" class="panel-card runtime-card built-in-runtime-card">
                  <div class="runtime-card-head">
                    <SoftwareLogo :family="app.family" />
                    <div class="runtime-product"><h2>{{ app.name }}</h2><span>{{ app.templateId ? 'Docker 应用模板' : '面板原生模块' }}</span></div>
                    <el-tag disable-transitions :type="app.templateId ? 'info' : 'success'" size="small">{{ app.templateId ? '可创建实例' : '已内置' }}</el-tag>
                  </div>
                  <p>{{ app.description }}</p>
                  <div class="runtime-card-tags"><span v-for="tag in app.tags" :key="tag">{{ tag }}</span></div>
                  <el-button class="runtime-install-button" type="primary" @click="openBuiltInStoreApp(app)">{{ app.templateId ? '创建 Docker 实例' : '打开管理' }}</el-button>
                  <div class="runtime-note">{{ app.templateId ? '固定镜像版本 · 回环端口 · 受管 Compose 生命周期' : '不重复安装同类 Web 工具；直接使用面板已验证的原生功能' }}</div>
                </article>
                <el-empty v-if="!filteredRegistryApps.length && !filteredCatalog.length && !filteredBuiltInApps.length && !filteredSoftwareApps.length && !showPanelRuntime" class="store-filter-empty" description="当前筛选条件下没有软件" :image-size="56">
                  <el-button v-if="storeSearch || storeCategory !== 'all' || storeStatus !== 'all'" @click="showAllStoreApps">重置筛选</el-button>
                </el-empty>
              </div>
            <template #installed>
              <InstalledSoftwareTable :rows="storeInstalledRows" :searching="!!storeInstalledSearch.trim()" @reset-search="storeInstalledSearch = ''" @settings="openInstalledSoftware">
                <template #action="{ row }">
                  <StoreStreamCheck v-if="row.id === 'app:load-balance' && canCheckStream" :receipt="balanceReceipt" :read="permittedRead" />
                  <el-button v-if="row.app?.update" size="small" type="warning" :icon="Top"
                    :disabled="storeUpdateDisabled(row.app.entry)" @click="submitStoreUpdate(row.app.entry)">升级</el-button>
                  <el-button v-else-if="row.runtime?.id === storeNginx?.selected_id && row.state === 'running' && storeNginx?.reload_revision"
                    size="small" :icon="Refresh" :loading="storeNginxReloading" @click="reloadStoreNginx">重载</el-button>
                </template>
                <template #more="{ row }">
                  <el-dropdown trigger="click" @command="(command: string) => installedSoftwareMenu(row.id, command)">
                    <el-button size="small" :icon="MoreFilled" :aria-label="`${row.name}更多操作`" />
                    <template #dropdown><el-dropdown-menu>
                      <el-dropdown-item v-if="row.path" command="copy">复制安装路径</el-dropdown-item>
                      <el-dropdown-item v-if="row.runtime" command="references">查看引用</el-dropdown-item>
                      <el-dropdown-item v-if="row.app" command="info">安装与兼容信息</el-dropdown-item>
                      <el-dropdown-item v-if="canRetireStoreRuntime(row.runtime)" command="retire">卸载</el-dropdown-item>
                    </el-dropdown-menu></template>
                  </el-dropdown>
                </template>
              </InstalledSoftwareTable>
            </template>
          </SoftwareStorePage>
          <el-drawer v-model="storeDetailsOpen" :title="storeDetailsApp ? registryName(storeDetailsApp) + ' · 详情' : '软件详情'"
            size="min(760px, 100vw)" append-to-body class="software-manager-drawer">
            <template v-if="storeDetailsApp">
              <div class="software-manager-identity">
                <SoftwareLogo :family="storeDetailsApp.id.startsWith('php-') ? 'php' : storeDetailsApp.id" />
                <div><h2>{{ registryName(storeDetailsApp) }} <code class="software-version">{{ storeAppVersion(storeDetailsApp) }}</code></h2>
                  <small>{{ storeAppStateLabel(storeDetailsApp) }}</small></div>
              </div>
              <p>{{ storeDetailsApp.summary }}</p>
              <RegistryInspection :key="storeDetailsApp.id" :app="storeDetailsApp" :status="registryStatus(storeDetailsApp.id)" />
              <p v-if="storeDetailsApp.id === 'nginx'" data-testid="registry-nginx-ingress">{{ registryNginxIngressLabel(runtimes) }}</p>
              <p>{{ storeAppVersionDetails(storeDetailsApp) }}</p>
              <p>{{ registryStatus(storeDetailsApp.id)?.detail }}</p>
              <p v-if="registryComposeNotice(storeDetailsApp.provider, registryStatus(storeDetailsApp.id))">
                {{ registryComposeNotice(storeDetailsApp.provider, registryStatus(storeDetailsApp.id))?.detail }}</p>
              <p v-if="registryStatus(storeDetailsApp.id)?.update_detail">{{ registryStatus(storeDetailsApp.id)?.update_detail }}</p>
              <p v-if="registryStatus(storeDetailsApp.id)?.compatibility_detail">{{ registryStatus(storeDetailsApp.id)?.compatibility_detail }}</p>
              <el-alert v-if="storeDetailsApp.risk === 'eol'" title="已停止维护，仅限隔离兼容迁移" type="warning" :closable="false" />
            </template>
            <template v-if="storeDetailsApp" #footer>
              <el-button @click="storeDetailsOpen = false">关闭</el-button>
              <el-button v-if="registryStoreInstalled(storeDetailsApp)" type="primary" @click="storeDetailsOpen = false; openRegistryApp(storeDetailsApp)">打开管理</el-button>
              <el-button v-else type="primary" :disabled="storeInstallDisabled(storeDetailsApp)" @click="storeDetailsOpen = false; installRegistryApp(storeDetailsApp)">验签并安装</el-button>
            </template>
          </el-drawer>
          <details v-if="!themeMarket && storeView === 'browse'" class="software-store-extra panel-card">
            <summary>安装任务与常用组合</summary>
            <aside class="store-side">
              <section class="panel-card store-queue">
                <div class="store-side-title">
                  <h3>安装队列（{{ storeInstallQueue.length }}）</h3>
                  <button @click="go('jobs')">全部任务 ›</button>
                </div>
                <button
                  v-for="job in storeInstallQueue.slice(0, 2)"
                  :key="job.id"
                  type="button"
                  class="queue-item"
                  :aria-label="`查看安装任务：${jobTarget(job)}`"
                  :aria-describedby="`store-queue-stage-${job.id}`"
                  @click="openStoreJob(job.id)"
                >
                  <SoftwareLogo :family="job.kind === 'waf_engine_build' ? 'nginx-waf' : job.target_id" />
                  <span class="queue-content">
                    <strong :title="jobTarget(job)">{{ jobTarget(job) }}</strong>
                    <small :id="`store-queue-stage-${job.id}`" :title="storeQueueStage(job)">
                      {{ label(job.state) }} · {{ storeQueueStage(job) }}
                    </small>
                  </span>
                  <el-icon class="queue-open-icon" aria-hidden="true"><ArrowRight /></el-icon>
                </button>
                <div v-if="!storeInstallQueue.length" class="store-empty">当前没有安装任务</div>
              </section>
              <section class="panel-card store-bundles">
                <div class="store-side-title">
                  <h3>常用组合推荐</h3>
                  <button type="button" aria-label="查看全部软件与部署模板" @click="showAllStoreApps">查看更多 ›</button>
                </div>
                <div class="bundle-item">
                  <div class="bundle-logos" aria-hidden="true"><SoftwareLogo family="nginx" /><SoftwareLogo family="php" /></div>
                  <div>
                    <strong>LNMP</strong><small>Nginx + PHP + MySQL<br />多版本独立安装</small>
                  </div>
                  <button
                    :disabled="runtimeInstallBlocked" @click="installBundle('LNMP', ['nginx', 'php', 'mysql'])"
                  >
                    一键安装
                  </button>
                </div>
                <div class="bundle-item">
                  <div class="bundle-logos" aria-hidden="true"><SoftwareLogo family="apache" /><SoftwareLogo family="php" /></div>
                  <div>
                    <strong>LAMP</strong><small>Apache + PHP + MySQL<br />独立目录与站点绑定</small>
                  </div>
                  <button
                    :disabled="runtimeInstallBlocked" @click="installBundle('LAMP', ['apache', 'php', 'mysql'])"
                  >
                    一键安装
                  </button>
                </div>
                <div class="bundle-item">
                  <SoftwareLogo family="docker" />
                  <div>
                    <strong>Docker 环境</strong><small>Docker + Compose<br />受管容器与应用模板</small>
                  </div>
                  <button :disabled="!runtimeInstalled(versions.docker) && runtimeInstallBlocked"
                    @click="
                      runtimeInstalled(versions.docker)
                        ? dockerManager?.open()
                        : installBundle('Docker 环境', ['docker'])
                    "
                  >
                    {{
                      runtimeInstalled(versions.docker)
                        ? "打开管理"
                        : "一键安装"
                    }}
                  </button>
                </div>
                <div class="bundle-item">
                  <SoftwareLogo family="wordpress" />
                  <div>
                    <strong>博客系统</strong
                    ><small>WordPress + MariaDB<br />独立数据库容器</small>
                  </div>
                  <button :disabled="!runtimeInstalled(versions.docker) && runtimeInstallBlocked"
                    @click="
                      runtimeInstalled(versions.docker)
                        ? dockerManager?.openTemplate('wordpress-blog')
                        : installBundle('Docker 环境', ['docker'])
                    "
                  >
                    {{ runtimeInstalled(versions.docker) ? '部署应用' : '安装 Docker' }}
                  </button>
                </div>
                <div class="bundle-item">
                  <SoftwareLogo family="node" />
                  <div>
                    <strong>Node.js 开发环境</strong
                    ><small>Node.js + Nginx<br />项目、进程与站点管理</small>
                  </div>
                  <button :disabled="!runtimeInstalled(versions.node) && runtimeInstallBlocked"
                    @click="
                      runtimeInstalled(versions.node)
                        ? nodeManager?.open()
                        : installBundle('Node.js 开发环境', ['node', 'nginx'])
                    "
                  >
                    {{
                      runtimeInstalled(versions.node) ? "打开管理" : "一键安装"
                    }}
                  </button>
                </div>
              </section>
            </aside>
          </details>
          <MemcachedAppUpdate v-if="memcachedActor && canReadPath(accessPlan, '/app-registry')" :key="securityWorkspaceEpoch" ref="memcachedAppUpdate" :api="api" :actor="memcachedActor" @changed="refresh()" />
          <MemcachedHistory v-if="memcachedActor && canReadPath(accessPlan, '/app-registry')" :key="securityWorkspaceEpoch" ref="memcachedHistory" :api="api" :actor="memcachedActor" />
          <MemcachedUnixManager v-if="memcachedActor && canReadPath(accessPlan, '/app-registry')" :key="securityWorkspaceEpoch" ref="memcachedUnixManager" :api="api" :actor="memcachedActor" :sites="sites" :full-admin="unscopedAdministrator" @changed="refresh()" @legacy="memcachedHistory?.open((registryStatus('memcached')?.instances||[]).filter(v=>v.version!=='1.6.45-compat4'))" />
          
          <el-dialog v-model="versionManagerOpen" :title="`${versionManagerRuntime?.name || '软件'} · 版本管理`" width="500px">
            <el-select v-model="versionManagerSelection" style="width: 100%" aria-label="选择另一软件版本" placeholder="当前目录中没有待安装版本">
              <el-option v-for="item in versionManagerRuntime?.releases || []" :key="item.id" :value="item.id" :label="`${item.version} · ${runtimeInstallLabel(item.id) || (runtimeInstalled(item.id) ? '已安装' : item.channel)}`" :disabled="runtimeInstalled(item.id) || !runtimeInstallable(item.id) || runtimeBusy(item.id)" />
            </el-select>
            <template #footer><el-button @click="versionManagerOpen = false">关闭</el-button><el-button type="primary" :disabled="runtimeInstallBlocked || !versionManagerSelection || !versionManagerAvailable.some(item => item.id === versionManagerSelection)" @click="installSelectedVersion">安装所选版本</el-button></template>
          </el-dialog>
          <RedisManager :csrf="csrf" :access="accessPlan"
            ref="redisManager"
            :api="api"
            :installed="runtimes.installed"
          />
          <MariaDBManager
            ref="mariadbManager"
            :api="api"
            :csrf="csrf"
            :installed="runtimes.installed"
          />
          <NodeManager
            ref="nodeManager"
            :api="api"
            :installed="runtimes.installed"
            :sites="sites"
          />
        </template>
        <SiteSettingsManager
          v-model="settingsOpen"
          :actor="user"
          :csrf="csrf"
          :site-id="settingsSiteID"
          :initial-tab="settingsInitialTab"
          @showjobs="go('jobs')"
          @showsoftware="go('runtimes')"
          :waf-status="softwareApps.status.find(item=>item.id==='nginx-waf')"
          :can-bind-load-balance="canOpenAppModule(accessPlan, 'load-balance')"
          :can-manage-quota="unscopedAdministrator"
          :can-manage-php-slow-log="unscopedAdministrator"
          :api="api"
          :on-job="revealJob"
        />
        <BatchSSLManager
          v-model:visible="batchSSLOpen"
          v-model="selectedSiteIDs"
          :sites="sites"
          :api="api"
          :on-submitted="refresh"
        />
        <SiteArchiveManager v-model="siteArchivesOpen" :api="api" @job="revealJob" @changed="refresh" />
        <FileManager
          v-if="view === 'files'"
          ref="fileManager"
          :api="api"
          :sites="sites"
          :csrf="csrf"
          :initialSiteID="fileSiteID"
          :access="accessPlan"
          @open-terminal="go('terminal')"
        />
        <DatabaseManager
          v-if="view === 'databases'"
          ref="databaseManager"
          :actor="user"
          :api="api"
          :csrf="csrf"
          :installed="runtimes.installed"
          :on-job="revealJob"
          :open-redis="(id?: string, db?: number) => redisManager?.open(id, db)"
          @showjobs="go('jobs')"
        />
        <RedisManager :csrf="csrf" :access="accessPlan"
          v-if="view === 'databases'"
          ref="redisManager"
          :api="api"
          :installed="runtimes.installed"
          @changed="databaseManager?.refresh(true)"
        />
        <MonitoringManager
          v-if="view === 'monitor'"
          ref="monitoringManager"
          :api="api"
        />
        <ScheduleManager
          v-if="view === 'schedules'"
          ref="scheduleManager"
          :actor="user"
          :csrf="csrf"
          :api="api"
          @viewjob="revealJob"
        />
        <BackupManager
          v-if="view === 'backups'"
          ref="backupManager"
          :actor="user"
          :api="api"
          :csrf="csrf"
          :on-job="revealJob"
          :sites="sites"
        />
        <CertificateManager
          v-if="view === 'certificates'"
          ref="certificateManager"
          :actor="user"
          :csrf="csrf"
          @showjobs="go('jobs')"
          :api="api"
          :sites="sites"
          :on-job="revealJob"
        />
        <div v-if="view === 'panel-access'" class="settings-page" :class="{ 'basic-layout': settingsTab === 'basic' }">
          <nav class="panel-card settings-tabs" aria-label="面板设置分类">
            <button
              :class="{ active: settingsTab === 'basic' }"
              @click="settingsTab = 'basic'"
            >
              <span class="settings-tab-library-icon" aria-hidden="true" v-html="settingsTabIcon"></span>基本设置
            </button>
            <button
              :class="{ active: settingsTab === 'account' }"
              @click="settingsTab = 'account'"
            >
              <el-icon><User /></el-icon>管理员账户
            </button>
            <button
              :class="{ active: settingsTab === 'security' }"
              @click="settingsTab = 'security'"
            >
              <PanelIcon name="security" />安全设置
            </button>
            <button
              :class="{ active: settingsTab === 'notice' }"
              @click="settingsTab = 'notice'"
            >
              <el-icon><Bell /></el-icon>通知设置
            </button>
            <button
              :class="{ active: settingsTab === 'theme' }"
              @click="settingsTab = 'theme'"
            >
              <el-icon><Brush /></el-icon>主题与显示
            </button>
          </nav>
          <template v-if="settingsTab === 'basic'">
            <div class="settings-main-grid">
              <div v-if="canOpenAppModule(accessPlan, 'user-manager')" class="settings-app-toolbar"><el-button @click="openAppModule('user-manager')">账户与授权管理</el-button></div>
              <PanelAccessManager
                ref="panelAccessManager"
                :api="api"
                :theme="theme"
                :sidebar-style="sidebarStyle"
                :display-density="displayDensity"
                :on-session="replaceAccountSession"
                :on-busy="(value) => (accountChanging = value)"
                @tab="(value) => (settingsTab = value)"
                @theme="setTheme"
                @sidebar-style="setSidebarStyle"
                @display-density="setDisplayDensity"
              />
              <aside class="settings-side-column">
                <section class="panel-card system-info-card">
                  <div class="settings-card-title">
                    <el-icon><InfoFilled /></el-icon>
                    <h2>系统信息</h2>
                  </div>
                  <dl>
                    <dt>面板版本</dt>
                    <dd><PanelUpdateManager v-if="canManagePanelUpdates" :key="csrf" ref="panelUpdateManager" :api="api" :version="panelVersion" /><span v-else>{{ panelVersionLabel(panelVersion) }}</span></dd>
                    <dt>操作系统</dt>
                    <dd>{{ overview?.os || "—" }}</dd>
                    <dt>内核版本</dt>
                    <dd>{{ overview?.kernel || "—" }}</dd>
                    <dt>服务器时间</dt>
                    <dd title="来自服务器采样时间，按面板界面时区显示">{{ serverSampleTime }}</dd>
                    <dt>运行时间</dt>
                    <dd>{{ uptime }}</dd>
                    <dt>面板目录</dt>
                    <dd>/opt/panel</dd>
                    <dt>日志查看</dt>
                    <dd>journalctl -u panel</dd>
                  </dl>
                </section>
              </aside>
            </div>
          </template>
          <AccountManager
            v-else-if="settingsTab === 'account'"
            ref="accountManager"
            :api="api"
            :on-session="replaceAccountSession"
            :on-busy="(value) => (accountChanging = value)"
          />
          <SecurityManager
            v-else-if="settingsTab === 'security'"
            ref="securityManager"
            :api="api"
            :ban-policy-loading="banPolicyOpening"
            @edit-ssh-ban-policy="openSSHBanPolicy"
            @navigate="go"
          />
          <template v-else-if="settingsTab === 'notice'">
            <OutboundNotifications v-if="canConfigureOutbound" :key="csrf" :api="outboundNotificationsAPI" />
            <NotificationManager
              ref="notificationManager"
              :api="api"
              @updated="refresh"
            />
          </template>
          <section v-else class="panel-card theme-settings-card">
            <div class="settings-card-title">
              <el-icon><Brush /></el-icon>
              <h2>主题与显示</h2>
            </div>
            <ThemeCenter :api="api" :admin="accessPlan?.host_admin===true" :can-store="canOpenView(accessPlan,'runtimes')" @store="go('runtimes');themeMarket=true"/>
            <div class="theme-preview" role="group" aria-label="色彩模式">
              <span v-if="airy">色彩模式</span>
              <button type="button" :class="{ active: theme === 'light' }" aria-label="浅色主题" :aria-pressed="theme === 'light'" @click="setTheme('light')"><img class="theme-thumb light" :src="themeLightPreview" alt="" :draggable="false" /><strong>浅色主题</strong></button>
              <button type="button" :class="{ active: theme === 'dark' }" aria-label="深色主题" :aria-pressed="theme === 'dark'" @click="setTheme('dark')"><img class="theme-thumb dark" :src="themeDarkPreview" alt="" :draggable="false" /><strong>深色主题</strong></button>
            </div>
            <div class="display-options">
              <label>侧边栏样式 <el-select :model-value="sidebarStyle" aria-label="侧边栏样式" @change="setSidebarStyle"><el-option value="default" label="默认样式"/><el-option value="compact" label="紧凑图标栏"/></el-select></label>
              <label>显示密度 <el-select :model-value="displayDensity" aria-label="显示密度" @change="setDisplayDensity"><el-option value="comfortable" label="舒适（推荐）"/><el-option value="compact" label="紧凑"/></el-select></label>
            </div>
          </section>
        </div>
        <SecurityManager
          v-if="view === 'security'"
          ref="securityManager"
          :api="api"
          :ban-policy-loading="banPolicyOpening"
          @edit-ssh-ban-policy="openSSHBanPolicy"
          @navigate="go"
        />
        <section v-if="wafPageVisited && securityWorkspaceScope && canOpenView(accessPlan, 'nginx-waf')"
          v-show="view === 'nginx-waf'" class="panel-card" aria-label="网站防火墙工作台">
          <WafWorkspace :key="securityWorkspaceEpoch" :api="securityWorkspaceScope.api" :actor="securityWorkspaceScope.actor"
            :initial-nginx-target="wafInitialTarget" :active="view === 'nginx-waf'"
            :on-install="securityWorkspaceScope.install" :on-job="securityWorkspaceScope.job"
            :on-site-settings="canManageSites ? (id: string) => openSiteSettings(id, 'waf') : undefined" />
        </section>
        <SecurityAppManager v-if="securityWorkspaceScope" :key="securityWorkspaceEpoch" ref="softwareManager" :api="securityWorkspaceScope.api" :actor="securityWorkspaceScope.actor" :on-job="securityWorkspaceScope.job" :on-install="securityWorkspaceScope.install" :can-read-host-audit="accessPlan?.host_admin === true" @waf-site-settings="openSiteSettings($event, 'waf')" />
        <TerminalManager
          v-if="view === 'terminal'"
          ref="terminalManager"
          :overview="overview"
          :csrf="csrf"
          :refresh-environment="loadOverview"
          @open="go"
        />
        <SystemToolsManager :grouped="airy" :allowed="(id:string)=>canOpenView(accessPlan,id)" v-if="view === 'system-tools'" @open="go" />
        <AccountManager
          ref="accountManager"
          v-if="view === 'account'"
          :api="api"
          :on-session="replaceAccountSession"
          :on-busy="(value) => (accountChanging = value)"
        />
        <section v-if="view === 'jobs'" class="panel-card list-card jobs-card">
          <div class="table-toolbar">
            <div class="tabs-label">
              执行记录 <span class="count-badge">{{ jobs.length }}</span>
            </div>
            <small class="muted job-state-summary" aria-label="任务排队与执行统计"><span>{{ jobs.filter(j => j.state === 'queued').length }} 个任务排队中</span><span>{{ jobs.filter(j => j.state === 'running').length }} 个任务执行中</span></small>
          </div>
          <el-table :data="jobs" empty-text="暂无任务"
            ><el-table-column label="任务 / 对象" min-width="190"
              ><template #default="{ row }"
                ><strong>{{ jobNames[row.kind] }}</strong
                ><span class="table-secondary">{{
                  jobTarget(row)
                }}</span></template
              ></el-table-column
            ><el-table-column label="状态" width="110"
              ><template #default="{ row }"
                ><el-tag
                  disable-transitions
                  :type="statusType(row.state)"
                  size="small"
                  >{{ label(row.state) }}</el-tag
                ></template
              ></el-table-column
            ><el-table-column label="最近结果" min-width="260"
              ><template #default="{ row }"
                ><span :class="{ 'error-text': row.error }">{{
                  jobResult(row)
                }}</span></template
              ></el-table-column
            ><el-table-column label="更新时间" min-width="160"
              ><template #default="{ row }">{{
                date(row.updated_at)
              }}</template></el-table-column
            ><el-table-column label="操作" width="155" fixed="right"
              ><template #default="{ row }"
                ><el-button link type="primary" @click="openJob(row)"
                  >详情</el-button
                ><el-button
                  v-if="row.kind !== 'restore_archive' && !row.whole_instance_restore && canRetryJob(row)"
                  link
                  type="warning"
                  @click="retry(row)"
                  >核对并重试</el-button
                ></template
              ></el-table-column
            ></el-table
          >
        </section>
        <section v-if="view === 'audit'" class="panel-card list-card">
          <div class="table-toolbar">
            <div class="tabs-label">
              操作审计 <span class="count-badge">{{ audits.length }}</span>
            </div>
            <small class="muted">最近 200 条</small>
          </div>
          <div v-if="airy" class="runtime-shortcuts"><el-input aria-label="搜索操作或对象" placeholder="搜索最近 200 条中的操作或对象" v-model="auditTerm" clearable/>
            <el-select v-model="auditActor" clearable placeholder="全部操作者" aria-label="操作者"><el-option v-for="actor in auditActors" :key="actor" :label="actor" :value="actor"/></el-select>
            <el-select v-model="auditResult" clearable placeholder="全部结果" aria-label="结果"><el-option v-for="s in auditResults" :key="s" :label="label(s)" :value="s"/></el-select>
            <el-button @click="auditTerm=auditActor=auditResult=''">重置</el-button></div>
          <el-table :data="airy?visibleAudits:audits" empty-text="暂无记录"
            ><el-table-column v-if="airy" type="expand"><template #default="{row}"><div class="audit-inspect">{{row.action}} · {{row.target}} · {{label(row.result)}}<p v-if="auditJob(row)?.error">{{auditJob(row)?.error}}</p><el-button v-if="auditJob(row)" type="primary" link @click="openJob(auditJob(row)!)">查看任务</el-button><small v-else>本次返回的任务中无直接关联记录</small></div></template></el-table-column><el-table-column
              prop="actor"
              label="操作者"
              width="115"
            /><el-table-column
              prop="action"
              label="操作"
              min-width="150"
            ><template #default="{ row }"><span :title="row.action">{{ auditActionLabel(row.action) }}</span></template></el-table-column><el-table-column
              prop="target"
              label="对象"
              min-width="230"
              show-overflow-tooltip
            /><el-table-column label="结果" width="110"
              ><template #default="{ row }"
                ><el-tag
                  disable-transitions
                  :type="statusType(row.result)"
                  size="small"
                  >{{ label(row.result) }}</el-tag
                ></template
              ></el-table-column
            ><el-table-column label="时间" min-width="165"
              ><template #default="{ row }">{{
                date(row.created_at)
              }}</template></el-table-column
            ></el-table
          >
        </section>
        <el-dialog
          :model-value="!!updateReminder"
          title="发现新版本"
          width="min(420px, 94vw)"
          @close="dismissUpdateReminder('later')"
        >
          <p v-if="updateReminder">{{ updateReminder.current }} → {{ updateReminder.version }}</p>
          <p v-if="updateReminder?.blocked_reason" role="status">{{ updateReminder.blocked_reason }}</p>
          <template #footer>
            <el-button @click="dismissUpdateReminder('ignore')">忽略此版本</el-button>
            <el-button @click="dismissUpdateReminder('later')">稍后更新</el-button>
            <el-button type="primary" :disabled="!!updateReminder?.blocked_reason" @click="openUpdateFromReminder">立即更新</el-button>
          </template>
        </el-dialog>
        <component :is="appModuleComponent" v-if="appModuleComponent" ref="appModuleManager" :api="appModuleAPI" :on-job="appModuleJob" :on-install="appModuleInstall" :registry="appRegistry" :access="accessPlan" @php-site-settings="openSiteSettings($event, 'php')" @site-logs="openStatisticsSiteLogs" @site-limits="canManageSites && !settingsOpen && openSiteSettings($event, 'limit')" @disk-files="openDiskResultDirectory" @outbound-settings="openOutboundSettings" />
        <el-dialog :model-value="appModuleLoading || !!appModuleLoadError" title="加载应用管理界面" width="min(520px, 94vw)" :close-on-click-modal="false" @close="cancelAppModuleLoad">
          <p v-if="appModuleLoading" role="status">正在加载 {{appModuleLoadTarget}}…</p>
          <el-alert v-if="appModuleLoadError" :title="appModuleLoadError" type="error" :closable="false"/>
          <p v-if="appModuleReloadRequired" role="note">浏览器可能保留失败的模块记录，需要刷新面板后重新打开应用。刷新会清除当前页面未保存的内容，不会自动重试已提交的任务。</p>
          <template #footer><el-button @click="cancelAppModuleLoad">{{appModuleLoading ? '取消界面加载' : '关闭加载提示'}}</el-button><el-button v-if="appModuleLoadError && appModuleReloadRequired" type="primary" @click="reloadAppModuleWorkspace">刷新面板</el-button><el-button v-else-if="appModuleLoadError" type="primary" @click="openAppModule(appModuleLoadTarget)">重试打开界面</el-button></template>
        </el-dialog>
      </div>
    </main>
    <el-dialog
      v-if="canManageSites"
      v-model="createOpen"
      title="添加站点"
      width="640px"
      class="create-dialog website-create-dialog"
      :close-on-click-modal="false"
      >
      <SiteCreateRequests ref="siteCreateRequests" :actor="user" :csrf="csrf" :api="api"
        @registered="siteCreateRegistered" @viewjob="openStoreJob" @showjobs="createOpen = false; go('jobs')" />

      <form v-if="siteCreateRequests?.canBegin" @submit.prevent="create" class="site-form website-create-form">
        <label for="site-name">网站名称</label
        ><input
          id="site-name"
          v-model="siteName"
          required
          maxlength="60"
          placeholder="网站备注"
        /><label for="site-slug">站点标识</label
        ><input
          id="site-slug"
          v-model="slug"
          required
          pattern="[a-z][a-z0-9-]{2,31}"
          placeholder="my-site"
          maxlength="32"
        />
        <label for="site-domain">主域名</label>
        <input
          id="site-domain"
          v-model="primaryDomain"
          maxlength="253"
          placeholder="example.com"
        />
        
        <label>运行环境</label
        ><el-select
          v-model="createPHP"
          :empty-values="[null, undefined]"
          aria-label="网站运行环境"
          ><el-option value="" label="静态站点" /><el-option
            v-for="rt in installedPHP"
            :key="rt.id"
            :value="rt.id"
            :label="'PHP ' + rt.version"
        /></el-select>
        <template v-if="createPHP">
          <label>进程管理模式</label>
          <el-select v-model="createPHPManager" aria-label="新网站 FPM 进程管理模式">
            <el-option value="dynamic" label="动态（推荐）" />
            <el-option value="ondemand" label="按需" />
          </el-select>
          
        </template>
        <div class="dialog-actions">
          <el-button @click="createOpen = false">取消</el-button
          ><el-button type="primary" native-type="submit" :loading="creating"
            >确定</el-button
          >
        </div>
      </form></el-dialog
    >
    <el-dialog
      v-model="phpOpen"
      title="网站 PHP 版本"
      width="500px"
      class="create-dialog"
      :close-on-click-modal="false"
      :show-close="!submittingPHP"
      :close-on-press-escape="!submittingPHP"
    >
      <template v-if="phpTarget"
        ><p class="dialog-intro">
          {{ phpTarget.name }} · {{ phpTarget.domain }}
        </p>
        <p>
          {{ pendingPHPSwitch ? "提交时环境" : "当前环境" }}：{{
            phpTarget.php_version_id?.replace("php-", "PHP ") || "静态站点"
          }}
        </p>
        <el-select
          v-model="phpSelection"
          :empty-values="[null, undefined]"
          :disabled="submittingPHP || !!pendingPHPSwitch"
          aria-label="目标 PHP 版本"
          style="width: 100%"
          ><el-option value="" label="静态站点（禁止执行 PHP）" /><el-option
            v-for="rt in installedPHP"
            :key="rt.id"
            :value="rt.id"
            :label="'PHP ' + rt.version"
        /></el-select>
        <p class="muted">
          先验证候选 PHP 进程，再检查 Nginx 配置与实际访问。成功后同步该站点的
          CLI 绑定；失败保留原版本。
        </p>
        <p v-if="phpPreview" data-testid="php-switch-preview-mode">{{ phpPreview.preserves_custom_config ? "仅替换 PHP 绑定与受管健康检查，保留其余网站配置。" : "该操作将重新生成网站配置，请核对下方预览。" }}</p>
        <details v-if="phpPreview" data-testid="php-switch-config-preview"><summary>查看当前配置与切换后配置</summary><p>当前配置</p><pre style="max-height:220px;overflow:auto;white-space:pre-wrap">{{ phpPreview.current }}</pre><p>切换后配置</p><pre style="max-height:220px;overflow:auto;white-space:pre-wrap">{{ phpPreview.candidate }}</pre></details>
        <p v-if="pendingPHPSwitch && !submittingPHP" class="muted" role="status">
          原提交结果待确认。再次提交会使用同一请求，已创建的任务会直接返回。
        </p>
        <p v-else-if="phpSwitchBlockReason && !submittingPHP" class="muted" role="status">{{ phpSwitchBlockReason }}</p>
        <div class="dialog-actions">
          <el-button :disabled="submittingPHP" @click="phpOpen = false">{{ pendingPHPSwitch ? "关闭" : "取消" }}</el-button
          ><el-button :disabled="submittingPHP || !!pendingPHPSwitch || !!phpSwitchBlockReason" @click="previewPHP">预览配置</el-button
          ><el-button type="primary" :disabled="!pendingPHPSwitch && !!phpSwitchBlockReason" :loading="submittingPHP" @click="switchPHP"
            >{{ pendingPHPSwitch ? "再次提交原请求" : "验证并切换" }}</el-button
          >
        </div></template
      >
    </el-dialog>
    <el-drawer v-model="jobOpen" title="任务详情" size="520px"
      ><template v-if="selectedJob"
        ><div class="job-detail-heading">
          <h2>{{ jobNames[selectedJob.kind] || "原任务" }}</h2>
          <el-tag disable-transitions :type="statusType(selectedJob.state)">{{
            label(selectedJob.state)
          }}</el-tag>
        </div>
        <p class="muted">{{ jobTarget(selectedJob) }}</p>
        <div class="detail-meta">
          <span>任务 ID</span><code>{{ selectedJob.id }}</code
          ><span>创建时间</span
          ><strong>{{ date(selectedJob.created_at) }}</strong>
        </div>
        <el-alert
          v-if="selectedJob.error"
          :title="selectedJob.error"
          type="error"
          :closable="false"
        />
        <el-button
          v-if="
            ['install_runtime', 'install_php_extension'].includes(
              selectedJob.kind,
            )
          "
          @click="showBuildLog(selectedJob)"
          >查看构建日志</el-button
        >
        <SiteJobRecovery v-if="jobOpen" :key="selectedJob.id" :job="selectedJob" :api="api" @required="siteRecoveryRequired = $event" @changed="refresh" />
        <DatabaseJobRecovery v-if="jobOpen && selectedJob.whole_instance_restore" :key="'database-'+selectedJob.id" :job="selectedJob" :api="api" @changed="refresh" />
        <h3 class="step-title">执行步骤</h3>
        <el-timeline
          ><el-timeline-item
            v-for="(step, i) in selectedJob.steps"
            :key="i"
            :timestamp="date(step.time)"
            color="#0f766e"
            >{{ step.message }}</el-timeline-item
          ><el-timeline-item v-if="!selectedJob.steps.length" type="info">{{
            emptyJobSteps(selectedJob)
          }}</el-timeline-item></el-timeline
        ><el-button
          v-if="selectedJob.kind !== 'restore_archive' && !selectedJob.whole_instance_restore && !siteRecoveryRequired && canRetryJob(selectedJob)"
          type="primary"
          @click="retry(selectedJob)"
          >核对已有资源并重试</el-button
        ></template
      ></el-drawer
    >
    <BuildLogViewer ref="buildLogViewer" :api="api" />
    <el-drawer v-model="configOpen" title="Nginx 站点配置" size="620px"
      ><p class="code-path">{{ siteConfig.path }}</p>
      <pre class="code-block">{{ siteConfig.content }}</pre>
      </el-drawer
    >
  </div>
</template>

<style>
.store-main .runtime-grid:not(.registry-list-mode) .runtime-card.registry-runtime-card {
  height: auto;
  min-height: 260px;
  padding: 12px 16px;
  display: flex;
  flex-direction: column;
}
.registry-runtime-card .runtime-product { flex: 1; overflow-wrap: anywhere; }
.registry-version-line { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 8px; font-size: 12px; color: var(--muted, #64799a); }
.registry-card-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 6px; margin-top: 8px; }
.store-main .registry-runtime-card .registry-card-actions .el-button { margin: 0; float: none; }
.store-main .runtime-grid .registry-runtime-card .runtime-note { display: block; margin-top: 10px; font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; }
.lifecycle-actions {
  display: flex;
  gap: 6px;
}
.lifecycle-actions .el-button {
  margin: 0;
}
.installed-runtime {
  flex-wrap: wrap;
}
.installed-main {
  min-width: 0;
  flex-basis: 35%;
}
@media (max-width: 640px) {
  .installed-main {
    flex-basis: calc(100% - 70px);
  }
  .lifecycle-actions {
    margin-left: auto;
  }
}
</style>
