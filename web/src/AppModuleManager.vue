<script setup lang="ts">
import OutboundNotifications from "./OutboundNotifications.vue";
import PHPScanExceptions from "./PHPScanExceptions.vue";
import type { PHPScanFindingIdentity } from "./phpSecurity";
import { computed, nextTick, onBeforeUnmount, reactive, ref, shallowRef, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import AppModuleReport from "./AppModuleReport.vue";
import MobileWebWorkspace from "./MobileWebWorkspace.vue";
import FTPTransferHistory from "./FTPTransferHistory.vue";
import DailyReportSchedule from "./DailyReportSchedule.vue";
import { renderSiteDiagnosisHTML, siteDiagnosisRetryTarget } from "./siteDiagnosisReport";
import AnalyticsQueryContext from "./AnalyticsQueryContext.vue";
import StatisticsGeoWorkspace from "./StatisticsGeoWorkspace.vue";
import { analyticsQueryContext, analyticsQueryMatches, restoreAnalyticsQuery } from "./analyticsQueryContext";
import { statisticsSampleCsv, type StatisticsSample } from "./statisticsSampleCsv";
import { idsAlertCsv, idsAlertMatches, idsAlertPage } from "./threatIDSPage";
import AnalyticsWorkspace from "./AnalyticsWorkspace.vue";
import StatisticsSiteOverview from "./StatisticsSiteOverview.vue";
import WafWorkspace from "./WafWorkspace.vue";
import IDSInterfaces from "./IDSInterfaces.vue";
import IDSIndicators from "./IDSIndicators.vue";
import ThreatIDSRuleFeeds from "./ThreatIDSRuleFeeds.vue";
import ThreatIDSOperations from "./ThreatIDSOperations.vue";
import { idsBackgroundActions, validIDSOperation, validIDSRuleProfile, type IDSRuleProfile } from "./networkIDSOperations";
import { loadBalanceEntryFields } from "./loadBalanceReport";
import { loadBalanceRoutingSaveBody } from "./loadBalanceRouting";
import { loadBalanceReportExportHref } from "./loadBalanceReportExport";
import {loadBalanceTransactionActions,loadBalanceTransactionFields,loadBalanceTransactionBody,loadBalanceReportForSection,loadBalanceTransactionQueryMatches} from "./loadBalanceTransactions";
import {RemoteRequestIdentity, remoteJobTerminal, remoteQueueReplyMatches, validRemoteJob, type RemoteRequestTicket} from "./remoteSync";
import {remotePlanActions,remotePlanBody,remotePlanFields} from "./remoteSyncPlans";
import RemoteSyncPreview from "./RemoteSyncPreview.vue";
import {remotePreviewMatches, remoteSyncPreview} from "./remoteSyncPreview";
import {siteDiagnosisBatch} from "./siteDiagnosisBatch";
import SiteDiagnosisHistory from "./SiteDiagnosisHistory.vue";
import SiteDiagnosisSites from "./SiteDiagnosisSites.vue";
import FilesSyncReceiverManager from "./FilesSyncReceiverManager.vue";
import { remoteConnectionRow as publicReceiverConnection } from "./remoteSync";
import {remoteBackupBody,remoteBackupFields} from "./remoteSyncBackups";
import {remoteBackupArchiveActions,remoteBackupArchiveBody,remoteBackupArchiveFields} from "./remoteBackupArchive";
import { canOpenAppModule, canOpenView, canReadPath, menuPermissionIDs, validAccessPlan, type AccessPlan } from "./menuPermissions";
import {PlatformHealthSnapshot} from './platformHealthSnapshot';
import {platformFleetView} from './platformHealthView';
import { initialModuleInspection } from "./moduleInitialInspection";
import { NFSFormDrafts } from "./nfsFormDrafts";
import { nfsReportKind, nfsReportForSection, nfsSectionKind, nfsSectionReadAction, type NFSReportKind } from "./nfsReportScope";
import {dailyWorkerMessage} from "./dailyReportView";
import DailyReportArchive from './DailyReportArchive.vue';
import {moduleReportProvenance,moduleReportProvenanceNotice,type ReportOrigin,type ReportProvenance} from './moduleReportProvenance';
import { taskSelection, taskTerminationNotice } from "./taskManager";
import {newPM2ConfigurationID,pm2ConfigurationFields,pm2ConfigurationReplyMatches,pm2ConfigurationReadConfirms,pm2ConfigurationAbsentMatches,type PM2ConfigurationObservation} from './pm2Configuration';
import {pm2ProjectsReadKnown,pm2StopReplyMatches} from './pm2Projects';
import { isUserMutation, userMutationReplyMatches, userMutationNeedsRead, userManagementListKnown, parsePendingUserMutation, userMutationStorageKey, type UserMutationObservation, type PendingUserMutation } from "./userManagementReceipt";
import {isPlatformMutation,platformObservation,platformMutationReplyMatches,platformMutationNeedsRead,platformReadKnown,platformActionBody,platformHostSnapshotSHA,type PlatformObservation} from './platformManagementReceipt';
import PlatformMaintenance from './PlatformMaintenance.vue';
import PlatformResourceAlerts from './PlatformResourceAlerts.vue';
import { appendNodes, nodeIssue } from './balanceNodes';
import BalanceMonitor from './BalanceMonitor.vue';
import SystemCleanup from './SystemCleanup.vue'
import DiskCleanup from './DiskCleanup.vue';
import HostDiskWorkspace from './HostDiskWorkspace.vue';
import { hostDiskSupportedVersion } from './hostDisk';
import LoadBalanceStreamWorkspace from './LoadBalanceStreamWorkspace.vue';
import { streamVersion } from './loadBalanceStream';
import IntegrityKernelWorkspace from './IntegrityKernelWorkspace.vue';
import RemoteIndependentBackups from './RemoteIndependentBackups.vue';
import UserAccessOverview from './UserAccessOverview.vue';
import TaskHostInventory from './TaskHostInventory.vue';
import FileMonitorHistory from "./FileMonitorHistory.vue";
import FileMonitorRestore from './FileMonitorRestore.vue';
import { monitorEvents } from "./fileMonitorKernel";
import FileMonitorKernel from "./FileMonitorKernel.vue";
import PM2ConfigurationArchive from './PM2ConfigurationArchive.vue';
type API = <T>(
  path: string,
  method?: string,
  body?: unknown,
  idempotencyKey?: string,
  signal?: AbortSignal,
) => Promise<T>;
interface Field {
  key: string;
  label: string;
  kind: string;
}
interface Definition {
  id: string;
  name: string;
  actions: string[];
  fields: Field[] | null;
}
interface Section { id: string; label: string; help: string; fields: string[] | null; actions: string[]; }
interface Guidance {
  description: string;
  workflow: string[];
  limitations: string[];
}
interface Versions {
  catalog: { apps: { id: string; target: string; version: string; sha256: string }[] };
  status: { id: string; installed_version?: string; version_known?: boolean; update_available?: boolean; update_supported?: boolean; update_detail?: string }[];
  source: { stale: boolean; fetched_at?: string; error?: string };
}
const props = defineProps<{ api: API; onJob: (id: string) => Promise<void>; onInstall: (id: string, settings?: Record<string, unknown>) => Promise<string>; registry?: Versions; access?: AccessPlan | null }>();
const emit = defineEmits<{ phpSiteSettings: [id: string]; siteLimits: [id: string]; siteLogs: [id: string]; outboundSettings: []; diskFiles: [path: string] }>();
const outboundSettingsAvailable = computed(() => validAccessPlan(props.access) && props.access.role === "admin" && canOpenView(props.access, "panel-access"));
function openDiskFiles(path: string) {
  if (!visible.value || definition.value?.id !== "disk-analysis" || activeTab.value !== "host-disk" ||
      !canOpenView(props.access ?? null, "files")) return;
  visible.value = false;
  emit("diskFiles", path);
}
function openOutboundSettings() {
  if (!visible.value || !outboundSettingsAvailable.value) return;
  const id = definition.value?.id;
  if (id !== "daily-report" && (!["file-monitor","load-balance"].includes(id || "") || !installed.value || installedUnknown.value)) return;
  visible.value = false;
  emit("outboundSettings");
}
const geoActor = computed(() => (props.access as (AccessPlan & { user_id?: string }) | null)?.user_id || "");
const canReadFTPLogins = computed(() => {
  const access = props.access as (AccessPlan & { site_ids?: string[] }) | null | undefined;
  return access === undefined || canOpenAppModule(access, "pure-ftpd") && !access?.site_ids?.length;
});
const activeTab = ref("manage"), localVersions = ref<Versions>();
const versions = computed(() => localVersions.value || props.registry);
const versionApp = computed(() => versions.value?.catalog.apps.find(app => app.target === definition.value?.id));
const versionStatus = computed(() => versions.value?.status.find(status => status.id === versionApp.value?.id));
type ModuleVersionRead = {id: string; controller: AbortController};
const versionReadRequest = shallowRef<ModuleVersionRead>();
function cancelVersionRead() {
  const request = versionReadRequest.value;
  versionReadRequest.value = undefined;
  localVersions.value = undefined;
  if (request) { request.controller.abort(); busy.value = false; }
}
function versionReadMatches(request: ModuleVersionRead) {
  return versionReadRequest.value === request && visible.value && definition.value?.id === request.id && props.access !== null;
}
async function checkVersions() {
  if (!visible.value || !definition.value || busy.value || props.access === null) return;
  const request = {id: definition.value.id, controller: new AbortController()};
  versionReadRequest.value = request;
  localVersions.value = undefined;
  busy.value = true; error.value = "";
  try {
    const page = await props.api<Versions>("/app-registry?refresh=1", undefined, undefined, undefined, request.controller.signal);
    if (versionReadMatches(request)) localVersions.value = page;
  }
  catch (e) { if (versionReadMatches(request)) error.value = (e as Error).message; }
  finally { if (versionReadRequest.value === request) { versionReadRequest.value = undefined; busy.value = false; } }
}
async function updateVersion() {
  if (!versionApp.value || !versionStatus.value?.update_supported || busy.value) return;
  busy.value = true;
  try {
    const app = versionApp.value;
    const result = await props.api<{job_id:string}>(`/app-registry/${app.id}/update`, "POST", { expected_version: app.version, expected_sha256: app.sha256 });
    visible.value = false;
    await props.onJob(result.job_id);
  } catch (e) { error.value = (e as Error).message; }
  finally { busy.value = false; }
}
const visible = ref(false),
  busy = ref(false),
  error = ref("");
const idsOperationID = ref(""), idsOperationPending = ref(false);
const diskScanRequest = shallowRef<{controller: AbortController}>();
const diskCancellationRequested = ref(false), diskScanNotice = ref("");
const platformReadRequest = shallowRef<{controller:AbortController}>();
const platformReadNotice = ref("");
const platformHealthSnapshot = new PlatformHealthSnapshot();
onBeforeUnmount(()=>platformHealthSnapshot.clear());
function cancelPlatformHealthRead() {
  const request=platformReadRequest.value;
  if(!request || request.controller.signal.aborted)return;
  platformReadNotice.value='已停止等待本次健康读取，保留原报告。取消可能与完成同时发生，不能据此认定服务器未完成；不会自动重试，也不会撤销授权、移除主机或中断配置操作。';
  request.controller.abort();
}
onBeforeUnmount(cancelPlatformHealthRead);
function cancelDiskScan() {
  const request = diskScanRequest.value;
  if (!request || request.controller.signal.aborted) return;
  diskCancellationRequested.value = true;
  diskScanNotice.value = "已请求中断扫描并停止等待，本页保留原报告。取消可能与完成同时发生，不能据此确认服务器未完成；请只读核对保存报告和执行历史，不会自动重新扫描。";
  request.controller.abort();
}
onBeforeUnmount(cancelDiskScan);
let idsPendingSubmission: {identity:string;key:string}|undefined, idsAccessGeneration=0;
const pendingRemoteRequests=ref<RemoteRequestTicket[]>([]);
const remoteRequestIdentity=new RemoteRequestIdentity({
  getItem:key=>window.sessionStorage.getItem(key),
  setItem:(key,value)=>window.sessionStorage.setItem(key,value),
  removeItem:key=>window.sessionStorage.removeItem(key),
},undefined,()=>{pendingRemoteRequests.value=remoteRequestIdentity.list();});
const definition = ref<Definition>(),
  guidance = ref<Guidance>(),
  installed = ref(false),
  installedVersion = ref(''),
  installedInstance = ref(''),
  installedUnknown = ref(true),
  healthy = ref(false),
  report = ref<Record<string, any>>();
const reportStateUnknown = ref(false);
type FileMonitorPolicyPage = {
  policies: Record<string, any>[];
  scope: string;
  offset: number;
  limit: number;
  total: number;
  site_id: string;
  read_only: boolean;
};
const fileMonitorPolicyPage = ref<FileMonitorPolicyPage>();
const fileMonitorRestoreSelection = ref<{siteID: string; path: string}>();
const fileMonitorCanRestore = computed(() => installed.value && !installedUnknown.value &&
  ['1.4.5','1.4.6'].includes(installedVersion.value) && props.access?.role === 'admin' &&
  props.access.menu_ids.length === menuPermissionIDs.length);
function openFileMonitorRestore(siteID: string, path: string) {
  if (definition.value?.id !== 'file-monitor' || !fileMonitorCanRestore.value) return;
  fileMonitorRestoreSelection.value = {siteID, path};
  activeTab.value = 'file-monitor-restore';
}
const fileMonitorPolicyStateUnknown = ref(false);
const workspaceReady = ref(false);
interface NFSSectionRead { kind: NFSReportKind; accessGeneration: number; installationID: string; installedVersion: string; attempted: boolean }
const nfsSectionRead = shallowRef<NFSSectionRead>();
const nfsSectionReadError = ref("");
let nfsSectionReadController: AbortController | undefined, nfsPageReady = false, nfsNavigationKind: NFSReportKind | undefined;
const reportProvenance = ref<ReportProvenance>();
const reportProvenanceNotice = computed(() => moduleReportProvenanceNotice(reportProvenance.value));
watch(report, value => { if (value === undefined || value === null) reportProvenance.value = undefined; }, {flush:'sync'});
const userMutationObservation = ref<PendingUserMutation>();
const userMutationMarkerUnreadable = ref(false);
const userMutationKey = computed(() => definition.value?.id === 'user-manager'
  ? userMutationStorageKey(geoActor.value) : undefined);
function userMutationBlocked(action: string) {
  return isUserMutation(action) && (userMutationMarkerUnreadable.value || userMutationNeedsRead(userMutationObservation.value, action));
}
function saveUserMutation(pending: PendingUserMutation) {
  const key = userMutationKey.value;
  if (key) window.sessionStorage.setItem(key, JSON.stringify({ action: pending.action, state: pending.state }));
  userMutationObservation.value = pending;
}
function restoreUserMutation() {
  const key = userMutationKey.value;
  if (!key) return;
  try { userMutationObservation.value = parsePendingUserMutation(window.sessionStorage.getItem(key)); }
  catch { userMutationMarkerUnreadable.value = true; }
}
function clearUserMutation() {
  const key = userMutationKey.value;
  if (key) window.sessionStorage.removeItem(key);
  userMutationObservation.value = undefined;
  userMutationMarkerUnreadable.value = false;
}
const platformMutationObservation = ref<PlatformObservation>();
const pm2ConfigurationObservation = ref<PM2ConfigurationObservation>();
const pm2ConfigurationAbsent = ref(false);
const pm2StopOutcome = ref<Record<string, unknown>>();
const pm2ProjectOffset = ref(0);
const pm2ProjectQuery = ref("");
const pm2AppliedProject = ref("");
const pm2ProjectID = computed(() => pm2ProjectQuery.value.trim().toLowerCase());
const pm2ProjectQueryValid = computed(() => /^[a-z][a-z0-9-]{2,31}$/.test(pm2ProjectID.value));
const userErrorAnchor = ref<HTMLElement>();
const form = ref<Record<string, any>>({}),
  sites = ref<{ id: string; name: string; domain: string; php_version_id?: string; settings?: { load_balance_domain?: string } }[]>([]);
const ftpTransferHistoryAvailable = ref(false);
const idsCurrentPage = computed(() => definition.value?.id === "network-threat-detection" ? idsAlertPage(report.value) : undefined);
const idsFiltersChanged = computed(() => !!idsCurrentPage.value && !idsAlertMatches(idsCurrentPage.value, form.value));
watch([() => form.value.from_time, () => form.value.to_time, () => form.value.search, () => form.value.severity, () => form.value.limit], () => {
  if (definition.value?.id === "network-threat-detection" && activeTab.value === "ids-events") form.value.offset = 0;
}, { flush: "sync" });

function idsAlertOffset(direction: -1 | 1) {
  const page = idsCurrentPage.value;
  if (!page || idsFiltersChanged.value || busy.value || reportStateUnknown.value || activeTab.value !== "ids-events") return;
  const offset = Math.max(0, page.offset + direction * page.limit);
  if (offset === page.offset || offset > 20000 || direction === 1 && !page.hasMore) return;
  form.value.offset = offset;
  void execute("ids-report");
}
const idsEventExport = computed(() => {
  if (!visible.value || !installed.value || installedUnknown.value || reportStateUnknown.value ||
      busy.value || definition.value?.id !== "network-threat-detection" || activeTab.value !== "ids-events") return;
  return idsAlertCsv(report.value, form.value);
});

function exportIDSAlerts() {
  const data = idsEventExport.value;
  if (!data) return;
  const href = URL.createObjectURL(new Blob([data.text], {type: "text/csv;charset=utf-8"}));
  const link = document.createElement("a");
  link.href = href;
  link.download = `ids-alerts-offset-${data.offset}${data.partial ? "-partial" : ""}.csv`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

const phpProtectionSite = ref("");
const pendingPHPException = ref<PHPScanFindingIdentity>();
function openPHPException(finding: PHPScanFindingIdentity) {
  if (!canManageHost.value || !installed.value || installedUnknown.value || busy.value ||
      definition.value?.id !== "php-code-security" || !sites.value.some(site => site.id === finding.site_id)) return;
  pendingPHPException.value = finding;
  activeTab.value = "php-exceptions";
}
watch([() => props.access, visible, () => definition.value?.id], () => {
  pendingPHPException.value = undefined;
}, { deep: true, flush: "sync" });
const phpProtectionSites = computed(() => sites.value.filter(site => site.php_version_id));
const phpProtectionAvailable = computed(() => installed.value && !installedUnknown.value &&
  installedVersion.value === "1.3.1" && canReadPath(props.access || null, "/sites/settings"));

const canSetLimits = computed(() => props.access?.role === "admin" && canOpenView(props.access, "sites"));
function openAccountSiteLimits(id: string) {
  if (!visible.value || busy.value || !canSetLimits.value || definition.value?.id !== "user-manager" ||
      activeTab.value !== "users" || !sites.value.some(site => site.id === id)) return;
  visible.value = false;
  emit("siteLimits", id);
}

function openPHPProtectionSettings() {
  const id = phpProtectionSite.value;
  if (!phpProtectionAvailable.value || !phpProtectionSites.value.some(site => site.id === id)) return;
  visible.value = false;
  emit("phpSiteSettings", id);
}
const nfsFormDrafts = new NFSFormDrafts(value => reactive(value));
function activateNFSDraft(section: string) {
  if (definition.value?.id !== 'nfs-manager') return;
  form.value = nfsFormDrafts.activate(section);
  selectedPlanID.value = 'nfs-server';
}
watch(activeTab, activateNFSDraft, {flush: 'sync'});
function observeNFSConfig(value: Record<string, any> | undefined, acknowledged?: ReturnType<NFSFormDrafts['submission']>) {
  nfsFormDrafts.observe(value?.config, acknowledged);
  selectedPlanID.value = 'nfs-server';
}

const diagnosisSitesAvailable = computed(() => installed.value && !installedUnknown.value &&
  ["1.3.2", "1.3.3"].includes(installedVersion.value) && (props.access === undefined || canOpenAppModule(props.access, "site-diagnosis")));
function openSiteDiagnosis(ids: string[]) {
  if (!ids.length || ids.length > 4 || new Set(ids).size !== ids.length ||
      ids.some(id => !sites.value.some(site => site.id === id))) return;
  if (ids.length === 1) {
    if (form.value.site_id !== ids[0]) form.value.path = "";
    form.value.site_id = ids[0];
    activeTab.value = "diagnose";
  } else {
    form.value.site_ids = ids;
    activeTab.value = "diagnose-batch";
  }
}
function openHistoricalDiagnosis(source: { site_id: string; domain: string; path: string }) {
  const target = siteDiagnosisRetryTarget(source, sites.value);
  if (!diagnosisSitesAvailable.value || !target) return;
  openSiteDiagnosis([target.site_id]);
  form.value.path = target.path;
  form.value.diagnosis_symptom = "";
}
const statisticsOverviewAvailable = computed(() => installed.value && !installedUnknown.value &&
  (props.access === undefined || canReadPath(props.access, "/sites/traffic")));
function openStatisticsSite(id: string) {
  if (!sites.value.some(site => site.id === id)) return;
  form.value.site_id = id;
  activeTab.value = "statistics";
}
const statisticsQuery = computed(()=>definition.value?.id === "website-statistics-v2" ? analyticsQueryContext(report.value) : undefined);
const statisticsDraftChanged = computed(()=>!!statisticsQuery.value && !analyticsQueryMatches(statisticsQuery.value,form.value));
const statisticsScopeKnown = computed(() => {
  const query = statisticsQuery.value;
  return query && !reportStateUnknown.value && installed.value && !installedUnknown.value &&
    sites.value.some(site => site.id === query.site_id) ? query : undefined;
});
const statisticsExportAllowed = computed(() => !!statisticsScopeKnown.value && !statisticsDraftChanged.value && !busy.value);
const statisticsLogSite = computed(() => {
  const site = statisticsExportAllowed.value ? statisticsScopeKnown.value?.site_id : undefined;
  return site && canReadPath(props.access || null, `/sites/${site}/logs`) ? site : undefined;
});
const statisticsSamples = computed(() => {
  const query = statisticsScopeKnown.value;
  if (!query) return undefined;
  return {
    access: statisticsSampleCsv(report.value, query.site_id, "access"),
    errors: statisticsSampleCsv(report.value, query.site_id, "errors"),
    slow: statisticsSampleCsv(report.value, query.site_id, "slow"),
  };
});
function exportStatisticsSample(kind: StatisticsSample) {
  if (busy.value || statisticsDraftChanged.value || activeTab.value !== "statistics") return;
  const site = statisticsQuery.value?.site_id;
  const csv = statisticsSamples.value?.[kind];
  if (!site || !csv) return;
  const href = URL.createObjectURL(new Blob([csv], {type: "text/csv;charset=utf-8"}));
  const link = document.createElement("a");
  link.href = href;
  link.download = `website-statistics-${site}-${kind}.csv`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}
function toggleHTTPHealth(enabled: boolean | string | number) {
  form.value.health_check=enabled ? {path:"/health",interval:30,timeout_ms:1500,expected_status:200,body_contains:"",failures:2,successes:2,auto_traffic:false} : null;
  form.value.confirm='';
}
function setHTTPAutomaticTraffic(value:unknown) {
  if(typeof value!=='boolean'||!form.value.health_check)return;
  form.value.health_check.auto_traffic=value;form.value.confirm='';
}
function toggleBackendTLS(enabled: boolean | string | number) {
  form.value.backend_tls=enabled ? {server_name:form.value.domain || "",ca_pem:""} : null;
}
function setHTTPHealthScheme(value: string) {
  form.value.health_check.scheme=value;
  if(value==='http')form.value.health_check.ca_pem='';
  else if(!form.value.health_check.check_port)form.value.health_check.check_port=443;
}
function setHTTPHealthPort(value: number | undefined) {
  form.value.health_check.check_port=value ?? 0;
}
const certificates = ref<{id:string;name:string;domains:string[];trusted:boolean;status:string}[]>([]);
const ftpCertificatesUnavailable = ref(false);
const selectedPlanID = ref("");
const batchText = ref('');
const batchError = ref('');
function clearBatch() { batchText.value = ''; batchError.value = ''; }
watch([visible,activeTab,selectedPlanID],clearBatch);
function addBatch() {
  try {
    const next = appendNodes(form.value.nodes, batchText.value);
    const issue = nodeIssue(next, form.value.sticky);
    if (issue) throw Error(issue);
    form.value.nodes = next;
    clearBatch();
  } catch (error) { batchError.value = (error as Error).message; }
}
function newEntry() {
  Object.assign(form.value, {domain:'', port:undefined, expected_revision:0, confirm:'', sticky:false,
    backend_tls:null, health_check:null, nodes:[{address:'',weight:1,backup:false}]});
  selectedPlanID.value = '';
  activeTab.value = 'entry';
  clearBatch();
}
const selectedQuarantineState = ref("");
function canExecutePHP(action: string) {
  if (definition.value?.id === "pure-ftpd" && action === "service-config") return !ftpCertificatesUnavailable.value;
	if (definition.value?.id==='pm2-manager') {
		if(action==='update' && pm2ConfigurationObservation.value)return false;
		if(action==='cancel-configuration-request')return /^[a-f0-9]{32}$/.test(form.value.pm2_operation_id||'') && form.value.confirm===`CANCEL PM2 ${form.value.pm2_operation_id}`;
		if(action==='recover-configuration')return /^[a-f0-9]{32}$/.test(form.value.pm2_operation_id||'') && /^[a-f0-9]{64}$/.test(form.value.expected_sha||'') && form.value.confirm===`RECOVER PM2 ${form.value.pm2_operation_id}`;
	}
  if (definition.value?.id !== "php-code-security") return true;
  if (action === "restore-quarantine") return selectedQuarantineState.value === "quarantined" && form.value.confirm === `RESTORE PHP ${form.value.resource_id}`;
  if (action === "recover-quarantine") return ["prepared", "conflict", "restoring"].includes(selectedQuarantineState.value) && form.value.confirm === `RECOVER PHP ${form.value.resource_id}`;
  if (action === "quarantine") return Boolean(form.value.site_id && form.value.path && form.value.expected_sha && form.value.confirm === `QUARANTINE ${form.value.path}`);
  return true;
}
const integrityModule = computed(() => ["file-monitor", "website-tamper-proof", "enterprise-tamper-proof"].includes(definition.value?.id || ""));
function openIntegrityBaseline(siteId: string) {
  const moduleId = definition.value?.id;
  if (!visible.value || !installed.value || installedUnknown.value ||
      (moduleId !== "website-tamper-proof" && moduleId !== "enterprise-tamper-proof") ||
      !canOpenAppModule(props.access ?? null, moduleId) || !sites.value.some(site => site.id === siteId)) return;
  if (form.value.site_id !== siteId) {
    Object.assign(form.value, { site_id: siteId, path: "", expected_sha: "", expected_revision: 0,
      excludes: [], exclude_suffixes: "", interval: 300, realtime: false, auto_restore: false });
    selectedPlanID.value = "";
  }
  activeTab.value = "baseline";
}
const revisionIdentity = computed(() => definition.value?.id === "files-sync" && activeTab.value==="remote-plans" ? `remote-plan/${form.value.resource_id || ''}` : definition.value?.id === "files-sync" && activeTab.value.startsWith("remote-") ? form.value.remote_target_id : integrityModule.value ? form.value.site_id : definition.value?.id === "user-manager" ? form.value.username : definition.value?.id === "load-balance" ? form.value.domain : definition.value?.id === "pure-ftpd" ? "ftp-service" : definition.value?.id === "nfs-manager" ? "nfs-server" : definition.value?.id === "network-threat-detection" ? "network-ids" : form.value.resource_id);
const expectedRevision = computed(() => revisionIdentity.value === selectedPlanID.value ? form.value.expected_revision : 0);
async function verifyRemotePlanConnection() {
  if(busy.value || definition.value?.id!=="files-sync")return;
  busy.value=true;error.value="";
  try {
    const out=await props.api<{remote_targets:Record<string,any>[]}>("/app-modules/files-sync/remote-targets","POST",{});
    const rows=out.remote_targets?.filter(row=>row.remote_target_id===form.value.remote_target_id);
    if(rows?.length!==1 || rows[0].enabled!==true || !Number.isSafeInteger(rows[0].revision) || rows[0].revision<1)throw Error("所选远端连接不存在、已停用或修订号不能核对");
    form.value.remote_target_revision=rows[0].revision;
    ElMessage.info("已只读核对当前连接修订号；尚未启用或执行定时同步");
  }catch(e){error.value=(e as Error).message;}finally{busy.value=false;}
}
const workspace = ref<Section[]>([]), history = ref<Record<string, any>>();
const sidebarTabs = computed(() => definition.value?.id === "files-sync" || workspace.value.length >= 6);
const syncPreview = computed(() => definition.value?.id === 'files-sync' ? remoteSyncPreview(report.value?.remote_sync_preview) : undefined);
const syncPreviewStale = computed(() => !!syncPreview.value && !remotePreviewMatches(syncPreview.value, form.value, expectedRevision.value));
const localPlanPreview = ref<Record<string, any>>();
const localSyncConfirmationOpen = ref(false);
function syncSiteName(id: string) {
  const site = sites.value.find(row => row.id === id);
  return site ? `${site.name} · ${site.domain}` : id;
}
const localSyncDirection = computed(() => {
  const preview = localPlanPreview.value;
  const source = preview?.source_site_id;
  const target = preview?.target_site_id;
  if (typeof source !== "string" || typeof target !== "string" || source === target ||
      !/^[0-9a-f]{32}$/.test(source) || !/^[0-9a-f]{32}$/.test(target)) return undefined;
  return { source: syncSiteName(source), target: syncSiteName(target) };
});
async function confirmLocalPlanRun() {
  if (busy.value || localSyncConfirmationOpen.value || !localPlanPreview.value || !localSyncDirection.value) return;
  const preview = localPlanPreview.value;
  const direction = localSyncDirection.value;
  localSyncConfirmationOpen.value = true;
  try {
    await ElMessageBox.confirm(`从「${direction.source}」同步到「${direction.target}」？执行时会重新比对差异并保留冲突文件。`, "确认同步方向", {
      confirmButtonText: "开始增量同步",
      cancelButtonText: "取消",
      type: "warning",
    });
    if (localPlanPreview.value !== preview || busy.value) return;
    await execute("run-plan");
  } catch {
    // Cancelling the direction dialog leaves the verified preview in place.
  } finally {
    localSyncConfirmationOpen.value = false;
  }
}

watch([visible, activeTab, () => definition.value?.id, () => form.value.resource_id, expectedRevision, report], () => {
  localPlanPreview.value = undefined;
}, {flush: 'sync'});
async function previewSavedSyncPlan() {
  if (busy.value || !installed.value || installedUnknown.value || installedVersion.value !== '2.0.3' ||
      definition.value?.id !== 'files-sync' || activeTab.value !== 'plans' || !expectedRevision.value) return;
  const input = {resource_id: form.value.resource_id, expected_revision: expectedRevision.value};
  const generation = idsAccessGeneration;
  const stillSelected = () => generation === idsAccessGeneration && visible.value && definition.value?.id === 'files-sync'
    && activeTab.value === 'plans' && form.value.resource_id === input.resource_id
    && expectedRevision.value === input.expected_revision;
  busy.value = true;
  error.value = '';
  localPlanPreview.value = undefined;
  try {
    const preview = await props.api<Record<string, any>>('/app-modules/files-sync/preview-plan', 'POST', input);
    if (!stillSelected()) return;
    if (preview?.preview !== true || preview.preview_plan_id !== input.resource_id ||
        preview.preview_plan_revision !== input.expected_revision) {
      throw Error('预览回执的计划或修订号不一致，请刷新计划后复核。');
    }
    localPlanPreview.value = preview;
  } catch (cause) {
    if (stillSelected()) error.value = cause instanceof Error ? cause.message : String(cause);
  } finally {
    busy.value = false;
  }
}

function sectionReport(section:string) {
  if (definition.value?.id === 'file-monitor') {
    if (['kernel-events', 'history'].includes(section)) return undefined;
    if (section === 'policies') {
      const page = fileMonitorPolicyPage.value;
      return page && { policies: page.policies, scope: page.scope };
    }
  }
  if (definition.value?.id === 'mobile-pwa' && section === 'mobile-web') return undefined;
  if (definition.value?.id === 'daily-report' && section === 'archive') return undefined;
  if (definition.value?.id === 'task-manager' && section.startsWith('inventory-')) return undefined;
  if (definition.value?.id === 'nfs-manager') return nfsReportForSection(section, report.value);
  return definition.value?.id==='load-balance' ? loadBalanceReportForSection(section,report.value) : report.value;
}
function nfsReadCurrent(request: NFSSectionRead) {
  return nfsSectionRead.value === request && nfsPageReady && visible.value && definition.value?.id === 'nfs-manager'
    && installed.value && !installedUnknown.value && installedInstance.value === request.installationID && installedVersion.value === request.installedVersion
    && idsAccessGeneration === request.accessGeneration && nfsSectionKind(activeTab.value) === request.kind
    && (props.access === undefined || canOpenAppModule(props.access, 'nfs-manager'));
}
function queueNFSSectionRead(section: string) {
  if (!nfsPageReady || definition.value?.id !== 'nfs-manager' || !installed.value || installedUnknown.value) return;
  const kind = nfsSectionKind(section), changed = kind !== nfsNavigationKind;
  nfsNavigationKind = kind;
  if ('confirm' in form.value) form.value.confirm = '';
  if (!kind) { nfsSectionRead.value = undefined; nfsSectionReadError.value = ''; return; }
  if (!changed && (nfsSectionRead.value?.kind === kind || nfsReportKind(report.value) === kind)) return;
  nfsSectionReadError.value = '';
  nfsSectionRead.value = {kind, accessGeneration: idsAccessGeneration, installationID: installedInstance.value, installedVersion: installedVersion.value, attempted: false};
  void startNFSSectionRead();
}
async function startNFSSectionRead() {
  const request = nfsSectionRead.value;
  if (!request || request.attempted || busy.value || !nfsReadCurrent(request)) return;
  request.attempted = true;
  const controller = new AbortController();
  nfsSectionReadController = controller;
  busy.value = true;
  try {
    const value = await props.api(`/app-modules/nfs-manager/${nfsSectionReadAction(request.kind)}`, 'POST', {}, undefined, controller.signal);
    if (!nfsReadCurrent(request) || controller.signal.aborted) return;
    if (nfsReportKind(value) !== request.kind) throw Error('服务器返回的报告与当前 NFS 页面不符，请手动刷新核对。');
    setReport(value);
    if (request.kind === 'server') observeNFSConfig(report.value);
  } catch (e) {
    if (nfsReadCurrent(request) && !controller.signal.aborted) nfsSectionReadError.value = `读取当前 NFS 页面失败：${e instanceof Error ? e.message : String(e)}。请手动刷新核对。`;
  } finally {
    if (nfsSectionRead.value === request) nfsSectionRead.value = undefined;
    if (nfsSectionReadController === controller) nfsSectionReadController = undefined;
    busy.value = false;
  }
}
function cancelNFSSectionRead() {
  nfsPageReady = false; nfsNavigationKind = undefined; nfsSectionRead.value = undefined; nfsSectionReadError.value = '';
  nfsSectionReadController?.abort();
  nfsFormDrafts.reset();
  if (definition.value?.id === 'nfs-manager') form.value = {};
}
watch(busy, value => { if (!value) void startNFSSectionRead(); }, {flush: 'post'});
watch([() => props.access, () => visible.value, () => definition.value?.id, () => installedInstance.value, () => installedVersion.value], cancelNFSSectionRead, {deep: true, flush: 'sync'});
onBeforeUnmount(cancelNFSSectionRead);
const exportableReport=computed(()=>definition.value?.id==='load-balance'&&activeTab.value==='history' ? history.value : sectionReport(activeTab.value));
const reportExportNow=ref(Date.now());
const reportExportTimer=window.setInterval(()=>{reportExportNow.value=Date.now();},1000);
onBeforeUnmount(()=>window.clearInterval(reportExportTimer));
const nativeReportExportHref=computed(()=>definition.value?.id==='load-balance' ? loadBalanceReportExportHref(activeTab.value,exportableReport.value,reportExportNow.value) : undefined);
function clearWriteOnlyFields() {
  for (const field of definition.value?.fields || [])
    if (["password", "secret-json", "secret-text"].includes(field.kind)) form.value[field.key] = "";
}
watch([() => props.access, () => visible.value, () => definition.value?.id], cancelVersionRead, {deep:true, flush:'sync'});
onBeforeUnmount(cancelVersionRead);
watch(() => props.access, () => {
  certificates.value = [];
  if (definition.value?.id === 'pure-ftpd') ftpCertificatesUnavailable.value = true;
  idsAccessGeneration++;cancelDiskScan();cancelPlatformHealthRead();platformHealthSnapshot.clear();platformReadNotice.value="";diskScanNotice.value="";idsOperationID.value=""; idsOperationPending.value=false; idsPendingSubmission=undefined; clearWriteOnlyFields(); fileMonitorPolicyPage.value=undefined;fileMonitorRestoreSelection.value=undefined;fileMonitorPolicyStateUnknown.value=false;report.value=undefined;history.value=undefined;reportStateUnknown.value=false;userMutationObservation.value=undefined;userMutationMarkerUnreadable.value=false;platformMutationObservation.value=undefined;pm2ConfigurationObservation.value=undefined;pm2ConfigurationAbsent.value=false; remoteRequestIdentity.bind((props.access as (AccessPlan & {user_id?:string})|undefined)?.user_id || ""); }, {deep:true,immediate:true});
watch(visible, value => { if (!value) { cancelDiskScan(); cancelPlatformHealthRead(); clearWriteOnlyFields(); } });
watch([() => props.access, () => visible.value, () => definition.value?.id], () => { pm2StopOutcome.value=undefined; }, {deep:true,flush:'sync'});
watch(() => definition.value?.id, () => { cancelDiskScan(); cancelPlatformHealthRead(); platformReadNotice.value=""; diskScanNotice.value=""; });
onBeforeUnmount(clearWriteOnlyFields);
const menuCatalog = computed(() => (report.value?.menu_catalog || []) as {id:string;label:string;admin_only:boolean}[]);
const receiverPairingInput = ref<HTMLInputElement>();
const canManageHost = computed(() => {
  const access = props.access as (AccessPlan & { site_ids?: string[] }) | null | undefined;
  return access?.role === "admin" && access.menu_ids.length === menuPermissionIDs.length && !access.site_ids?.length;
});
async function loadReceiverPairing(event: Event) {
  const input = event.currentTarget as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  const actor = geoActor.value;
  const current = () => visible.value && definition.value?.id === "files-sync" && activeTab.value === "remote-target" && geoActor.value === actor;
  if (!file || !current() || busy.value) return;
  try {
    if (file.size > 4096) throw new Error("接收端连接资料超过 4 KiB");
    const data = JSON.parse(await file.text());
    if (!current()) return;
    const peer = data && typeof data === "object" ? publicReceiverConnection(data).remote_target : undefined;
    if (!/^[a-f0-9]{32}$/.test(data?.receiver_id ?? "") || !peer ||
      peer.username !== `pfs${data.receiver_id.slice(0, 24)}` || peer.root !== "/payload" || peer.backup_root !== "/backups" ||
      !/^SHA256:[A-Za-z0-9+/]{43}$/.test(data.fingerprint)) {
      throw new Error("接收端连接资料格式无效");
    }
    Object.assign(form.value, { remote_target_id: `receiver-${data.receiver_id}`, remote_target: peer,
      expected_revision: 0, remote_target_revision: 0, enabled: false, password: "", remote_private_key: "" });
    selectedPlanID.value = "";
    error.value = "";
  } catch (cause) {
    if (current()) error.value = cause instanceof Error ? cause.message : "读取接收端连接资料失败";
  }
}
const selectedAccountSites = computed(() => Array.isArray(form.value.site_ids) ? [...new Set<string>(form.value.site_ids)] : []);
const accountSiteChoices = computed(() => {
  const choices = sites.value.map(site => ({ id: site.id, label: `${site.name} · ${site.domain}` }));
  const available = new Set(choices.map(site => site.id));
  for (const id of selectedAccountSites.value) {
    if (!available.has(id)) choices.push({ id, label: `未列出的网站 · ${id}` });
  }
  return choices;
});
function roleDefaultMenus() { form.value.menu_ids = menuCatalog.value.filter(menu => (form.value.role === "admin" || !menu.admin_only) && (props.access === undefined || props.access?.menu_ids.includes(menu.id))).map(menu => menu.id); }
function newManagedAccount() {
  selectedPlanID.value = "";
  Object.assign(form.value, { username: "", password: "", role: "viewer", site_ids: [], menu_ids: [], expected_revision: 0 });
  activeTab.value = "account";
}
watch(() => form.value.role, () => {
  if (definition.value?.id === "user-manager" && Array.isArray(form.value.menu_ids) && menuCatalog.value.length)
    form.value.menu_ids = form.value.menu_ids.filter((id: string) => menuCatalog.value.some(menu => menu.id === id && (form.value.role === "admin" || !menu.admin_only)));
});
const historyFilter = ref({search: "", from_time: "", to_time: "", site_id: "", resource_id: ""});
const historyOffset = ref(0), historyLimit = ref(50);
let historyFilterRevision = 0;
watch(historyFilter, () => {
  historyFilterRevision++;
  historyOffset.value = 0;
  history.value = undefined;
}, { deep: true, flush: "sync" });
const scopedHistory = computed(() => !["daily-report", "user-manager", "platform-ops"].includes(definition.value?.id || ""));
const dailyWorker = ref<unknown>();
const dailyWorkerNotice = computed(()=>dailyWorkerMessage(dailyWorker.value,reportExportNow.value));
function moduleActionLabel(action: string) {
  return definition.value?.id === 'user-manager' && action === 'run' ? '只读刷新账户列表' : definition.value?.id === 'platform-ops' && action === 'remove' ? '移除主机' : definition.value?.id === 'platform-ops' && action === 'add' ? '登记或更新主机' : labels[action] || action;
}
const featureQuery = ref("");
const taskInterval = ref(0);
const taskView = computed(() => visible.value && definition.value?.id === "task-manager" &&
  activeTab.value === "processes" && installed.value && !installedUnknown.value);
watch([taskView, () => props.access], () => { taskInterval.value = 0; }, {flush: "sync"});
watch([taskView, taskInterval, busy, error], ([active, seconds, pending, failure], _, cleanup) => {
  if (failure) taskInterval.value = 0;
  if (!active || pending || failure || ![5, 10, 30, 60].includes(seconds)) return;
  let timer: number;
  const schedule = () => {
    window.clearTimeout(timer);
    if (document.hidden) return;
    timer = window.setTimeout(() => {
      if (taskView.value && taskInterval.value === seconds && !document.hidden && !busy.value)
        void execute("run");
    }, seconds * 1000);
  };
  document.addEventListener("visibilitychange", schedule);
  schedule();
  cleanup(() => {
    window.clearTimeout(timer);
    document.removeEventListener("visibilitychange", schedule);
  });
});
watch(visible, () => { featureQuery.value = ""; });
function filterFeatures(query: string) { featureQuery.value = query.trim().toLowerCase(); }
const featureSections = computed(() => workspace.value.filter(section => {
  if (section.id === "php-exceptions" && !(installed.value && !installedUnknown.value && canManageHost.value)) return false;
  if (!featureQuery.value) return true;
  return [section.label, ...sectionFields(section).map(field => fieldLabel(field, section)),
    ...section.actions.filter(action => action !== "ids-rules" && (action !== "preview-plan" || installedVersion.value === "2.0.3"))
      .map(moduleActionLabel)].some(label => label?.toLowerCase().includes(featureQuery.value));
}));
function sectionFields(section: Section) { return (definition.value?.fields || []).filter(field => section.fields?.includes(field.key)); }
async function refreshHistory(reset = false) {
  if (!definition.value || busy.value) return;
  const requestedID = definition.value.id;
  const accessGeneration = idsAccessGeneration, filterRevision = historyFilterRevision;
  const currentHistoryQuery = () => definition.value?.id === requestedID && visible.value &&
    idsAccessGeneration === accessGeneration && historyFilterRevision === filterRevision;
  if (reset) historyOffset.value = 0;
  busy.value = true; error.value = "";
  history.value = undefined;
  try {
    const query = new URLSearchParams({limit: String(historyLimit.value), offset: String(historyOffset.value)});
    for (const [key, value] of Object.entries(historyFilter.value)) {
      if (!value || !scopedHistory.value && ["site_id", "resource_id"].includes(key)) continue;
      query.set(key, key.endsWith("_time") ? new Date(value).toISOString() : value);
    }
    const result = await props.api<Record<string, any>>(`/app-modules/${requestedID}/history?${query}`);
    if (currentHistoryQuery()) history.value = result;
  } catch (cause) {
    if (currentHistoryQuery()) error.value = (cause as Error).message;
  }
  finally { busy.value = false; }
}
function tabChanged(name: string | number) {
  if (definition.value?.id === 'nfs-manager') queueNFSSectionRead(String(name));
  if (name === "history") void refreshHistory(true);
  if(definition.value?.id==="files-sync" && String(name).startsWith("remote-"))report.value=undefined;
  if(definition.value?.id==="files-sync" && ["remote-backups","remote-backup-store"].includes(String(name))) {
    if(!Number.isInteger(form.value.limit) || form.value.limit<1 || form.value.limit>32)form.value.limit=16;
    if(!Number.isInteger(form.value.offset) || form.value.offset<0 || form.value.offset>512)form.value.offset=0;
  }
}
function fieldLabel(field:Field,section:Section):string {
  if (definition.value?.id === 'nfs-manager' && section.id === 'mount' && field.key === 'port') return '远程 NFSv4 端口';
  if (definition.value?.id === 'nfs-manager' && ['export', 'export-remove'].includes(section.id)) {
    if (field.key === 'resource_id') return '共享导出名称';
    if (field.key === 'read_only') return '只读共享';
  }
  if(definition.value?.id==="load-balance" && section.id==="transaction-archive" && field.key==="confirm")return "归档精确确认：ARCHIVE LOAD TRANSACTION "+(form.value.resource_id||"原事务标识");
  if(definition.value?.id==="files-sync" && section.id.startsWith("remote-")) {
    if(section.id==="remote-backups") {
      if(field.key==="limit")return "备份容量每页条数（最多 32）";
      if(field.key==="offset")return "备份容量分页起点（最多 512）";
    }
    if(section.id==="remote-backup-maintenance") {
      if(field.key==="resource_id")return "原备份事务标识（从实际库存选择）";
      if(field.key==="expected_sha")return "已核对的完整备份内容摘要";
      if(field.key==="confirm")return "精确确认：ARCHIVE BACKUP 或 RECOVER BACKUP 原事务标识";
    }
    if(section.id==="remote-backup-store") {
      if(field.key==="limit")return "备份归档每页条数（1–32）";
      if(field.key==="offset")return "备份归档分页起点（0–512）";
    }
    if(section.id==="remote-plans") {
      if(field.key==="enabled")return "启用远端同步计划（明确保存后生效）";
      if(field.key==="expected_revision")return "计划修订号（选择计划自动填写）";
      if(field.key==="interval")return "成功完成后的补查间隔（秒，60–86400）";
      if(field.key==="resource_id")return "远端计划标识（与连接标识独立）";
    } else {
    if(field.key==="enabled")return "启用远端连接";
    if(field.key==="expected_revision")return "连接策略修订号（选择连接自动填写）";
    }
  }
  return field.label;
}
function historyPage(delta: number) { historyOffset.value = Math.max(0, historyOffset.value + delta * historyLimit.value); void refreshHistory(); }
const labels: Record<string, string> = {
  "ids-report":"刷新实际采集与告警", "ids-prepare":"准备或升级引擎（不启用采集）", "ids-config":"保存接口与本机范围", "ids-start":"启动被动采集", "ids-stop":"停止采集（保留日志）", "ids-boot":"保存开机启动选择", "ids-recover":"恢复中断迁移、配置或轮转", "ids-rotate":"立即轮转并保留历史",
  run: "刷新报告",
  "diagnosis-batch": "开始批量诊断",
  "check-http": "立即执行 HTTP 检查",
  baseline: "建立基线",
  check: "检查变更",
  restore: "恢复所选文件",
  "quarantine-list": "刷新隔离箱并验证备份",
  quarantine: "隔离已审查文件",
  "restore-quarantine": "无覆盖恢复所选文件",
  "recover-quarantine": "恢复中断的隔离事务",
  preview: "同步预览",
  sync: "开始同步",
  "remote-targets": "刷新远端连接",
  "save-remote": "保存加密连接策略",
  "probe-remote": "只读验证 SFTP 与主机公钥",
  "remote-preview": "预览远端差异与冲突",
  "queue-remote": "提交远端后台任务",
  "remote-jobs": "刷新持久任务列表",
  "remote-job": "读取所选任务进度",
  "remote-archive": "读取已归档任务",
  "remote-backups": "刷新远端实际备份与容量（只读）",
  "remote-backup-preview":"核对所选备份完整摘要（不归档）",
  "remote-backup-archive":"刷新远端备份归档（只读元数据）",
  "archive-remote-backup":"按摘要归档原备份（不删除）",
  "recover-remote-backup":"按原摘要恢复中断归档（不重传）",
  "archive-remote-job": "按摘要归档所选终态任务（保留证据）",
  "cancel-remote": "请求停止后续文件交接",
  "recover-remote": "核对并恢复中断交接",
  "remote-plans":"刷新远端实时与定时计划",
  "schedule-remote-plan":"保存远端实时与定时策略",
  "pause-remote-plan":"暂停计划并请求取消原任务",
  "resume-remote-plan":"已核对原任务，重新启用计划",
  "remove-remote-plan":"移除计划（保留身份与证据）",
  save: "保存入口",
  transactions: "刷新完整事务库存",
  "archive-transaction": "归档所选已结束事务（保留原证据）",
  probe: "健康检测",
  remove: "移除入口",
  recover: "恢复中断入口事务",
  terminate: "终止所选受管进程",
  create: "创建",
  update: "更新",
  revoke: "撤销会话",
  delete: "删除",
  add: "添加主机",
  "issue-token": "生成只读令牌",
  "revoke-token": "撤销只读令牌",
  "token-list": "只读刷新授权清单",
  mount: "挂载",
  unmount: "卸载挂载",
  "server-report": "刷新共享服务",
  "server-start": "启动共享服务",
  "server-stop": "停止共享服务",
  "server-probe": "检查真实 NFSv4 RPC",
  "server-recover": "恢复中断共享配置",
  "server-config": "保存共享监听配置",
  "export-save": "保存网站目录导出",
  "export-remove": "移除所选共享导出",
  start: "启动",
  stop: "停止",
  restart: "重启",
  logs: "读取日志",
  dependencies: "部署锁定依赖",
  deployment: "刷新部署状态",
  "cancel-deployment": "取消部署并恢复",
  "recover-deployment": "恢复中断部署",
  "configuration": "读取原配置事务",
  "recover-configuration": "恢复旧配置并停止",
  "cancel-configuration-request": "取消未接受的原请求",
	"account-limits": "保存账户限制",
	"recount-quota": "重统计当前网站容量",
  "archive-deployments": "归档旧部署记录",
  schedule: "保存同步计划",
  "preview-plan": "预览所选计划",
  "run-plan": "执行所选计划",
  "pause-plan": "暂停所选计划",
  "resume-plan": "恢复所选计划",
  "remove-plan": "移除所选计划",
  history: "查看执行历史",
  policies: "查看监控策略",
  pause: "暂停所选监控",
  resume: "恢复所选监控",
  "watch-mode": "保存实时监控设置",
  password: "修改 FTP 密码",
  "service-config": "保存 FTPS 服务配置",
  "recover-service": "恢复中断的 FTPS 配置",
  archive: "读取历史日报目录",
  report: "读取所选日期报告",
};
function platformSnapshotContext() {
  if(definition.value?.id!=='platform-ops'||!installed.value||installedUnknown.value
    ||props.access!==undefined&&!canOpenAppModule(props.access,'platform-ops'))return;
  return {generation:idsAccessGeneration,installationID:installedInstance.value};
}
function setReport(value: any, origin: ReportOrigin = 'request') {
  reportProvenance.value = moduleReportProvenance(value, origin);
  reportStateUnknown.value = false;
  report.value =
    value?.result && typeof value.result === "object"
      ? value.result
      : value && typeof value === "object"
        ? value
        : { result: value };
  if (definition.value?.id === 'nfs-manager' && nfsReportKind(report.value) === nfsSectionKind(activeTab.value)) nfsSectionReadError.value = '';
  if(definition.value?.id==='platform-ops')platformHealthSnapshot.remember(report.value,platformSnapshotContext());
}
async function readFTPCertificates() {
  const generation = idsAccessGeneration;
  const appliesToWorkspace = () => generation === idsAccessGeneration &&
    visible.value && definition.value?.id === "pure-ftpd";
  try {
    const inventory = await props.api<typeof certificates.value>("/certificates");
    if (!appliesToWorkspace()) return;
    if (!Array.isArray(inventory) || inventory.some(certificate => !certificate || !Array.isArray(certificate.domains))) {
      throw new Error("证书列表格式无效");
    }
    certificates.value = inventory;
    ftpCertificatesUnavailable.value = false;
  } catch {
    if (appliesToWorkspace()) {
      certificates.value = [];
      ftpCertificatesUnavailable.value = true;
    }
  }
}

async function retryFTPCertificates() {
  if (busy.value || props.access !== undefined && !canReadPath(props.access, "/certificates")) return;
  busy.value = true;
  try {
    await readFTPCertificates();
  } finally {
    busy.value = false;
  }
}

async function show(id: string) {
  if (busy.value) throw new Error("当前应用仍在读取或执行操作；等待结束后再打开其他应用");
  cancelNFSSectionRead();
  const openingGeneration=idsAccessGeneration;
  let restoredPlatformSnapshot=false;
  busy.value = true;
  error.value = "";
  workspaceReady.value = false;
  visible.value = true;
  fileMonitorPolicyPage.value = undefined;
  fileMonitorRestoreSelection.value = undefined;
  fileMonitorPolicyStateUnknown.value = false;
  report.value = undefined;
  reportStateUnknown.value = false;
  definition.value = undefined;
  userMutationObservation.value = undefined;
  userMutationMarkerUnreadable.value = false;
  platformMutationObservation.value = undefined;
  guidance.value = undefined;
  dailyWorker.value = undefined;
  installed.value = false;
  installedVersion.value = '';
  ftpTransferHistoryAvailable.value = false;
  installedInstance.value = '';
  installedUnknown.value = true;
  healthy.value = false;
  form.value = {};
  sites.value = [];
  phpProtectionSite.value = "";
  certificates.value = [];
  ftpCertificatesUnavailable.value = false;
  selectedPlanID.value = "";
  pm2ProjectOffset.value=0;
  pm2ProjectQuery.value="";
  pm2AppliedProject.value="";
  selectedQuarantineState.value = "";
  workspace.value = []; history.value = undefined;
  historyFilter.value = {search: "", from_time: "", to_time: "", site_id: "", resource_id: ""}; historyOffset.value = 0;
  activeTab.value = "manage"; localVersions.value = undefined;
  let pageReady = false;
  try {
    const page = await props.api<{
      definition: Definition;
      guidance: Guidance;
      status: { id: string; installed: boolean; healthy: boolean; state_unknown?: boolean; version?: string; installation_id?: string };
      report: unknown;
      report_state_unknown?: boolean;
      daily_worker?: unknown;
      ftp_transfer_history_available?: boolean;
      workspace: Section[];
    }>(`/app-modules/${id}`);
    if(openingGeneration!==idsAccessGeneration||!visible.value)return;
    if (page.definition?.id !== id) throw new Error("应用页面身份无法核对；未展示其他应用的管理操作");
    definition.value = page.definition;
    workspace.value = (page.workspace || [{ id: "manage", label: "管理", help: "请更新面板以获取专用管理流程。", fields: (page.definition.fields || []).map(field => field.key), actions: page.definition.actions.filter(action => action !== "history") }]).filter(section => id !== 'mobile-pwa' || section.id !== 'mobile-web' || page.status?.version === '1.4.0').map(section => ({ ...section, fields: section.fields ?? [], actions: section.actions ?? [] }));
    activeTab.value = workspace.value[0]?.id || "overview";
    guidance.value = page.guidance;
    if(id==='daily-report')dailyWorker.value = page.daily_worker;
    installedUnknown.value = !page.status || page.status.id !== id || typeof page.status.installed !== 'boolean' || typeof page.status.healthy !== 'boolean' || page.status.state_unknown === true || page.status.state_unknown !== undefined && typeof page.status.state_unknown !== 'boolean';
    installed.value = !installedUnknown.value && page.status.installed === true;
    installedVersion.value = installed.value && typeof page.status.version==='string' ? page.status.version : '';
    ftpTransferHistoryAvailable.value = id === 'pure-ftpd' && installed.value && page.ftp_transfer_history_available === true;
    installedInstance.value = installed.value && typeof page.status.installation_id==='string' && /^[a-f0-9]{32}$/.test(page.status.installation_id) ? page.status.installation_id : '';
    if (id === "site-diagnosis" && diagnosisSitesAvailable.value) activeTab.value = "diagnosis-sites";
    if(id==='disk-analysis' && hostDiskSupportedVersion(installedVersion.value)) activeTab.value='host-disk';
    healthy.value = installed.value && page.status.healthy === true;
    if (id === 'user-manager' && installed.value) restoreUserMutation();
    if (installedUnknown.value) error.value = "应用安装身份或状态无法核对；未自动运行、安装或展示原报告";
    reportStateUnknown.value = page.report_state_unknown === true;
    if (!installedUnknown.value && !reportStateUnknown.value && page.report !== null && page.report !== undefined)
      setReport(page.report, 'stored');
    if (props.access === undefined || canReadPath(props.access, "/sites")) sites.value = await props.api<typeof sites.value>("/sites");
    if (id === "pure-ftpd" && (props.access === undefined || canReadPath(props.access, "/certificates"))) await readFTPCertificates();
    form.value = {
      role: "viewer",
      read_only: true,
      auto_restore: false,
      realtime: false,
      nodes: [{ address: "127.0.0.1:21001", weight: 1, backup: false }, { address: "127.0.0.1:21002", weight: 1, backup: false }],
      health_check: null,
      backend_tls: null,
      site_ids: [],
      excludes: [],
      http_method: "",
      status_code: 0,
      min_seconds: 1,
      only_bots: false,
      enabled: true,
      interval: 300,
      expected_revision: 0,
      severity: "",
      instances: 1,
      memory_mb: 256,
      allow_install_scripts: false,
    };
    if (id === "pure-ftpd") Object.assign(form.value, {bind_address: "127.0.0.1", port: 2121, passive_start: 30000, passive_end: 30049, passive_address: "127.0.0.1", max_clients: 20, max_per_ip: 4, idle_minutes: 15});
	if (id === "pure-ftpd") Object.assign(form.value, {quota_mb:0,quota_files:0,upload_kb:0,download_kb:0,max_sessions:0,client_allow:"[]",client_deny:"[]",expected_sha:""});
    if (id === 'nfs-manager') activateNFSDraft(activeTab.value);
    if (id === "php-code-security") Object.assign(form.value,{limit:50,offset:0,confirm:""});
    if (id === "daily-report") Object.assign(form.value,{limit:90,offset:0});
    if (id === "load-balance") Object.assign(form.value,{limit:16,offset:0,resource_id:"",expected_sha:"",confirm:""});
    if (id === "files-sync") Object.assign(form.value,{remote_target_id:"",remote_request_id:"",remote_target:{address:"",port:22,username:"",host_key:"",root:"",backup_root:""}});
    if (id === "network-threat-detection") Object.assign(form.value,{network_interface:"",home_networks:"[]",prepare_ids:false,enabled:false,limit:50,offset:0});
    if (id === "website-statistics-v2") {
      if (statisticsOverviewAvailable.value) activeTab.value = "traffic-overview";
      const savedQuery=restoreAnalyticsQuery(analyticsQueryContext(report.value),sites.value);
      if (savedQuery) Object.assign(form.value,savedQuery);
    }
    if(openingGeneration!==idsAccessGeneration||!visible.value)return;
    if(id==='platform-ops') {
      const context=platformSnapshotContext();
      if(!context||installedUnknown.value||reportStateUnknown.value)platformHealthSnapshot.clear();
      else if(page.report===null||page.report===undefined) {
        const previous=platformHealthSnapshot.restore(context);
        if(previous){setReport(previous, 'retained');restoredPlatformSnapshot=true;}
      }else if(!platformFleetView(report.value))platformHealthSnapshot.clear();
    }
    pageReady = true;
    workspaceReady.value = true;
  } catch (e) {
    if(id==='platform-ops')platformHealthSnapshot.clear();
    error.value = e instanceof Error ? e.message : String(e);
  } finally {
    busy.value = false;
  }
  if(restoredPlatformSnapshot&&openingGeneration===idsAccessGeneration&&visible.value)
    platformReadNotice.value='下方是本窗口上次完整健康快照，不代表重新打开时已完成检查；主机配置或授权可能已变化。仅在本账户授权与安装身份一致时保留，不保存到浏览器存储；请手动刷新核对，不会自动检查。';
  if(id==='pm2-manager' && openingGeneration===idsAccessGeneration && visible.value && pageReady && installed.value && !installedUnknown.value) {
    await readPM2Projects();
    return;
  }
  const needsAccountRead = id === 'user-manager' && userMutationBlocked('update');
  const browserOnlyWorkspace = id === 'mobile-pwa' && installedVersion.value === '1.4.0' && activeTab.value === 'mobile-web';
  if (browserOnlyWorkspace) return;
  const inspection = reportStateUnknown.value || needsAccountRead ? undefined : initialModuleInspection(id, definition.value, installed.value, pageReady);
  if (inspection) await execute(inspection);
  if (id === 'nfs-manager' && openingGeneration === idsAccessGeneration && visible.value && definition.value?.id === id && pageReady) {
    nfsPageReady = true; nfsNavigationKind = nfsSectionKind(activeTab.value);
  }
}
function newFTPAccount() {
  clearWriteOnlyFields();
  Object.assign(form.value, { username: "", site_id: "", expected_sha: "" });
  activeTab.value = "account";
}

function selected(row: Record<string, any>) {
  clearWriteOnlyFields();
  const id = definition.value?.id;
	if(id==='pm2-manager' && row.pm2_operation_id!==undefined) {
		const fields=pm2ConfigurationFields(row);
		if(!fields){ElMessage.error('原配置事务身份或摘要不可核对，请刷新');return;}
		Object.assign(form.value,fields);activeTab.value='configuration';
		ElMessage.info('已选择原配置事务；恢复会保持项目停止，不重放原更新');return;
	}
  if (id === 'nfs-manager') {
    const section = nfsFormDrafts.select(row);
    if (!section) { ElMessage.error('所选 NFS 记录身份无法核对，请刷新对应列表'); return; }
    activeTab.value = section;
    activateNFSDraft(section);
    ElMessage.info('已填入所选记录；其他 NFS 操作保留各自草稿，确认仍需重新填写');
    return;
  }
  if(id==='task-manager') {
    const original=taskSelection(row);
    form.value.pid=original?.pid || 0;form.value.start_time=original?.start_time || 0;
    activeTab.value=original?'terminate':'processes';
    ElMessage.info(original?'已选择原进程身份；发送前服务器会重新核对授权，不自动终止。':'此行不能安全终止；已清除旧选择，请刷新实际进程状态。');return;
  }
  if(id==="load-balance" && row.transaction_id!==undefined) {
    const fields=loadBalanceTransactionFields(row);
    if(!fields){ElMessage.error("事务记录身份、摘要或状态不可核对，请刷新完整库存");return;}
    Object.assign(form.value,fields);activeTab.value="transaction-archive";
    ElMessage.info(row.transaction_archived?"已选择原归档；同标识重试只核对原记录，不修改配置":"已选择事务；核对状态和完整摘要后精确确认，不自动归档");return;
  }
  if(id==="files-sync" && row.remote_target_id) {
    if(row.backup_archive_state) {
      const fields=remoteBackupArchiveFields(row);
      if(!fields){ElMessage.error("归档记录的身份、摘要或阶段无法核对");return;}
      Object.assign(form.value,fields);selectedPlanID.value=row.remote_target_id;activeTab.value="remote-backup-maintenance";
      ElMessage.info("已选择原归档记录；仅填入公开身份和摘要，精确确认仍留空，不自动恢复");return;
    }
    if(row.backup_transaction_id) {
      const fields=remoteBackupFields(row);
      if(!fields){ElMessage.error("备份库存记录身份或容量不可核对，请重新查询");return;}
      Object.assign(form.value,fields);
      Object.assign(form.value,{resource_id:row.backup_transaction_id,expected_sha:"",confirm:"",backup_archive_state:""});
      selectedPlanID.value=row.remote_target_id;activeTab.value="remote-backups";
      ElMessage.info("已选中实际备份库存；此页面只读，不执行同步、恢复或删除");return;
    }
    const planFields=remotePlanFields(row);
    if(planFields) {
      Object.assign(form.value,planFields);selectedPlanID.value=`remote-plan/${row.id}`;activeTab.value="remote-plans";
      ElMessage.info("已选择远端计划；连接修订号和计划修订号独立，恢复前须核对原任务与当前连接");return;
    }
    if(row.remote_target) {
      Object.assign(form.value,{remote_target_id:row.remote_target_id,remote_target:{...row.remote_target},enabled:row.enabled,expected_revision:row.revision,remote_target_revision:row.revision});
      selectedPlanID.value=row.remote_target_id;activeTab.value="remote-target";
    } else if(validRemoteJob(row)) {
      Object.assign(form.value,{remote_request_id:row.remote_request_id,remote_target_id:row.remote_target_id,site_id:row.site_id,expected_sha:row.job_sha256||"",confirm:""});
      activeTab.value="remote-jobs";
    }
    ElMessage.info("已选中远端记录；修改或新任务请先核对连接修订号与实际进度");return;
  }
  const target = id === "php-code-security" ? row.state ? "quarantine-restore" : "quarantine" : id === "disk-analysis" ? "disk" : id === "daily-report" ? "archive" : id === "task-manager" ? "terminate" : id === "load-balance" ? Array.isArray(row.nodes) ? "entry" : "health" : id === "pm2-manager" ? "control" : id === "pure-ftpd" ? ["account-limits", "quota", "delete"].includes(activeTab.value) ? activeTab.value : "account" : id === "user-manager" ? "account" : id === "files-sync" ? "plans" : row.path !== undefined && ["website-tamper-proof", "enterprise-tamper-proof"].includes(id || "") ? "restore" : integrityModule.value && row.realtime !== undefined ? "watch" : "";
  activeTab.value = workspace.value.find(section => section.id === target)?.id || workspace.value[0]?.id || "overview";
  if (id === 'platform-ops') {
    activeTab.value = typeof row.token_id === 'string' ? 'tokens' : 'host';
    selectedPlanID.value=typeof row.token_id==='string'?'':row.id;
    form.value.resource_id=typeof row.token_id==='string'?'':row.id;
    form.value.token = ''; form.value.token_id = '';form.value.expected_sha = '';
  }
  if (row.site_id !== undefined && row.site_id !== form.value.site_id) {
    form.value.path = "";
    form.value.expected_sha = "";
  }
  for (const f of definition.value?.fields || [])
    if (row[f.key] !== undefined) form.value[f.key] = f.kind === "json" ? JSON.stringify(row[f.key], null, 2) : row[f.key];
  if (id === 'file-monitor' && row.realtime !== undefined)
    form.value.monitor_event_mask = row.monitor_event_mask;
  if (id === 'file-monitor' && row.realtime !== undefined && typeof row.monitor_php_changes !== 'boolean') {
    form.value.monitor_php_changes = undefined;
  }
  if (id==="load-balance" && Array.isArray(row.nodes))
    Object.assign(form.value,loadBalanceEntryFields(row));
	if(id==='pm2-manager' && /^[a-z][a-z0-9-]{2,31}$/.test(row.id||'') && Number.isSafeInteger(row.revision) && row.revision>0) {
		Object.assign(form.value,{resource_id:row.id,pm2_operation_id:'',expected_sha:'',confirm:''});
		selectedPlanID.value=row.id;form.value.expected_revision=row.revision;
	}
  if (id === "php-code-security") {
    selectedQuarantineState.value = row.state || "";
    form.value.expected_sha = row.sha256 || "";
    form.value.confirm = "";
    if (!row.state) { form.value.resource_id = ""; form.value.expected_revision = 0; selectedPlanID.value = ""; }
  }
  if (row.revision !== undefined) {
    selectedPlanID.value = integrityModule.value ? row.site_id : definition.value?.id === "user-manager" ? row.username : definition.value?.id === "load-balance" ? row.domain : row.resource_id || row.id;
    form.value.expected_revision = row.revision;
  }
  if (row.path !== undefined && ["website-tamper-proof", "enterprise-tamper-proof"].includes(definition.value?.id || "")) form.value.expected_sha = row.after || "";
  if (row.drill && definition.value?.id === "disk-analysis")
    void execute("run");
  else if(!['user-manager','platform-ops'].includes(id || ''))ElMessage.info("已填入所选记录，可执行对应操作");
}
function inputBody(action: string) {
  if(definition.value?.id==='platform-ops') {
    return platformActionBody(action,form.value,selectedPlanID.value);
  }
  if(definition.value?.id==="load-balance" && loadBalanceTransactionActions.includes(action))return loadBalanceTransactionBody(action,form.value);
  if(definition.value?.id==="files-sync" && remoteBackupArchiveActions.includes(action))return remoteBackupArchiveBody(action,form.value,expectedRevision.value);
  if(definition.value?.id==="files-sync" && action==="remote-backups")return remoteBackupBody(form.value,expectedRevision.value);
  if(definition.value?.id==="files-sync" && remotePlanActions.includes(action))return remotePlanBody(action,form.value,expectedRevision.value);
  const body: Record<string, unknown> = {};
  const section = workspace.value.find(section => section.id === activeTab.value && section.actions.includes(action)) || workspace.value.find(section => section.actions.includes(action));
  for (const f of definition.value?.fields || []) {
    if (section && !section.fields?.includes(f.key)) continue;
    if (f.kind === "suffixes") {
      if (action === "baseline" && typeof form.value[f.key] === "string") {
        const suffixes = form.value[f.key].toLowerCase().split(/[\s,，]+/).filter(Boolean).map((suffix: string) => suffix.replace(/^\./, ""));
        if (suffixes.length) {
          if (suffixes.length > 16 || new Set(suffixes).size !== suffixes.length || suffixes.some((suffix: string) => !/^[a-z0-9][a-z0-9-]{0,15}$/.test(suffix))) {
            throw new Error("请输入最多 16 个不重复的有效扩展名");
          }
          body[f.key] = suffixes;
        }
      }
      continue;
    }
    const v = f.key === "expected_revision" ? expectedRevision.value : form.value[f.key];
    if (v !== undefined && v !== null && v !== "")
      body[f.key] =
        f.kind === "datetime"
          ? new Date(v).toISOString()
          : ["json", "secret-json"].includes(f.kind) && typeof v === "string"
            ? JSON.parse(v)
            : v;
  }
  return definition.value?.id==='load-balance'&&action==='save' ? loadBalanceRoutingSaveBody(body) : body;
}
async function reviewSelectedRemoteBackup() {
  if(busy.value||definition.value?.id!=="files-sync"||! /^[0-9a-f]{32}$/.test(form.value.resource_id||""))return;
  form.value.expected_sha="";form.value.confirm="";form.value.backup_archive_state="";activeTab.value="remote-backup-maintenance";
  await execute("remote-backup-preview");
}
const canCreateRemoteTask = computed(()=>remoteJobTerminal(report.value?.job) && report.value?.job.remote_request_id===form.value.remote_request_id && (!pendingRemoteRequests.value.some(row=>row.target===report.value?.job.remote_target_id) || pendingRemoteRequests.value.some(row=>row.key===form.value.remote_request_id)));
function createNewRemoteTask() {
  if(!canCreateRemoteTask.value)return;
  try{if(pendingRemoteRequests.value.some(row=>row.target===report.value?.job.remote_target_id))remoteRequestIdentity.release(report.value?.job);}catch(e){error.value=e instanceof Error?e.message:String(e);return;}
  form.value.remote_request_id="";report.value=undefined;activeTab.value="remote-transfer";
  ElMessage.info("已清空旧任务标识；请先核对源网站、排除项和连接修订号，再预览和提交新任务");
}
async function executeDiskScan() {
  if (definition.value?.id !== 'disk-analysis' || !installed.value || installedUnknown.value || busy.value || !visible.value) return;
  const accessGeneration = idsAccessGeneration, request = {controller: new AbortController()};
  diskScanRequest.value = request;
  diskCancellationRequested.value = false;
  diskScanNotice.value = "";
  busy.value = true; error.value = "";
  try {
    const result = await props.api('/app-modules/disk-analysis/run', 'POST', inputBody('run'), undefined, request.controller.signal);
    if (accessGeneration !== idsAccessGeneration || !visible.value || request.controller.signal.aborted || diskScanRequest.value !== request) return;
    setReport(result);
    reportStateUnknown.value = false;
  } catch (e) {
    if (accessGeneration !== idsAccessGeneration || !visible.value || diskScanRequest.value !== request) return;
    // An abort is only a client observation, never a confirmed server outcome.
    // Other failures remain failures, and never replace the previous report.
    if (!request.controller.signal.aborted) error.value = e instanceof Error ? e.message : String(e);
  } finally {
    if (diskScanRequest.value === request) { diskScanRequest.value = undefined; busy.value = false; }
  }
}
async function readDiskScanReport() {
  if (definition.value?.id !== 'disk-analysis' || !installed.value || installedUnknown.value || busy.value || !visible.value) return;
  const accessGeneration = idsAccessGeneration;
  busy.value = true; error.value = "";
  try {
    const page = await props.api<{definition: Definition; status: {id: string; installed: boolean; healthy: boolean; state_unknown?: boolean}; report: unknown; report_state_unknown?: boolean}>('/app-modules/disk-analysis');
    if (accessGeneration !== idsAccessGeneration || !visible.value || definition.value?.id !== 'disk-analysis') return;
    if (page.definition?.id !== 'disk-analysis' || page.status?.id !== 'disk-analysis' || page.status.installed !== true || typeof page.status.healthy !== 'boolean' || page.status.state_unknown !== undefined && page.status.state_unknown !== false || page.report_state_unknown !== undefined && page.report_state_unknown !== false || !Object.prototype.hasOwnProperty.call(page, 'report')) throw Error('保存报告的应用身份或读取状态无法核对；未将旧报告当作本次完成结果');
    if (page.report === null || page.report === undefined) report.value = undefined;
    else setReport(page.report, 'stored');
    reportStateUnknown.value = false;
    diskScanNotice.value = '已只读核对当前保存报告，未重新扫描。保存报告不单独证明上次请求已取消，执行结果请核对执行历史。';
  } catch (e) {
    if (accessGeneration === idsAccessGeneration && visible.value) error.value = e instanceof Error ? e.message : String(e);
  } finally { busy.value = false; }
}
async function executePlatformHealthRead() {
  if(definition.value?.id!=='platform-ops' || !installed.value || installedUnknown.value || busy.value || !visible.value)return;
  const accessGeneration=idsAccessGeneration,request={controller:new AbortController()};
  platformReadRequest.value=request;platformReadNotice.value='';error.value='';busy.value=true;
  try {
    const result=await props.api('/app-modules/platform-ops/run','POST',{},undefined,request.controller.signal);
    if(accessGeneration!==idsAccessGeneration || !visible.value || request.controller.signal.aborted || platformReadRequest.value!==request)return;
    if(!platformReadKnown('run',result))throw Error('多主机只读清单身份或完整性无法核对；保留原报告，未解除重复提交保护');
    const row=(result as Record<string,any>).hosts.find((row:Record<string,any>)=>row.id===form.value.resource_id);
    form.value.expected_sha=row?.expected_sha||'';selectedPlanID.value=row?.id||'';
    if(platformMutationObservation.value?.requiredRead==='run')platformMutationObservation.value=undefined;
    setReport(result);
  } catch(e) {
    if(accessGeneration!==idsAccessGeneration || !visible.value || request.controller.signal.aborted || platformReadRequest.value!==request)return;
    error.value=e instanceof Error?e.message:String(e);
    platformReadNotice.value='本次未取得完整新报告；下方保留的是原快照，不代表本次刷新成功。不会自动重试。';
    await nextTick();
    if(visible.value && accessGeneration===idsAccessGeneration){userErrorAnchor.value?.scrollIntoView({block:'nearest'});userErrorAnchor.value?.focus({preventScroll:true});}
  } finally {
    if(platformReadRequest.value===request){platformReadRequest.value=undefined;busy.value=false;}
  }
}
async function fetchFileMonitorPolicies(offset: number, siteID = '') {
  const limit = siteID ? 1 : 50;
  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (siteID) query.set('site_id', siteID);
  const page = await props.api<FileMonitorPolicyPage>(`/app-modules/file-monitor/policies?${query}`, 'GET');
  if (page?.read_only !== true || page.site_id !== siteID || page.limit !== limit ||
      typeof page.scope !== 'string' || !Number.isSafeInteger(page.total) || page.total < 0 ||
      !Array.isArray(page.policies)) throw Error('监控策略清单无法核对，请刷新。');
  const actualOffset = page.total === 0 ? 0 : offset < page.total ? offset : Math.floor((page.total - 1) / limit) * limit;
  if (page.offset !== actualOffset || page.policies.length !== Math.min(limit, page.total - page.offset) ||
      page.policies.some((row, index) => !/^[0-9a-f]{32}$/.test(row?.site_id) ||
        (siteID !== '' && row.site_id !== siteID) || (index > 0 && row.site_id <= page.policies[index - 1].site_id)))
    throw Error('监控策略清单的分页或站点无法核对，请刷新。');
  return page;
}

async function refreshFileMonitorPolicies(offset = fileMonitorPolicyPage.value?.offset ?? 0) {
  if (definition.value?.id !== 'file-monitor' || !visible.value || !installed.value || installedUnknown.value || busy.value) return;
  const generation = idsAccessGeneration;
  busy.value = true;
  error.value = '';
  try {
    const page = await fetchFileMonitorPolicies(offset);
    if (generation !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
    fileMonitorPolicyPage.value = page;
    fileMonitorPolicyStateUnknown.value = false;
  } catch (failure) {
    if (generation !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
    fileMonitorPolicyStateUnknown.value = true;
    error.value = failure instanceof Error ? failure.message : '监控策略清单无法核对，请刷新。';
  } finally {
    busy.value = false;
  }
}

async function changeFileMonitorPolicy(row: Record<string, any>) {
  if (definition.value?.id !== 'file-monitor' || activeTab.value !== 'policies' || !visible.value ||
      !installed.value || installedUnknown.value || busy.value || fileMonitorPolicyStateUnknown.value ||
      !/^[0-9a-f]{32}$/.test(row.site_id) || !Number.isSafeInteger(row.revision) || row.revision < 1 ||
      typeof row.enabled !== 'boolean' || !row.enabled && row.signature_verified !== true) return;
  const current = fileMonitorPolicyPage.value;
  if (!current ||
      !current.policies.some((policy: Record<string, unknown>) => policy.site_id === row.site_id &&
        policy.revision === row.revision && policy.enabled === row.enabled)) return;
  const generation = idsAccessGeneration;
  const site = sites.value.find(site => site.id === row.site_id);
  const siteName = site ? `${site.name} · ${site.domain}` : row.site_id;
  const action = row.enabled ? 'pause' : 'resume';
  const label = row.enabled ? '暂停监控' : '恢复监控';
  const expectedEnabled = !row.enabled;
  busy.value = true;
  error.value = '';
  let submitted = false;
  try {
    await ElMessageBox.confirm(`${label}「${siteName}」？基线、备份和历史将保留。`, label, {
      confirmButtonText: label, cancelButtonText: '取消', type: 'warning',
    });
    if (generation !== idsAccessGeneration || !visible.value || activeTab.value !== 'policies' ||
        definition.value?.id !== 'file-monitor' || current !== fileMonitorPolicyPage.value || installedUnknown.value || !installed.value) return;
    submitted = true;
    const reply = await props.api<Record<string, any>>(`/app-modules/file-monitor/${action}`, 'POST', {
      site_id: row.site_id, expected_revision: row.revision,
    });
    if (generation !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
    const result = reply?.result ?? reply;
    if (result?.site_id !== row.site_id || result.revision !== row.revision + 1 || result.enabled !== expectedEnabled)
      throw Error('策略变更回执与所选网站不符。请刷新监控策略核对。');
    const page = await fetchFileMonitorPolicies(current.offset);
    if (generation !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
    const inventory = page.policies.some(policy => policy.site_id === row.site_id)
      ? page : await fetchFileMonitorPolicies(0, row.site_id);
    if (generation !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
    if (!inventory.policies.some(policy => policy.site_id === row.site_id &&
      policy.revision === result.revision && policy.enabled === expectedEnabled))
      throw Error('策略变更已收到回执，但最新状态无法核对。请刷新监控策略。');
    fileMonitorPolicyPage.value = page;
    fileMonitorPolicyStateUnknown.value = false;
    ElMessage.success(`已${label} · ${siteName}`);
  } catch (failure) {
    if (submitted && generation === idsAccessGeneration && visible.value && definition.value?.id === 'file-monitor') {
      fileMonitorPolicyStateUnknown.value = true;
      error.value = failure instanceof Error ? failure.message : '未能核对策略变更结果，请刷新监控策略。';
    }
  } finally {
    busy.value = false;
  }
}
async function execute(action: string, ruleChoice?: IDSRuleProfile) {
  if (!definition.value || installedUnknown.value || busy.value || !canExecutePHP(action)) return;
  if(definition.value.id==='pm2-manager' && action==='configuration'){await readPM2Configurations();return;}
  if(definition.value.id==='pm2-manager' && action==='run'){await readPM2Projects();return;}
  if (definition.value.id === 'disk-analysis' && action === 'run') { await executeDiskScan(); return; }
  if (definition.value.id === 'platform-ops' && action === 'run') { await executePlatformHealthRead(); return; }
  if (definition.value.id === 'file-monitor' && action === 'policies') { await refreshFileMonitorPolicies(); return; }
  const userMutation = definition.value.id === 'user-manager' && isUserMutation(action);
  if (userMutation && userMutationBlocked(action)) return;
  if (definition.value.id === 'files-sync' && action === 'run-plan' &&
      (!expectedRevision.value || (installedVersion.value === '2.0.3' && !localSyncDirection.value))) return;
  const platformMutation = definition.value.id === 'platform-ops' && isPlatformMutation(action);
  if (platformMutation && platformMutationNeedsRead(platformMutationObservation.value,action)) return;
  if (definition.value.id === "network-threat-detection" && idsOperationPending.value && idsBackgroundActions.includes(action)) return;
  busy.value = true;
  error.value = "";
  const accessGeneration=idsAccessGeneration;
  let submittedUser: UserMutationObservation | undefined;
  let submittedPlatform: PlatformObservation | undefined;
  let pm2StopAcknowledged=false;
  let pm2ConfigurationConfirmed: unknown;
  const pm2HadUnknownReport=definition.value.id==='pm2-manager' && reportStateUnknown.value;
  if(definition.value.id==='pm2-manager' && action==='stop')pm2StopOutcome.value=undefined;
  try {
    if (definition.value.id === "network-threat-detection" && idsBackgroundActions.includes(action)) {
	  const accessGeneration=idsAccessGeneration;
      const body:Record<string,unknown>={expected_revision:expectedRevision.value};
      const input=inputBody(action);
      if(action==='ids-config') { body.network_interface=input.network_interface;body.home_networks=input.home_networks; }
      if(action==='ids-boot') body.enabled=form.value.enabled;
      if(action==='ids-rules') {
        if(!validIDSRuleProfile(ruleChoice))throw new Error("规则选择缺少明确身份；未提交");
        body.rule_profile=ruleChoice;
      }
      const identity=JSON.stringify({action,body});
      if(!idsPendingSubmission || idsPendingSubmission.identity!==identity) idsPendingSubmission={identity,key:crypto.randomUUID()};
      const result=await props.api(`/app-modules/network-threat-detection/${action}`,"POST",body,idsPendingSubmission.key);
      if(accessGeneration!==idsAccessGeneration)return;
      if(!validIDSOperation(result) || result.action!==action || Object.keys(result.input).length!==Object.keys(body).length || Object.keys(body).some(key=>JSON.stringify((result.input as unknown as Record<string,unknown>)[key])!==JSON.stringify(body[key]))) throw new Error("原生后台回执不能核对；保留原提交键，不重复创建任务");
      idsOperationID.value=result.id;idsOperationPending.value=['queued','running'].includes(result.state);idsPendingSubmission=undefined;
      ElMessage.info("原生后台任务已接受；请查看任务进度和实际报表，尚未宣称完成。");
      return;
    }
    const submitted=inputBody(action);
    if (definition.value.id === 'file-monitor' && action === 'watch-mode' && submitted.monitor_event_mask !== undefined) {
      const mask = submitted.monitor_event_mask;
      if (!expectedRevision.value || typeof mask !== 'number' || !Number.isInteger(mask) || mask < 1 || mask > 31)
        throw Error('请先选择监控策略，并至少保留一种实时记录类型');
    }
	if(definition.value.id==='pm2-manager' && action==='update') {
		const ticket={appID:String(submitted.resource_id||''),operationID:newPM2ConfigurationID()};
		submitted.pm2_operation_id=ticket.operationID;pm2ConfigurationObservation.value=ticket;pm2ConfigurationAbsent.value=false;
	}
    const submittedNFSDraft = definition.value.id === 'nfs-manager' ? nfsFormDrafts.submission(activeTab.value, action) : undefined;
    if (platformMutation) {
      submittedPlatform = await platformObservation(action as PlatformObservation['action'],submitted);
      if(accessGeneration!==idsAccessGeneration)return;
      platformMutationObservation.value=undefined;
    }
    if (userMutation) {
      if (typeof submitted.username !== 'string' || !/^[A-Za-z][A-Za-z0-9_.-]{2,31}$/.test(submitted.username))
        throw Error('请输入有效的账户用户名');
      const original = { action: action as UserMutationObservation['action'], username: submitted.username, state: 'unverified' } as const;
      try { saveUserMutation(original); }
      catch { throw Error('无法在当前标签页保存账户操作核对标记，账户变更未提交'); }
      submittedUser = original;
    }
    if(definition.value.id==="files-sync" && action==="queue-remote") {
      const ticket=remoteRequestIdentity.begin(submitted);
      form.value.remote_request_id=ticket.key;submitted.remote_request_id=ticket.key;
    }
    const result = await props.api(
      `/app-modules/${definition.value.id}/${action}`,
      "POST",
      submitted,
    );
    if(accessGeneration!==idsAccessGeneration)return;
    if (definition.value.id === 'site-diagnosis' && action === 'diagnosis-batch') {
      const rows = siteDiagnosisBatch(result);
      const original = submitted.site_ids;
      if (!rows || !Array.isArray(original) || rows.length !== original.length || rows.some(row => !original.includes(row.id)))
        throw Error('服务器返回的网站与本次选择不符，请重新运行诊断。');
    }
    if (definition.value.id === 'files-sync' && action === 'remote-preview' && (result as any)?.remote_sync_preview !== undefined) {
      const preview = remoteSyncPreview((result as any).remote_sync_preview);
      if (!preview || !remotePreviewMatches(preview, submitted, submitted.expected_revision)) throw Error('服务器返回的预览与本次来源、连接或排除项不符，请重新预览。');
    }
    if(definition.value.id==='pm2-manager' && action==='stop') {
      if(!pm2StopReplyMatches(submitted.resource_id,result))throw Error('原项目停机回执未能完整核对；请只读刷新当前服务，不要据此重试配置或恢复');
      pm2StopOutcome.value=result;pm2StopAcknowledged=true;
    }
    if(definition.value.id==='pm2-manager' && action==='update' && pm2ConfigurationObservation.value && !pm2ConfigurationReplyMatches(pm2ConfigurationObservation.value,result))throw Error('PM2 原配置提交回执未能核对；请读取原操作，勿重复保存');
    if(definition.value.id==='pm2-manager' && ['configuration','run','cancel-configuration-request'].includes(action))observePM2Configuration(result);
    if (submittedPlatform) {
      if (!await platformMutationReplyMatches(submittedPlatform,result)) throw Error('多主机操作回执身份无法核对；原操作可能已执行，请只读刷新对应清单，不重复提交');
      if(accessGeneration!==idsAccessGeneration)return;
      submittedPlatform={...submittedPlatform,state:'acknowledged'};
      platformMutationObservation.value=submittedPlatform;
      if(submittedPlatform.action==='add'){form.value.expected_sha=(result as Record<string,unknown>).expected_sha;selectedPlanID.value=submittedPlatform.resourceID;}
      if(submittedPlatform.action==='remove'){form.value.expected_sha='';selectedPlanID.value='';}
    }
    if(definition.value.id==='platform-ops' && ['run','token-list'].includes(action)) {
      if(!platformReadKnown(action,result))throw Error('多主机只读清单身份或完整性无法核对；未据此解除重复提交保护');
      if(action==='run'){const row=(result as Record<string,any>).hosts.find((row:Record<string,any>)=>row.id===form.value.resource_id);form.value.expected_sha=row?.expected_sha||'';selectedPlanID.value=row?.id||'';}
      if(platformMutationObservation.value?.requiredRead===action)platformMutationObservation.value=undefined;
    }
    if (submittedUser) {
      if (!userMutationReplyMatches(submittedUser.action, submittedUser.username, result)) throw Error('账户操作回执身份无法核对；原操作可能已执行，请只读刷新账户列表，不重复提交');
      submittedUser = {...submittedUser, state:'acknowledged'};
      saveUserMutation({ action: submittedUser.action, state: 'refresh_failed' });
    }
    if (definition.value.id === 'user-manager' && action === 'run') {
      if (!userManagementListKnown(result)) throw Error('账户列表的身份、授权或修订无法核对；未据此解除重复提交保护');
      if (userMutationBlocked('update')) {
        form.value.username = '';
        form.value.expected_revision = 0;
        selectedPlanID.value = '';
        clearWriteOnlyFields();
        clearUserMutation();
      }
    }
    let taskNotice='';
    if(definition.value.id==='task-manager' && action==='terminate')taskNotice=taskTerminationNotice(result,submitted.pid);
    if(definition.value.id==="files-sync" && action==="queue-remote") {
      if(!remoteQueueReplyMatches((result as any)?.job,submitted))throw new Error("远端任务回执无法核对；保留原任务标识，请读取持久任务，不重复创建");
      ElMessage.info("后台任务已接受；尚未宣称同步完成，请在远端任务中读取实际进度");
    }
    setReport(result);
    if(pm2HadUnknownReport)reportStateUnknown.value=true;
    if(definition.value.id==='pm2-manager' && action==='update') {
      const ticket=pm2ConfigurationObservation.value;
      if(!ticket)throw Error('缺少本次原配置操作身份，请只读核对原记录');
      const query=new URLSearchParams({resource_id:ticket.appID,pm2_operation_id:ticket.operationID,limit:'1',offset:'0'});
      const confirmation=await props.api('/app-modules/pm2-manager/configuration?'+query.toString(),'GET');
      if(accessGeneration!==idsAccessGeneration)return;
      if(!pm2ConfigurationReadConfirms(ticket,confirmation))throw Error('原配置事务尚未取得完整持久结果；保留原操作标识，不重复保存');
      pm2ConfigurationConfirmed=confirmation;
    }
    if(definition.value.id==="files-sync" && (result as any)?.backup_maintenance) {
      const fields=remoteBackupArchiveFields((result as any).backup_maintenance);
      if(!fields||fields.resource_id!==submitted.resource_id||fields.remote_target_id!==submitted.remote_target_id||fields.expected_revision!==submitted.expected_revision)throw Error("原备份归档回执不能核对；保留原标识，请刷新原记录，不换键重发");
      Object.assign(form.value,fields);selectedPlanID.value=fields.remote_target_id;
    }
    if(definition.value.id==="files-sync" && action==="save-remote" && (result as any)?.revision) {
      form.value.expected_revision=(result as any).revision;selectedPlanID.value=(result as any).remote_target_id;
      form.value.remote_target_revision=(result as any).revision;
    }
    if (definition.value.id === "network-threat-detection" && action.startsWith("ids-")) {
      if (report.value?.configuration) {
        form.value.network_interface=report.value.configuration.interface;
        form.value.home_networks=JSON.stringify(report.value.configuration.home_networks);
        form.value.expected_revision=report.value.configuration.revision;
        selectedPlanID.value="network-ids";
      } else if(action==='ids-report') {
        selectedPlanID.value="";form.value.expected_revision=0;
        form.value.network_interface="";form.value.home_networks="[]";
      }
      if (typeof report.value?.boot_enabled === "boolean") form.value.enabled=report.value.boot_enabled;
      if (action === "ids-prepare") { form.value.prepare_ids=false; ElMessage.info("准备任务已提交；仅表示开始准备，没有启动采集。稍后刷新实际状态。"); }
      if (report.value?.state === "recovering-runtime") ElMessage.info("引擎迁移恢复已提交，尚未完成；稍后刷新核对，采集保持关闭。");
    }
    if (definition.value.id === "load-balance" && action === "save") {
      form.value.expected_revision = (result as any).revision;selectedPlanID.value = form.value.domain;
      form.value.confirm='';
    }
    if(definition.value.id==="load-balance" && action==="archive-transaction")form.value.confirm='';
    if (definition.value.id === "load-balance" && action === "remove") {
      form.value.expected_revision = 0;selectedPlanID.value = "";
    }
    if (definition.value.id === 'nfs-manager') observeNFSConfig(report.value);
    if (definition.value.id === "pure-ftpd" && report.value?.config) {
      for (const [key,value] of Object.entries(report.value.config)) if (key !== "revision") form.value[key] = value;
      form.value.expected_revision = report.value.config.revision;
      selectedPlanID.value = "ftp-service";
      form.value.confirm = "";
    }
    if (definition.value.id === "user-manager" && form.value.menu_ids === undefined && menuCatalog.value.length) roleDefaultMenus();
    if(definition.value.id==="files-sync" && (result as any)?.remote_plan) {
      const planFields=remotePlanFields((result as any).remote_plan);
      if(!planFields)throw Error("远端计划保存回执不能核对，请刷新原计划，不重复启用");
      Object.assign(form.value,planFields);selectedPlanID.value=`remote-plan/${(result as any).remote_plan.id}`;
    }
    // Reports are a distinct management section; parameters remain intact.
    if ((result as any)?.plan?.revision !== undefined) {
      selectedPlanID.value = (result as any).plan.id;
      form.value.expected_revision = (result as any).plan.revision;
    }
    if (integrityModule.value && (result as any)?.revision !== undefined) {
      selectedPlanID.value = (result as any).site_id;
      form.value.expected_revision = (result as any).revision;
    }
    if (action === "remove-plan") {
      selectedPlanID.value = "";
      form.value.expected_revision = 0;
    }
    if (definition.value.id === "php-code-security" && ["quarantine", "restore-quarantine", "recover-quarantine"].includes(action)) {
      selectedQuarantineState.value = "";
      form.value.confirm = "";
      activeTab.value = "quarantine-list";
      setReport(await props.api(`/app-modules/${definition.value.id}/quarantine-list`, "POST", {site_id:form.value.site_id, limit:50, offset:0}));
      selectedPlanID.value = "";
      form.value.expected_revision = 0;
    }
    if(taskNotice)ElMessage.info(taskNotice);
    else if (!["run", "diagnosis-batch", "token-list", "logs", "probe", "check", "preview", "ids-report", "ids-prepare", "queue-remote", "remote-job", "remote-jobs", "remote-archive", "remote-targets", "remote-preview", "probe-remote", "remote-backups", "remote-backup-preview", "remote-backup-archive"].includes(action))
      ElMessage.success("操作已执行并记录审计");
    for (const f of definition.value.fields || [])
      if (["password", "secret-json", "secret-text"].includes(f.kind)) form.value[f.key] = "";
    if (
      [
        "create",
        "save",
        "update",
        "delete",
        "start",
        "stop",
        "restart",
        "mount",
        "unmount",
        "add",
        "remove",
        "recover",
        "revoke",
        "schedule",
        "run-plan",
        "pause-plan",
        "resume-plan",
        "remove-plan",
        "service-config",
        "recover-service",
		"account-limits",
		"recount-quota",
        "server-config","server-start","server-stop","server-recover","export-save","export-remove",
      ].includes(action) &&
      definition.value.actions.includes("run")
    )
    {
      const pm2Read=definition.value.id==='pm2-manager';
      const refreshed = pm2Read
        ? await props.api('/app-modules/pm2-manager/projects?limit=32&offset=0','GET')
        : await props.api(`/app-modules/${definition.value.id}/${definition.value.id==='nfs-manager' && action!=='mount' && action!=='unmount' ? 'server-report' : 'run'}`, "POST", {});
      if(accessGeneration!==idsAccessGeneration)return;
      if(pm2Read && !pm2ProjectsReadKnown(refreshed))throw Error('PM2 当前只读项目清单身份或完整性无法核对');
      if (submittedUser) {
        if (!userManagementListKnown(refreshed)) throw Error('刷新返回的账户列表身份、授权或修订无法核对');
        clearUserMutation();
      }
      if (submittedPlatform && !platformReadKnown('run',refreshed)) throw Error('刷新返回的多主机清单身份或完整性无法核对');
      setReport(refreshed);
      if(pm2Read){pm2ProjectOffset.value=0;pm2AppliedProject.value="";if(pm2HadUnknownReport)reportStateUnknown.value=true;}
      if(pm2Read && pm2ConfigurationConfirmed)observePM2Configuration(pm2ConfigurationConfirmed);
      if(submittedPlatform){const row=(refreshed as Record<string,any>).hosts?.find((row:Record<string,any>)=>row.id===form.value.resource_id);form.value.expected_sha=row?.expected_sha||'';selectedPlanID.value=row?.id||'';}
    }
    if (definition.value.id === "pure-ftpd" && report.value?.config) {
      for (const [key,value] of Object.entries(report.value.config)) if (key !== "revision") form.value[key] = value;
      form.value.expected_revision = report.value.config.revision; selectedPlanID.value = "ftp-service";
	  const selected = report.value.users?.find((row: Record<string, any>) => row.username === form.value.username);
	  form.value.expected_sha = selected?.expected_sha || "";
    }
    if (definition.value.id === 'nfs-manager') observeNFSConfig(report.value, submittedNFSDraft);
    if (definition.value.id === "load-balance" && Array.isArray(report.value?.entries)) {
      const entry = report.value.entries.find((row: Record<string, any>) => row.domain === selectedPlanID.value);
      form.value.expected_revision=entry?.revision || 0;
      if (!entry) selectedPlanID.value="";
    }
    if (definition.value.id === "user-manager" && ["create", "update", "delete"].includes(action)) {
      const selected = report.value?.users?.find((row: Record<string, any>) => row.username === selectedPlanID.value);
      form.value.expected_revision = selected?.revision || 0;
      if (!selected) selectedPlanID.value = "";
    }
    if (definition.value.id === "pm2-manager" && ["create", "update", "delete"].includes(action)) {
      const selected = report.value?.apps?.find((row: Record<string, any>) => row.app.id === form.value.resource_id)?.app;
      form.value.expected_revision = selected?.revision || 0;
      selectedPlanID.value = selected?.id || "";
    }
    if (
      ["pause", "resume", "baseline", "watch-mode"].includes(action) &&
      definition.value.actions.includes("policies")
    ) {
      if (definition.value.id === 'file-monitor') {
        fileMonitorPolicyStateUnknown.value = true;
        const page = await fetchFileMonitorPolicies(fileMonitorPolicyPage.value?.offset ?? 0);
        if (accessGeneration !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
        if (action === 'watch-mode' && (typeof submitted.monitor_php_changes === 'boolean' || submitted.monitor_event_mask !== undefined)) {
          const receipt = result as {site_id?:string;revision?:number;monitor_php_changes?:boolean;monitor_event_mask?:number};
          const inventory = page.policies.some(row => row.site_id === submitted.site_id)
            ? page : await fetchFileMonitorPolicies(0, String(submitted.site_id));
          if (accessGeneration !== idsAccessGeneration || !visible.value || definition.value?.id !== 'file-monitor') return;
          if (receipt?.site_id !== submitted.site_id || receipt.revision !== Number(submitted.expected_revision) + 1 ||
            (submitted.monitor_event_mask !== undefined && receipt.monitor_event_mask !== submitted.monitor_event_mask) ||
            (submitted.monitor_php_changes !== undefined && receipt.monitor_php_changes !== submitted.monitor_php_changes) ||
            !inventory.policies.some(row =>
              row.site_id === receipt.site_id && row.revision === receipt.revision && row.monitor_php_changes === receipt.monitor_php_changes && row.monitor_event_mask === receipt.monitor_event_mask)) {
            throw Error('检测设置未完成回读，请刷新监控策略核对。');
          }
        }
        fileMonitorPolicyPage.value = page;
        fileMonitorPolicyStateUnknown.value = false;
      } else {
        setReport(await props.api(`/app-modules/${definition.value.id}/policies`, 'POST', {}));
      }
    }
  } catch (e) {
    if(accessGeneration!==idsAccessGeneration)return;
    error.value = e instanceof Error ? e.message : String(e);
    if(definition.value?.id === 'files-sync' && action === 'remote-preview') reportStateUnknown.value = true;
    if(definition.value?.id === "website-statistics-v2" && action === "run") reportStateUnknown.value = true;
    if(definition.value?.id === "network-threat-detection" && action === "ids-report") reportStateUnknown.value = true;
    if(pm2StopAcknowledged)error.value='已收到原项目停止及关闭开机启动的核对回执，但后续列表刷新失败；请手动只读刷新，不要重复提交。'+error.value;
    if (submittedUser) {
      const pending: PendingUserMutation = { action: submittedUser.action, state: submittedUser.state === 'acknowledged' ? 'refresh_failed' : 'unverified' };
      userMutationObservation.value = pending;
      try { saveUserMutation(pending); } catch { userMutationMarkerUnreadable.value = true; }
      if (submittedUser.state === 'acknowledged') error.value = '已收到服务器账户操作成功回执，但账户列表刷新失败；不要重复提交，请手动只读刷新核对。'+error.value;
      form.value.expected_revision = 0; selectedPlanID.value = '';
    }
    if (submittedPlatform) {
      platformMutationObservation.value={...submittedPlatform,state:submittedPlatform.state==='acknowledged'?'refresh_failed':'unverified'};
      if(submittedPlatform.state==='acknowledged')error.value='已收到多主机操作成功回执，但后续刷新失败；不要重复提交，请手动只读刷新核对。'+error.value;
    }
    if(['user-manager','platform-ops'].includes(definition.value.id)) {
      await nextTick();
      if(visible.value&&accessGeneration===idsAccessGeneration){userErrorAnchor.value?.scrollIntoView({block:'nearest'});userErrorAnchor.value?.focus({preventScroll:true});}
    }
  } finally {
    if(definition.value?.id==='pm2-manager' && action==='update')clearWriteOnlyFields();
    if(definition.value?.id==="files-sync")clearWriteOnlyFields();
    if(userMutation && accessGeneration===idsAccessGeneration)clearWriteOnlyFields();
    if(platformMutation && accessGeneration===idsAccessGeneration)clearWriteOnlyFields();
    if(accessGeneration===idsAccessGeneration && definition.value?.id==='task-manager' && action==='terminate') {form.value.pid=0;form.value.start_time=0;}
    busy.value = false;
  }
}
function observePM2Configuration(value: unknown) {
 const ticket=pm2ConfigurationObservation.value;if(!ticket)return;
 pm2ConfigurationAbsent.value=pm2ConfigurationAbsentMatches(ticket,value);
 if(pm2ConfigurationReadConfirms(ticket,value)) { pm2ConfigurationObservation.value=undefined;pm2ConfigurationAbsent.value=false;form.value.expected_revision=0;selectedPlanID.value=''; }
}
async function readPM2Projects(offset = 0, resourceID = "") {
 if(busy.value || definition.value?.id!=='pm2-manager' || !installed.value || installedUnknown.value)return;
 const generation=idsAccessGeneration,oldReportUnknown=reportStateUnknown.value;
 busy.value=true;error.value='';
 try {
  if(!Number.isInteger(offset)||offset<0||offset>512)throw Error('PM2 项目分页偏移无效');
  const query = new URLSearchParams({ limit: "32", offset: String(offset) });
  if (resourceID) {
    if (!/^[a-z][a-z0-9-]{2,31}$/.test(resourceID) || offset !== 0) throw Error('PM2 项目标识无效');
    query.set("resource_id", resourceID);
  }
  const result=await props.api('/app-modules/pm2-manager/projects?'+query,'GET');
  if(generation!==idsAccessGeneration||!visible.value||definition.value?.id!=='pm2-manager')return;
  if(!pm2ProjectsReadKnown(result, resourceID))throw Error('PM2 当前只读项目清单身份或完整性无法核对；未当作空清单');
  setReport(result);reportStateUnknown.value=oldReportUnknown;pm2ProjectOffset.value=Number(result.offset);
  pm2AppliedProject.value = resourceID;
  pm2ProjectQuery.value = resourceID;
 }catch(e){if(generation===idsAccessGeneration)error.value=e instanceof Error?e.message:String(e);}
 finally{if(generation===idsAccessGeneration)busy.value=false;}
}
async function cancelUnacceptedPM2Configuration() {
 const ticket=pm2ConfigurationObservation.value;
 if(!ticket||!pm2ConfigurationAbsent.value||busy.value||definition.value?.id!=='pm2-manager')return;
 Object.assign(form.value,{resource_id:ticket.appID,pm2_operation_id:ticket.operationID,expected_sha:'',confirm:'CANCEL PM2 '+ticket.operationID});activeTab.value='configuration';
 await execute('cancel-configuration-request');form.value.confirm='';
}
async function readPM2Configurations() {
 if(busy.value || definition.value?.id!=='pm2-manager')return;
 const generation=idsAccessGeneration;busy.value=true;error.value='';
 try {
  const ticket=pm2ConfigurationObservation.value;
  const query=new URLSearchParams();
  const input={resource_id:ticket?.appID||form.value.resource_id,pm2_operation_id:ticket?.operationID||form.value.pm2_operation_id,limit:form.value.limit,offset:form.value.offset};
  for(const [key,value]of Object.entries(input))if(value!==undefined&&value!==null&&value!=='')query.set(key,String(value));
  const result=await props.api('/app-modules/pm2-manager/configuration?'+query.toString(),'GET');
  if(generation!==idsAccessGeneration||!visible.value)return;
  setReport(result);observePM2Configuration(result);
 }catch(e){if(generation===idsAccessGeneration)error.value=e instanceof Error?e.message:String(e);}
 finally{if(generation===idsAccessGeneration)busy.value=false;}
}
async function reviewPM2Configuration() {
  const ticket=pm2ConfigurationObservation.value;
  if(!ticket || busy.value || definition.value?.id!=='pm2-manager')return;
  Object.assign(form.value,{resource_id:ticket.appID,pm2_operation_id:ticket.operationID,expected_sha:'',confirm:'',offset:0});activeTab.value='configuration';
  await execute('configuration');
}
async function reviewRemoteTicket(ticket:RemoteRequestTicket) {
  if(busy.value || !definition.value || definition.value.id!=="files-sync")return;
  Object.assign(form.value,{remote_request_id:ticket.key,remote_target_id:ticket.target,site_id:ticket.site});
  activeTab.value="remote-jobs";
  await execute("remote-job");
}
async function refreshIDSAfterTask(id: string) {
  if(id!==idsOperationID.value || definition.value?.id!=="network-threat-detection" || !installed.value || !visible.value || !props.access || !canReadPath(props.access,"/app-modules/network-threat-detection/operations"))return;
  // A completed native operation can change the revision/profile. Do not
  // permit a second mutation using the cached old report or invented revision.
  selectedPlanID.value="";form.value.expected_revision=0;
  if(report.value)report.value={...report.value,configuration:null,rule_profile:null};
  if(!busy.value && definition.value.actions.includes("ids-report"))await execute("ids-report");
}
function exportReport() {
  const actual=exportableReport.value;
  if (!actual || actual.token || definition.value?.id==='load-balance') return;
  if (definition.value?.id === "website-statistics-v2" && !statisticsExportAllowed.value) return;
  const diagnosis = definition.value?.id === "site-diagnosis";
  const content = diagnosis ? renderSiteDiagnosisHTML(actual) : JSON.stringify(actual, null, 2);
  const url = URL.createObjectURL(new Blob([content], {
    type: diagnosis ? "text/html;charset=utf-8" : "application/json",
  }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `${definition.value?.id || "application"}-report.${diagnosis ? "html" : "json"}`;
  a.click();
  URL.revokeObjectURL(url);
}
async function uninstall() {
  if (!definition.value || installedUnknown.value || busy.value) return;
  busy.value = true;
  try {
    const out = await props.api<{ job_id: string }>(
      `/software/${definition.value.id}/uninstall`,
      "POST",
      { settings: {} },
    );
    visible.value = false;
    await props.onJob(out.job_id);
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e);
  } finally {
    busy.value = false;
  }
}
async function install() {
  if (!definition.value || installedUnknown.value || installed.value || busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    const jobID = await props.onInstall(definition.value.id);
    visible.value = false;
    await props.onJob(jobID);
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e);
  } finally { busy.value = false; }
}
defineExpose({ show });
</script>
<template>
  <el-dialog
    v-model="visible"
    :title="definition?.name || '应用管理'"
    width="1000px"
    class="app-module-dialog app-management-surface"
    destroy-on-close
  >
    <div v-loading="busy && workspaceReady">
      <p v-if="busy && !workspaceReady" class="app-management-status" role="status">正在读取应用配置和安装状态…</p>
      <div v-if="error" ref="userErrorAnchor" tabindex="-1" class="module-error-anchor"><el-alert :title="error" type="error" :closable="false" /></div>
      <el-alert v-if="definition?.id==='disk-analysis' && diskScanNotice" :title="diskScanNotice" type="warning" :closable="false" />
      <el-alert v-if="definition?.id==='platform-ops' && platformReadNotice" :title="platformReadNotice" type="warning" :closable="false" />
      <el-alert v-if="definition?.id==='user-manager' && userMutationBlocked('update')" type="warning" :closable="false" title="账户操作或后续刷新未完全核对。已暂停重复写入；请在账户列表手动刷新核对，不能将断网或刷新失败当作未执行。" />
      <el-alert v-if="definition?.id==='platform-ops' && platformMutationObservation && platformMutationObservation.state!=='acknowledged'" type="warning" :closable="false" :title="`多主机操作或后续刷新未完全核对，已暂停重复写入。请手动${platformMutationObservation.requiredRead==='token-list'?'只读刷新授权清单（可按标识撤销丢失回执的授权）':'刷新主机健康清单'}；断网不等于未执行。`" />
      <div v-if="definition?.id==='pm2-manager' && pm2ConfigurationObservation">
        <el-alert type="warning" :closable="false" title="本次配置保存尚未完整核对，已暂停重复保存。读取原操作后再决定；断网不表示未执行。" />
        <el-button :disabled="busy" @click="reviewPM2Configuration">只读核对原配置操作</el-button>
        <el-button v-if="pm2ConfigurationAbsent" :disabled="busy" @click="cancelUnacceptedPM2Configuration">取消未接受的原请求</el-button>
        <p v-if="pm2ConfigurationAbsent">当前未发现已接受记录。取消会持久关闭原操作标识，阻止延迟请求执行；不会改动项目配置或启停服务。</p>
      </div>
      <template v-if="definition && workspaceReady">
        <div class="app-management-status module-toolbar">
          <el-tag :type="healthy ? 'success' : 'warning'">{{
            installedUnknown ? "安装状态待核对" : installed
              ? healthy
                ? "已安装 · 依赖正常"
                : "已安装 · 需要核对"
              : "未安装"
          }}</el-tag>
          <code v-if="installedVersion && !installedUnknown">{{installedVersion}}</code>
          <el-select v-if="workspace.length > 1 && !['website-analytics','apache-waf'].includes(definition.id)" :model-value="null" :disabled="busy" filterable
             :filter-method="filterFeatures" @visible-change="filterFeatures('')" no-match-text="没有匹配的功能" aria-label="查找应用功能" placeholder="查找应用功能" @change="(id:string)=>{if(activeTab!==id){activeTab=id;tabChanged(id)}}">
            <el-option v-for="section in featureSections" :key="section.id" :value="section.id" :label="section.label"/>
          </el-select>
        </div>
        <el-alert v-if="installedUnknown" title="安装记录的身份、权限或内容无法核对，不能据此认定未安装；暂停安装、配置和卸载，保留原记录，请先核对。" type="warning" :closable="false" />
        <el-alert
          v-else-if="definition.id === 'load-balance' && versionApp?.version === streamVersion && installedVersion !== streamVersion"
          title="TCP/UDP 安装或升级依赖"
          description="从软件商店安装云栈 Nginx 1.30.6 或 1.31.5（含 stream 模块），完成后再安装或升级负载均衡。并存安装无需切换现有网站入口。"
          type="info"
          :closable="false"
        />
        <el-alert v-else-if="!installed" title="先安装并验证模块依赖，再执行下面的实际操作；此处参数属于当前应用，不使用其他软件的设置模板。" type="info" :closable="false" />
        <el-alert v-if="definition.id==='site-diagnosis' && report?.history_saved===false" type="warning" :closable="false" title="本次诊断已返回，历史存储未确认保存。可导出当前报告，并检查历史容量。" />
        <el-alert v-if="reportStateUnknown && !installedUnknown" title="原报告的身份、权限或内容无法核对；保留原文件，未展示为正常结果或没有报告。请先核对原记录；只读历史查询不会自动修复或覆盖报告。" type="warning" :closable="false" />
        <template v-if="definition.id==='pm2-manager'">
          <el-alert title="更新共享运行库会保留原项目和运行进程。正在运行的项目需逐个明确重启后核对；运行库核对失败时仍可只读查看项目和停止服务。" type="info" :closable="false" />
          <form class="pm2-project-search" role="search" aria-label="查找 PM2 项目"
            @submit.prevent="pm2ProjectQueryValid && readPM2Projects(0, pm2ProjectID)">
            <el-input v-model="pm2ProjectQuery" clearable maxlength="32" placeholder="输入完整项目 ID"
              aria-label="PM2 项目 ID" :disabled="busy || !installed || installedUnknown" />
            <el-button native-type="submit" type="primary" :disabled="busy || !installed || installedUnknown || !pm2ProjectQueryValid">查找项目</el-button>
            <el-button :disabled="busy || !installed || installedUnknown" @click="readPM2Projects()">全部项目</el-button>
            <el-button :disabled="busy || !installed || installedUnknown" @click="readPM2Projects(pm2ProjectOffset, pm2AppliedProject)">刷新项目与服务</el-button>
          </form>
          <p v-if="report?.projects_readonly === true && pm2AppliedProject && report.total === 0" role="status">没有找到项目 {{ pm2AppliedProject }}</p>
          <template v-if="!pm2AppliedProject">
            <el-button :disabled="busy || report?.projects_readonly!==true || pm2ProjectOffset===0" @click="readPM2Projects(Math.max(0,pm2ProjectOffset-32))">上一页项目</el-button>
            <el-button :disabled="busy || report?.projects_readonly!==true || pm2ProjectOffset+32>=report.total" @click="readPM2Projects(pm2ProjectOffset+32)">下一页项目</el-button>
          </template>
          <el-alert v-if="report?.projects_readonly===true" title="下方为当前页项目与服务的只读观察，未写入历史、检查配置事务或重放操作。启动和配置仍须通过原事务检查。" type="info" :closable="false" />
          <el-alert v-if="report?.projects_readonly===true && report?.project_page_complete===false" title="本页部分项目或服务状态无法核对，未知状态未当作已停止；无法读取的项目列在报告中。" type="warning" :closable="false" />
          <el-alert v-if="pm2StopOutcome" :title="typeof pm2StopOutcome.persistence_warning==='string' ? pm2StopOutcome.persistence_warning : '已核对所选原项目停止且开机启动关闭，执行历史与当前报告已保存。'" :type="pm2StopOutcome.persistence_warning ? 'warning' : 'success'" :closable="false" />
          <el-alert v-if="report?.configuration_inventory_complete===false" title="配置事务尚未完整核对，原记录已保留。下方服务状态单独读取；可选择受管项目停止，启动、配置和恢复仍须先核对原事务。" type="warning" :closable="false" />
          <el-alert v-if="typeof report?.persistence_warning==='string'" :title="report.persistence_warning" type="warning" :closable="false" />
        </template>
        <template v-if="definition.id==='task-manager'">
          <el-alert v-if="report?.partial===true" title="进程快照受 2000 条采样边界或 500 条展示上限限制：这是部分结果，不代表全部进程。" type="warning" :closable="false" />
          <el-alert v-if="report?.connections_available===false" title="连接数据暂不可核对，不能解释为没有连接。" type="warning" :closable="false" />
          <el-alert v-if="report?.signal_accepted===true && report?.exit_verified===false" title="SIGTERM 发送已接受，但尚未核对退出；应用可处理信号或被监督器重启。请刷新核对，不自动重发。" type="info" :closable="false" />
        </template>
        <ThreatIDSOperations v-if="definition.id === 'network-threat-detection'" :api="api" :operation-id="idsOperationID" :installed="installed" :access="access" @pending="idsOperationPending=$event" @completed="refreshIDSAfterTask" />
        <el-alert v-if="definition.id==='files-sync' && form.remote_request_id" :title="`当前远端任务标识：${form.remote_request_id}。未知回执或执行中保留原标识，读取持久任务核对；恢复前不要提交新的同步。`" type="info" :closable="false" />
        <el-button v-if="definition.id==='files-sync' && form.remote_request_id" :disabled="busy || !canCreateRemoteTask" @click="createNewRemoteTask">已核对旧任务，准备新的同步（不立即执行）</el-button>
        <div v-if="definition.id==='files-sync' && pendingRemoteRequests.length" class="remote-pending-requests" aria-label="本账户待核对远端任务">
          <p>本账户待核对远端任务：关闭对话框或刷新页面仍保留标识；只保存任务身份，不保存密码、私钥或排除路径。</p>
          <el-button v-for="ticket in pendingRemoteRequests" :key="ticket.key" :disabled="busy" @click="reviewRemoteTicket(ticket)">读取原任务 · {{ticket.target}} · {{ticket.key}}</el-button>
        </div>
        <AnalyticsWorkspace v-if="definition.id === 'website-analytics'" :api="api" :installed="installed" :installed-version="versionStatus?.version_known ? versionStatus.installed_version : undefined" :sites="sites">
          <template #version>
            <el-descriptions :column="1" border>
              <el-descriptions-item label="已安装版本">{{versionStatus?.installed_version || '版本待核对'}}</el-descriptions-item>
              <el-descriptions-item label="仓库版本">{{versionApp?.version || '未加载'}}</el-descriptions-item>
              <el-descriptions-item label="状态">{{versions?.source.stale ? '未能确认最新版本' : versionStatus?.update_available ? '仓库有新版' : '当前目录未发现新版'}}</el-descriptions-item>
            </el-descriptions>
            <p>{{versionStatus?.update_detail || '应用更新保留采集配置、事件和报告。'}}</p>
            <el-button :disabled="busy" @click="checkVersions">检查更新</el-button>
            <el-button v-if="versionStatus?.update_available" :disabled="busy || !versionStatus.update_supported || versions?.source.stale" @click="updateVersion">{{versionStatus.update_supported ? '更新应用' : '需升级面板'}}</el-button>
          </template>
        </AnalyticsWorkspace>
        <WafWorkspace v-else-if="definition.id === 'apache-waf'" :api="api" :actor="geoActor" engine="apache-waf" :on-install="onInstall" />
        <el-tabs v-else v-model="activeTab" class="module-manager-tabs"
          :class="{ 'module-sidebar-tabs': sidebarTabs }"
          :tab-position="sidebarTabs ? 'left' : 'top'"
          @tab-change="tabChanged">
        <el-alert v-if="definition.id==='daily-report'" :title="dailyWorkerNotice.message" :type="dailyWorkerNotice.observed?'info':'warning'" :closable="false" class="daily-worker-status" />
        <div v-if="definition.id==='daily-report'" class="module-outbound-settings">
          <p>日报生成后，可通过邮件或 Webhook 接收摘要；发送结果在推送通道的发送记录中查看。</p>
          <el-button v-if="outboundSettingsAvailable" @click="openOutboundSettings">配置日报推送</el-button>
          <p v-else>请由拥有面板设置权限的管理员配置推送通道。</p>
        </div>
        <el-tab-pane label="概览" name="overview">
        <p v-if="guidance">{{ guidance.description }}</p>
        <ol v-if="guidance" class="module-workflow">
          <li v-for="step in guidance.workflow" :key="step">{{ step }}</li>
        </ol>
        <el-alert
          v-if="guidance?.limitations.length"
          :title="guidance.limitations.join(' ')"
          type="info"
          :closable="false"
          class="module-limits"
        />
        <p>版本、依赖状态来自服务器；功能处理器由签名面板提供。配置、执行报告和升级状态分开管理。</p>
        </el-tab-pane>
        <el-tab-pane v-if="definition.id === 'website-statistics-v2' && statisticsOverviewAvailable" label="流量总览" name="traffic-overview">
          <StatisticsSiteOverview :key="geoActor" :active="visible && activeTab === 'traffic-overview'" :sites="sites"
            :load="signal => api('/sites/traffic', 'GET', undefined, undefined, signal)" @site="openStatisticsSite" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='disk-analysis'" label="全盘分析与后台任务" name="host-disk">
          <HostDiskWorkspace :api="api" :access="access" :active="visible && activeTab==='host-disk'" :installed="installed && !installedUnknown" :installed-version="installedVersion" :installation-id="installedInstance" :can-open-files="canOpenView(access ?? null, 'files')" @open-files="openDiskFiles" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='disk-analysis' && canManageHost && installed && !installedUnknown" label="垃圾清理" name="cleanup">
          <DiskCleanup v-if="visible && activeTab==='cleanup'" :key="geoActor" :api="api" :sites="sites"/>
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='disk-analysis' && canManageHost && installed && !installedUnknown" label="系统垃圾清理" name="system-cleanup">
          <SystemCleanup v-if="visible && activeTab==='system-cleanup'" :key="geoActor" :api="api"/>
        </el-tab-pane>
        <template v-if="definition.id==='load-balance' && canManageHost && installed && !installedUnknown">
          <el-tab-pane v-for="tab in [{id:'business',label:'业务统计'},{id:'stream-stats',label:'TCP/UDP 统计'},{id:'node-alerts',label:'节点告警设置'}]" :key="tab.id" :name="tab.id" :label="tab.label">
            <BalanceMonitor v-if="visible && activeTab===tab.id" :key="geoActor" :api="api" :alerts="tab.id==='node-alerts'" :stream="tab.id==='stream-stats'" @channels="openOutboundSettings"/>
          </el-tab-pane>
        </template>
        <el-tab-pane v-if="definition.id==='load-balance'" label="TCP / UDP 入口" name="stream">
          <LoadBalanceStreamWorkspace :api="api" :actor="geoActor" :access="access" :active="visible && activeTab==='stream'" :installed="installed && !installedUnknown" :installed-version="installedVersion" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id === 'php-code-security' && installed && !installedUnknown" label="告警设置" name="php-alerts">
          <OutboundNotifications v-if="visible && activeTab === 'php-alerts' && outboundSettingsAvailable"
            :api="api" scope-kind="php-security" />
          <p v-else-if="!outboundSettingsAvailable">请由拥有面板设置权限的管理员配置推送通道。</p>
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='php-code-security' && phpProtectionAvailable" label="PHP 运行保护" name="runtime-protection">
          <el-form label-position="top" class="module-fields">
            <el-form-item label="PHP 网站">
              <el-select v-model="phpProtectionSite" filterable placeholder="选择 PHP 网站" aria-label="PHP 运行保护网站">
                <el-option v-for="site in phpProtectionSites" :key="site.id" :value="site.id" :label="`${site.name} · ${site.domain}`" />
              </el-select>
            </el-form-item>
          </el-form>
          <el-button :disabled="!phpProtectionSite" @click="openPHPProtectionSettings">打开网站 PHP 参数</el-button>
          <p>在 PHP 参数中启用本站点独立设置，可限制进程函数和基于远程 URL 的文件操作。</p>
        </el-tab-pane>
        <el-tab-pane v-if="['website-tamper-proof','enterprise-tamper-proof'].includes(definition.id)" label="内核写保护" name="kernel">
          <IntegrityKernelWorkspace :module-id="definition.id" :api="api" :actor="geoActor" :access="access" :active="visible && activeTab==='kernel'" :installed="installed && !installedUnknown" :installed-version="installedVersion" :sites="sites" @baseline="openIntegrityBaseline" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='platform-ops' && installed && !installedUnknown && installedInstance && access?.role==='admin' && access.menu_ids.includes('system-tools')" label="指标告警" name="platform-alerts">
          <PlatformResourceAlerts :key="geoActor" :api="api" :active="visible && activeTab==='platform-alerts'" :installation-id="installedInstance" :load-supported="['1.3.4','1.3.5','1.3.6'].includes(installedVersion)" :swap-supported="['1.3.5','1.3.6'].includes(installedVersion)" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id === 'site-diagnosis' && diagnosisSitesAvailable" label="网站列表" name="diagnosis-sites">
          <SiteDiagnosisSites v-if="visible && activeTab === 'diagnosis-sites'" :key="geoActor" :sites="sites"
            :load="signal => api('/app-modules/site-diagnosis/diagnosis-history', 'GET', undefined, undefined, signal)"
            @diagnose="openSiteDiagnosis" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='site-diagnosis' && installed && !installedUnknown && ['1.3.2','1.3.3'].includes(installedVersion)" label="诊断历史" name="site-diagnosis-history">
          <SiteDiagnosisHistory :key="geoActor" :api="api" :active="visible && activeTab==='site-diagnosis-history'" :sites="sites"
            @diagnose="openHistoricalDiagnosis" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='file-monitor' && fileMonitorCanRestore" label="基线文件恢复" name="file-monitor-restore">
          <FileMonitorRestore :key="geoActor" :api="api" :sites="sites" :selection="fileMonitorRestoreSelection"
            :can-undo="installedVersion==='1.4.6'" :active="visible && activeTab==='file-monitor-restore'" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='file-monitor'" label="实时文件事件" name="kernel-events">
          <div v-if="outboundSettingsAvailable && installed && !installedUnknown" class="module-outbound-settings">
            <p>在通知通道选择“文件监控与防篡改”，接收基线核查发现的文件变化和检查失败通知。</p>
            <el-button @click="openOutboundSettings">配置文件监控告警</el-button>
          </div>
          <FileMonitorKernel :key="geoActor" :api="api" :sites="sites" :active="visible && activeTab==='kernel-events'" :enabled="!installedUnknown" :installed="installed" :snapshots="installed && ['1.4.3','1.4.4','1.4.5','1.4.6'].includes(installedVersion)" />
        </el-tab-pane>
        <el-tab-pane v-if="definition.id === 'files-sync' && installed && !installedUnknown && canManageHost" label="接收端" name="receivers">
          <FilesSyncReceiverManager v-if="visible && activeTab === 'receivers'" :key="geoActor" :api="api" />
        </el-tab-pane>
        <el-tab-pane v-for="section in workspace.filter(item => item.id !== 'php-exceptions' || installed && !installedUnknown && canManageHost)" :key="section.id" :label="section.label" :name="section.id">
        <template v-if="definition.id === 'php-code-security' && section.id === 'php-exceptions'">
          <PHPScanExceptions v-if="visible && activeTab === 'php-exceptions'" :key="geoActor"
            :api="api" :sites="sites" :initial="pendingPHPException" @clear-initial="pendingPHPException = undefined" />
        </template>
        <MobileWebWorkspace v-else-if="definition.id==='mobile-pwa' && section.id==='mobile-web'" :active="visible && activeTab==='mobile-web'" :available="installed && installedVersion==='1.4.0' && !installedUnknown" />
        <PM2ConfigurationArchive v-else-if="definition.id==='pm2-manager' && section.id==='configuration-archives'" :api="api" :actor="geoActor" :access="access" :active="visible && activeTab==='configuration-archives'" :installed="installed && !installedUnknown" :installed-version="installedVersion" :installation-id="installedInstance" />
        <RemoteIndependentBackups v-else-if="definition.id==='files-sync' && section.id==='independent-copy'" :api="api" :actor="geoActor" :access="access" :active="visible && activeTab==='independent-copy'" :installed="installed && !installedUnknown" :installed-version="installedVersion" />
        <DailyReportArchive v-else-if="definition.id === 'daily-report' && section.id === 'archive'"
          :key="'daily-archive/'+geoActor" :api="api" :active="visible && activeTab==='archive'"
          :enabled="installed && !installedUnknown" :date-range-supported="['1.4.3', '1.4.4'].includes(installedVersion)" />
        <DailyReportSchedule v-else-if="definition.id === 'daily-report' && section.id === 'schedule'"
          :key="'daily-schedule/' + geoActor" :api="api" :active="visible && activeTab === 'schedule'"
          :enabled="installed && !installedUnknown && ['1.4.1', '1.4.2', '1.4.3', '1.4.4'].includes(installedVersion)" :heading-supported="installedVersion==='1.4.4'" />
        <FTPTransferHistory v-else-if="definition.id === 'pure-ftpd' && section.id === 'transfers'"
          :key="'ftp-transfers/' + geoActor" :api="api" :sites="sites" :active="visible && activeTab === 'transfers'"
          :enabled="ftpTransferHistoryAvailable && installed && !installedUnknown" :can-read-logins="canReadFTPLogins" />
        <TaskHostInventory v-else-if="definition.id === 'task-manager' && section.id.startsWith('inventory-')"
          :key="section.id + '/' + geoActor" :api="api" :view="section.id.slice('inventory-'.length)"
          :active="visible && activeTab === section.id"
          :sysv-startup="['1.3.1', '1.3.2'].includes(installedVersion)"
          :ssh-sources="installedVersion === '1.3.2'" :can-read-service-detail="canManageHost"
          :enabled="installed && !installedUnknown && ['1.3.0', '1.3.1', '1.3.2'].includes(installedVersion) && (access === undefined || canOpenAppModule(access, 'task-manager'))" />
        <template v-else>
        <div v-if="definition.id==='load-balance' && section.id==='entries'" class="balance-toolbar">
          <el-button type="primary" :disabled="busy || !installed || installedUnknown" @click="newEntry">添加 HTTP 入口</el-button>
          <span>编辑入口可调整权重、备用节点及健康检查。保存后生效。</span>
        </div>
        <details v-if="definition.id==='load-balance' && ['entries','entry'].includes(section.id)"><summary>配置说明</summary>{{ section.help }}</details>
        <el-alert v-else :title="section.help" type="info" :closable="false" />
        <PlatformMaintenance v-if="definition.id==='platform-ops' && section.id==='maintenance' && activeTab==='maintenance'" :api="api" :access="access" :installed="installed && ['1.3.0','1.3.1','1.3.2','1.3.4','1.3.5','1.3.6'].includes(installedVersion) && !!installedInstance" :fleet-enabled="installed && ['1.3.1','1.3.2','1.3.4','1.3.5','1.3.6'].includes(installedVersion) && !!installedInstance" :installation-id="installedInstance" />
        <div v-if="definition.id==='files-sync' && section.id==='remote-target' && activeTab==='remote-target'">
          <input ref="receiverPairingInput" type="file" accept=".json,application/json" hidden @change="loadReceiverPairing" />
          <el-button :disabled="busy" @click="receiverPairingInput?.click()">导入接收端连接资料</el-button>
        </div>
        <el-button v-if="definition.id==='files-sync' && section.id==='remote-plans'" :disabled="busy || !form.remote_target_id" @click="verifyRemotePlanConnection">只读核对所选连接当前修订号（不启用计划）</el-button>
        <el-button v-if="definition.id==='files-sync' && section.id==='remote-backups'" :disabled="busy || !/^[0-9a-f]{32}$/.test(form.resource_id || '')" @click="reviewSelectedRemoteBackup">核对所选备份完整摘要（不归档）</el-button>
        <IDSInterfaces v-if="section.id==='ids-service' && activeTab==='ids-service' && installed && access?.role==='admin'" :api="api" :disabled="busy || idsOperationPending" @select="name=>form.network_interface=name" />
        <ThreatIDSRuleFeeds v-if="section.id==='ids-rules' && activeTab==='ids-rules'" :api="api" :installed="installed" :access="access" :on-job="onJob" :revision="expectedRevision" :native-pending="idsOperationPending || busy" :active-profile="report?.rule_profile" :on-select="choice=>execute('ids-rules',choice)" />
        <el-alert v-if="definition.id === 'pure-ftpd' && ['account-limits','quota'].includes(section.id) && report?.account_limits_ready === false" type="warning" :closable="false" title="当前 FTP 尚未更新到受管独立运行时。请先在版本与更新中更新应用；不会静默替换系统 FTP。" />
        <template v-if="definition.id === 'pure-ftpd' && section.id === 'listener' && ftpCertificatesUnavailable">
          <el-alert type="warning" :closable="false" title="证书列表暂时无法读取，监听配置已暂停保存。" />
          <el-button v-if="access === undefined || canReadPath(access, '/certificates')" :disabled="busy"
            @click="retryFTPCertificates">重新读取证书列表</el-button>
        </template>
        <el-form label-position="top" class="module-fields">
          <el-form-item
            v-for="field in sectionFields(section)"
            :key="field.key"
            :class="{'balance-wide': definition.id==='load-balance' && ['nodes','backend_tls','health_check'].includes(field.key)}"
            :label="fieldLabel(field,section)"
          >
            <el-input
              v-if="field.kind === 'identity'"
              :model-value="field.key === 'expected_revision' ? expectedRevision : definition.id === 'platform-ops' && field.key === 'expected_sha' ? platformHostSnapshotSHA(form,selectedPlanID) : form[field.key]"
              readonly
            />
            <el-select
              v-else-if="field.kind === 'site'"
              :teleported="false"
              :persistent="false"
              :fit-input-width="true"
              v-model="form[field.key]"
              placeholder="选择网站"
              clearable
              filterable
              ><el-option
                v-for="site in sites"
                :key="site.id"
                :value="site.id"
                :label="`${site.name} · ${site.domain}`"
            /></el-select>
            <template v-else-if="field.kind === 'site-scope'">
              <el-select :model-value="selectedAccountSites" :disabled="form.role === 'admin'"
                multiple filterable clearable :teleported="false" :persistent="false" collapse-tags
                aria-label="授权网站" placeholder="选择授权网站" @update:model-value="form.site_ids = $event">
                <el-option v-for="site in accountSiteChoices" :key="site.id" :value="site.id" :label="site.label" />
              </el-select>
              <small v-if="form.role === 'admin'">管理员根据菜单授权访问网站。</small>
            </template>
            <el-select v-else-if="field.kind === 'site-batch'" v-model="form.site_ids"
              :teleported="false" :persistent="false" multiple :multiple-limit="4" filterable clearable
              placeholder="选择需要诊断的网站">
              <el-option v-for="site in sites" :key="site.id" :value="site.id" :label="`${site.name} · ${site.domain}`" />
            </el-select>
            <el-select
              v-else-if="field.key === 'site_ids'"
              v-model="form.site_ids"
              multiple
              filterable
              placeholder="选择授权网站"
              ><el-option
                v-for="site in sites"
                :key="site.id"
                :value="site.id"
                :label="`${site.name} · ${site.domain}`"
            /></el-select>
            <el-select
              v-else-if="field.key === 'excludes'"
              v-model="form.excludes"
              multiple
              filterable
              allow-create
              default-first-option
              :placeholder="definition.id === 'enterprise-tamper-proof' ? '输入相对目录或文件路径并回车' : '输入排除目录并回车'"
            />
            <el-input v-else-if="field.kind === 'suffixes'" v-model="form[field.key]"
              aria-label="按扩展名排除现有文件" maxlength="288" placeholder="如 .log, .tmp，用逗号分隔" />
            <div v-else-if="field.kind === 'remote-sync'" class="http-health-editor">
              <label>固定 IP<el-input v-model="form.remote_target.address" placeholder="服务器 IPv4 / IPv6，不接受域名" /></label>
              <label>SFTP 端口<el-input-number v-model="form.remote_target.port" :min="1" :max="65535" /></label>
              <label>受限非 root 账户<el-input v-model="form.remote_target.username" maxlength="32" /></label>
              <label>SSH 主机公钥（请先在服务器控制台核对）<el-input v-model="form.remote_target.host_key" type="textarea" :rows="3" maxlength="2048" placeholder="ssh-ed25519 AAAA…" /></label>
              <label>目标目录（绝对路径）<el-input v-model="form.remote_target.root" maxlength="512" placeholder="/srv/sites/example/public" /></label>
              <label>私有备份目录（独立于目标目录，权限 0700）<el-input v-model="form.remote_target.backup_root" maxlength="512" placeholder="/srv/private/yunzhan-sync" /></label>
            </div>
            <div v-else-if="field.kind === 'secret-text'">
              <el-input v-model="form[field.key]" type="textarea" :rows="5" maxlength="32768" autocomplete="off" spellcheck="false" placeholder="仅本次写入；提交、关闭或选择记录后清除，不回显、不保存到浏览器存储" />
            </div>
            <div v-else-if="field.kind === 'menus'">
              <el-select v-model="form.menu_ids" multiple placeholder="空列表表示仅保留自身账户安全">
                <el-option v-for="menu in menuCatalog" :key="menu.id" :label="menu.label" :value="menu.id" :disabled="menu.admin_only && form.role !== 'admin' || access !== undefined && !access?.menu_ids.includes(menu.id)" />
              </el-select>
              <el-button link type="primary" @click="roleDefaultMenus">使用角色默认菜单</el-button>
              <small>菜单是原角色权限的上限，不会扩大网站范围。修改后撤销旧会话；至少保留一个完整权限管理员。</small>
            </div>
            <div v-else-if="field.kind === 'backend-tls'" class="http-health-editor">
              <el-switch :model-value="Boolean(form.backend_tls)" aria-label="启用 HTTPS 后端转发" @update:model-value="toggleBackendTLS" />
              <template v-if="form.backend_tls">
                <label>后端证书名称 / SNI / Host<el-input v-model="form.backend_tls.server_name" aria-label="HTTPS 后端证书名称" maxlength="253" placeholder="backend.example.com" /></label>
                <label>入口专用公共 CA PEM（必填）<el-input v-model="form.backend_tls.ca_pem" type="textarea" :rows="5" maxlength="16384" aria-label="HTTPS 后端公共 CA PEM" placeholder="最多 4 个公共 CA 证书；不接受私钥或路径" /></label>
                <small>真实业务请求使用节点的固定 IP 与转发端口，通过 TLS 1.2/1.3 并验证证书名称、链和有效期。CA 仅作用于本入口，不修改系统信任；失败不会退回明文 HTTP。默认关闭，保存后生效。配置、清单与 CA 三文件事务可恢复；健康检查为独立策略，不自动摘除节点。</small>
              </template>
            </div>
            <div v-else-if="field.kind === 'http-health'" class="http-health-editor">
              <div class="http-health-toggle"><span>持续 HTTP 应用检查</span><el-switch :model-value="Boolean(form.health_check)" aria-label="启用持续 HTTP 应用检查" @update:model-value="toggleHTTPHealth" /></div>
              <template v-if="form.health_check">
                <div class="http-health-toggle"><span>故障节点自动摘除与恢复</span><el-switch :model-value="form.health_check.auto_traffic===true" aria-label="启用故障节点自动摘除与恢复" @update:model-value="setHTTPAutomaticTraffic" /></div>
                <details><summary>健康告警与推送范围</summary>
                <small>健康变化推送需要负载均衡 1.8.3，并在面板推送设置明确选择“负载均衡健康变化与事件缺口”；不自动订阅旧通道。首次读取或配置修订建立基线，不补发旧记录；健康告警与实际流量变更仍须分别核对。</small>
                <small>1.8.5 另行选择“负载均衡告警来源可用性”，不扩大旧健康或切流范围。来源重新可核对不代表业务恢复；通知页发送记录显示重新生成的脱敏事件摘要，原摘要损坏时保留证据并提示核对。</small>
                <small>1.8.4 可另行选择“负载均衡切流事务与后台调度”：区分已提交、恢复旧配置与未完成交接。旧健康范围不会自动扩大；调度消息是当前采样，不是完整错误历史，不能当作所有节点或业务恢复。</small>
                </details>
                <small>检查默认只观测。保存自动分流需要核对安装记录和入口域名确认短语。1.9.0 还会核对原签名安装回执。达到失败阈值摘除，达到恢复阈值重新加入。初始未知节点可转发，全部失败时全部摘除，不自动放行失败节点；旧长请求不中断。修改策略保留仍在清单中的既有摘除节点，重新达到恢复阈值才加入。</small>
                <label>检查协议<el-select :model-value="form.health_check.scheme || 'http'" aria-label="应用检查协议" @update:model-value="setHTTPHealthScheme">
                  <el-option value="http" label="HTTP" /><el-option value="https" label="HTTPS（验证证书）" />
                </el-select></label>
                <label>独立就绪端口（HTTP 的 0 沿用转发端口）<el-input-number :model-value="form.health_check.check_port || 0" @update:model-value="setHTTPHealthPort" aria-label="应用检查独立端口" :min="form.health_check.scheme==='https' ? 1 : 0" :max="65535" :precision="0" /></label>
                <label v-if="form.health_check.scheme==='https'">入口专用 CA（可选）<el-input v-model="form.health_check.ca_pem" type="textarea" :rows="4" maxlength="16384" aria-label="HTTPS 检查公共 CA PEM" placeholder="仅公共 CA PEM，留空使用系统信任库；不接受私钥" /></label>
                <label>相对请求路径<el-input v-model="form.health_check.path" aria-label="HTTP 检查相对路径" maxlength="512" placeholder="/health" /></label>
                <label>检查间隔（秒）<el-input-number v-model="form.health_check.interval" aria-label="HTTP 检查间隔秒" :min="30" :max="3600" :precision="0" /></label>
                <label>请求超时（毫秒）<el-input-number v-model="form.health_check.timeout_ms" aria-label="HTTP 检查超时毫秒" :min="500" :max="5000" :precision="0" /></label>
                <label>预期 HTTP 状态<el-input-number v-model="form.health_check.expected_status" aria-label="HTTP 检查预期状态码" :min="200" :max="299" :precision="0" /></label>
                <label>响应包含的内容<el-input v-model="form.health_check.body_contains" aria-label="HTTP 检查内容包含" maxlength="256" placeholder="可留空，最多 256 字节" /></label>
                <label>连续失败次数<el-input-number v-model="form.health_check.failures" aria-label="连续失败阈值" :min="1" :max="10" :precision="0" /></label>
                <label>连续恢复次数<el-input-number v-model="form.health_check.successes" aria-label="连续恢复阈值" :min="1" :max="10" :precision="0" /></label>
                <small>检查与业务转发分别配置。HTTP 转发的 HTTPS 检查须用独立就绪端口；HTTPS 后端可在同一端口检查。检查仍验证入口域名（可与后端名称不同）、证书链和有效期，最低 TLS 1.2；检查 CA 独立于后端 CA。默认只观测；只有明确开启自动流量并通过精确确认后才修改流量。</small>
              </template>
            </div>
            <div v-else-if="field.key === 'nodes'" class="node-editor">
              <div v-if="definition.id==='load-balance'" class="balance-toolbar">
                <strong>节点 {{form.nodes.length}} / 16</strong>
                <span>主节点 {{ form.nodes.filter((n: {backup:boolean})=>!n.backup).length }} · 权重 1–100</span>
                <el-popover trigger="click" width="min(390px, 86vw)" :hide-after="0" title="批量添加节点">
                  <template #reference><el-button size="small">批量添加</el-button></template>
                  <p>每行填写 IP:端口、权重、主或备。省略后两项时按主节点、权重 1 处理。</p>
                  <el-input v-model="batchText" type="textarea" :rows="5" maxlength="1600" aria-label="批量节点" placeholder="192.0.2.1:8080 2 主" />
                  <p role="alert" v-if="batchError">{{batchError}}</p>
                  <el-button type="primary" :disabled="!batchText.trim()" @click="addBatch">加入列表</el-button>
                </el-popover>
              </div>
              <el-alert v-if="definition.id==='load-balance' && nodeIssue(form.nodes,form.sticky)" type="warning" :closable="false" :title="nodeIssue(form.nodes,form.sticky)" />
              <div
                v-for="(node, index) in form.nodes"
                :key="index"
                class="node-line"
              >
                <el-input
                  v-model="node.address"
                  placeholder="IP:端口"
                  :aria-label="`上游节点 ${Number(index) + 1} 地址`"
                /><el-input-number
                  v-model="node.weight"
                  :min="1"
                  :max="100"
                  :aria-label="`上游节点 ${Number(index) + 1} 权重`"
                /><el-checkbox v-model="node.backup">备用</el-checkbox
                ><el-button
                  size="small"
                  type="danger"
                  :disabled="form.nodes.length === 1"
                  @click="form.nodes.splice(Number(index), 1)"
                  >移除节点</el-button
                >
              </div>
              <el-button
                size="small"
                :disabled="form.nodes.length >= 16"
                @click="
                  form.nodes.push({ address: '', weight: 1, backup: false })
                "
                >添加上游节点</el-button
              >
            </div>
            <div v-else-if="field.kind === 'secret-json'">
              <el-input v-model="form[field.key]" type="textarea" :rows="4" autocomplete="off" spellcheck="false" placeholder='{"API_KEY":"新值","OLD_KEY":null}' />
              <small>仅写入，不回显。留空保留；null 删除；空字符串设为空值。密文保存，运行器保留 HOST/PORT/PATH/加载器配置。程序自身的日志可能包含敏感信息。</small>
            </div>
            <el-select v-else-if="field.kind === 'certificate'" :disabled="ftpCertificatesUnavailable" v-model="form[field.key]" clearable filterable placeholder="本地默认证书仅供回环连接">
              <el-option v-for="certificate in certificates" :key="certificate.id" :value="certificate.id" :label="`${certificate.name} · ${certificate.domains.join(', ')} · ${certificate.trusted ? '系统已信任' : '未信任'} · ${certificate.status}`" />
            </el-select>
            <el-date-picker
              v-else-if="field.kind === 'datetime'"
              v-model="form[field.key]"
              type="datetime"
              clearable
              placeholder="不限制时间"
            />
            <div v-else-if="field.key === 'allow_install_scripts'">
              <el-switch v-model="form.allow_install_scripts" />
              <el-alert v-if="form.allow_install_scripts" type="warning" :closable="false" title="将执行此应用及其依赖的第三方安装/构建脚本，权限限于网站用户；只有信任源码时才开启。不会传入应用环境变量或使用 root。" />
            </div>
            <div v-else-if="field.key === 'monitor_event_mask'">
              <template v-if="expectedRevision && Number.isInteger(form.monitor_event_mask)">
                <el-checkbox v-for="item in monitorEvents" :key="item.bit"
                  :model-value="!!(form.monitor_event_mask & item.bit)"
                  :disabled="busy || form.monitor_event_mask === item.bit"
                  @change="form.monitor_event_mask ^= item.bit">{{ item.label }}</el-checkbox>
                <div>仅控制此网站的新事件记录，基线核查仍覆盖全部变化。</div>
              </template>
              <span v-else>请先在监控策略中选择网站</span>
            </div>
            <el-switch
              v-else-if="field.kind === 'boolean'"
              v-model="form[field.key]"
            />
            <!-- Use the model directly: the composite number widget can keep
                 an old display after a typed value is accepted on blur. -->
            <input
              v-else-if="definition.id === 'files-sync' && section.id === 'remote-plans' && field.key === 'interval'"
              v-model.number="form.interval"
              class="remote-plan-interval"
              type="number"
              inputmode="numeric"
              min="60"
              max="86400"
              step="1"
              :aria-label="fieldLabel(field, section)"
              :disabled="busy"
            />
            <input
              v-else-if="definition.id === 'files-sync' && section.id === 'remote-backups' && ['limit', 'offset'].includes(field.key)"
              v-model.number="form[field.key]"
              class="remote-plan-interval"
              type="number"
              inputmode="numeric"
              :min="field.key === 'limit' ? 1 : 0"
              :max="field.key === 'limit' ? 32 : 512"
              step="1"
              :aria-label="fieldLabel(field, section)"
              :disabled="busy"
            />
            <input
              v-else-if="definition.id === 'files-sync' && section.id === 'remote-backup-store' && ['limit', 'offset'].includes(field.key)"
              v-model.number="form[field.key]"
              class="remote-plan-interval"
              type="number"
              inputmode="numeric"
              :min="field.key === 'limit' ? 1 : 0"
              :max="field.key === 'limit' ? 32 : 512"
              step="1"
              :disabled="busy"
              :aria-label="fieldLabel(field, section)"
            />
            <el-input-number
              v-else-if="field.kind === 'number' || field.kind === 'decimal'"
              v-model="form[field.key]"
              :min="0"
              :max="
                field.key === 'start_time'
                  ? Number.MAX_SAFE_INTEGER
                    : field.key === 'pid'
                      ? 4194304
					: ['quota_mb','upload_kb','download_kb'].includes(field.key) ? 1048576
					: field.key === 'quota_files' ? 1000000
					: field.key === 'max_sessions' ? 20
                    : field.key === 'status_code'
                      ? 599
                      : field.key === 'min_seconds'
                        ? 3600
                        : field.key === 'interval'
                          ? 86400
                          : 65535
              "
              :precision="field.kind === 'decimal' ? 2 : 0"
            />
            <el-select v-else-if="field.key === 'role'" v-model="form.role"
              ><el-option value="viewer" label="viewer · 只读" /><el-option
                value="operator"
                label="operator · 指定网站操作" /><el-option
                value="admin"
                label="admin · 管理员"
            /></el-select>
            <el-select v-else-if="field.kind === 'diagnosis-symptom'" v-model="form.diagnosis_symptom" clearable placeholder="未确定，检查所有项目">
              <el-option value="timeout" label="连接超时或域名无法访问" />
              <el-option value="https" label="HTTPS 或证书错误" />
              <el-option value="permission" label="403 权限错误" />
              <el-option value="not-found" label="404 页面不存在" />
              <el-option value="server-error" label="500、502、503 或 504" />
              <el-option value="slow" label="网站响应慢" />
            </el-select>
            <el-select v-else-if="field.kind === 'http-method'" v-model="form.http_method" clearable placeholder="全部方法">
              <el-option v-for="method in ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE']" :key="method" :label="method" :value="method" />
            </el-select>
            <el-select v-else-if="field.kind === 'severity'" v-model="form.severity"><el-option value="" label="全部风险" /><el-option value="high" label="高风险" /><el-option value="warning" label="警告" /></el-select>
            <el-input
              v-else
              v-model="form[field.key]"
              :type="
                field.kind === 'password'
                  ? 'password'
                  : field.kind === 'json'
                    ? 'textarea'
                    : 'text'
              "
              :show-password="field.kind === 'password'"
              :rows="field.kind === 'json' ? 4 : 1"
              autocomplete="off"
            />
          </el-form-item>
        </el-form>
        <div class="module-actions">
          <template v-if="definition.id === 'task-manager' && section.id === 'processes'">
            <el-select v-model="taskInterval" aria-label="进程刷新间隔" style="width: 146px" :disabled="!taskView || !!error">
              <el-option label="手动刷新" :value="0" />
              <el-option v-for="seconds in [5, 10, 30, 60]" :key="seconds" :value="seconds" :label="`每 ${seconds} 秒刷新`" />
            </el-select>
          </template>
          <el-button v-if="definition.id === 'pure-ftpd' && section.id === 'ftp' && workspace.some(item => item.id === 'account')"
            :disabled="!installed || busy" type="primary" @click="newFTPAccount">添加 FTP 账户</el-button>
          <el-button v-if="definition.id === 'user-manager' && section.id === 'users'"
            :disabled="!installed || busy || userMutationBlocked('create')"
            @click="newManagedAccount">新建账户</el-button>
          <el-button
            v-for="action in section.actions.filter(action=>action!=='ids-rules' && (action!=='preview-plan' || installedVersion==='2.0.3'))"
            :key="action"
            :disabled="
              (definition.id==='load-balance' && action==='save' && !!nodeIssue(form.nodes,form.sticky)) ||
              !installed || busy || !canExecutePHP(action) || (definition.id === 'files-sync' && ['run-plan', 'preview-plan'].includes(action) && !expectedRevision) || (definition.id === 'files-sync' && action === 'run-plan' && installedVersion === '2.0.3' && (!localSyncDirection || localSyncConfirmationOpen)) || (definition.id === 'file-monitor' && reportStateUnknown && ['pause', 'resume'].includes(action)) || (definition.id === 'user-manager' && userMutationBlocked(action)) || (definition.id==='platform-ops' && platformMutationNeedsRead(platformMutationObservation,action)) || (definition.id === 'network-threat-detection' && idsOperationPending && idsBackgroundActions.includes(action)) || (action === 'terminate' && !form.pid) || (definition.id === 'pure-ftpd' && ['account-limits','recount-quota'].includes(action) && report?.account_limits_ready === false)
            "
            :type="
              [
                'delete',
                'terminate',
                'remove',
                'remove-plan',
                'unmount',
              ].includes(action)
                ? 'danger'
                : 'primary'
            "
            @click="action === 'preview-plan' ? previewSavedSyncPlan() : action === 'run-plan' && definition.id === 'files-sync' && installedVersion === '2.0.3' ? confirmLocalPlanRun() : execute(action)"
            >{{ moduleActionLabel(action) }}</el-button
          >
        </div>
        <section v-if="definition.id==='files-sync' && section.id==='plans' && localPlanPreview" class="workflow-result" aria-label="同步计划预览">
          <h3>同步计划预览</h3>
          <dl v-if="localSyncDirection" class="module-sync-direction">
            <dt>来源网站</dt><dd>{{ localSyncDirection.source }}</dd>
            <dt>目标网站</dt><dd>{{ localSyncDirection.target }}</dd>
          </dl>
          <el-alert v-else title="服务器未返回完整的同步方向。请刷新并重新预览计划。" type="warning" :closable="false" />

          <AppModuleReport id="files-sync" :report="localPlanPreview" />
        </section>
        <section v-if="sectionReport(section.id) !== undefined" class="workflow-result" aria-label="实际执行结果">
          <h3>服务器返回的实际结果</h3>
          <el-alert v-if="report && !reportStateUnknown && reportProvenanceNotice && !(definition.id === 'file-monitor' && section.id === 'policies')" :title="reportProvenanceNotice" type="info" :closable="false" role="status" />
          <template v-if="definition.id === 'website-statistics-v2'">
            <el-alert v-if="statisticsDraftChanged" type="warning" :closable="false" title="筛选条件已修改，尚未刷新：下方仍是已返回查询范围的报告，不是当前表单的结果。" />
            <AnalyticsQueryContext :report="report" />
            <el-button v-if="statisticsLogSite" @click="emit('siteLogs', statisticsLogSite)">查看该网站原始日志</el-button>
            <div v-if="statisticsSamples?.access || statisticsSamples?.errors || statisticsSamples?.slow" class="module-actions" aria-label="导出请求明细">
              <el-button v-if="statisticsSamples.access" :disabled="!statisticsExportAllowed" @click="exportStatisticsSample('access')">导出访问请求 CSV</el-button>
              <el-button v-if="statisticsSamples.errors" :disabled="!statisticsExportAllowed" @click="exportStatisticsSample('errors')">导出错误请求 CSV</el-button>
              <el-button v-if="statisticsSamples.slow" :disabled="!statisticsExportAllowed" @click="exportStatisticsSample('slow')">导出慢请求 CSV</el-button>
              <small>每类最多导出当前报告中最近 100 条。</small>
            </div>
          </template>
          <section v-if="section.id === 'ids-events' && idsCurrentPage" class="module-actions" aria-label="告警查询范围">
            <small>{{ idsCurrentPage.start || '保留历史起点' }} 至 {{ idsCurrentPage.end || '本次读取' }}
              · {{ idsCurrentPage.search || '所有检测指标' }}
              · {{ idsCurrentPage.severity ? '等级 ' + idsCurrentPage.severity : '所有等级' }}</small>
            <template v-if="idsFiltersChanged || reportStateUnknown">
              <span role="status">此处仍显示上次查询。请刷新告警后翻页。</span>
            </template>
            <template v-else>
              <el-button :disabled="busy || idsCurrentPage.offset === 0" @click="idsAlertOffset(-1)">上一页</el-button>
              <span role="status">起点 {{ idsCurrentPage.offset }} · 本页 {{ idsCurrentPage.count }} 条</span>
              <el-button :disabled="busy || !idsCurrentPage.hasMore || idsCurrentPage.offset + idsCurrentPage.limit > 20000" @click="idsAlertOffset(1)">下一页</el-button>
              <el-button v-if="idsEventExport" @click="exportIDSAlerts">{{ idsEventExport.partial ? "导出本页 CSV（结果不完整）" : "导出本页 CSV" }}</el-button>
            </template>
          </section>
          <el-alert v-if="definition.id==='load-balance' && section.id==='transactions' && !loadBalanceTransactionQueryMatches(report,form)" type="warning" :closable="false" title="分页参数已修改，尚未刷新：下方仍是已返回分页范围的库存，不是当前表单的结果。" />
          <RemoteSyncPreview v-if="section.id === 'remote-transfer' && syncPreview" :preview="syncPreview" :stale="syncPreviewStale || reportStateUnknown" />
          <UserAccessOverview v-else-if="definition.id === 'user-manager' && section.id === 'users'"
            :report="sectionReport(section.id)" :sites="sites" :busy="busy"
            :can-set-limits="canSetLimits" @limits="openAccountSiteLimits"
            :audit-api="visible && activeTab === 'users' && canReadPath(access || null, '/audit') ? api : undefined"
            @select="selected" />
          <template v-else-if="definition.id === 'file-monitor' && section.id === 'policies' && fileMonitorPolicyPage">
            <AppModuleReport :id="definition.id" :report="sectionReport(section.id)!" :sites="sites"
              :policy-controls="installed && !installedUnknown && !busy && !fileMonitorPolicyStateUnknown"
              @select="selected" @change-policy="changeFileMonitorPolicy" />
            <nav class="module-actions" aria-label="监控策略分页">
              <el-button :disabled="busy || fileMonitorPolicyPage.offset === 0"
                @click="refreshFileMonitorPolicies(Math.max(0, fileMonitorPolicyPage.offset - fileMonitorPolicyPage.limit))">上一页</el-button>
              <span role="status">共 {{ fileMonitorPolicyPage.total }} 条<span v-if="fileMonitorPolicyPage.total">
                ，当前 {{ fileMonitorPolicyPage.offset + 1 }}–{{ fileMonitorPolicyPage.offset + fileMonitorPolicyPage.policies.length }} 条</span></span>
              <el-button :disabled="busy || fileMonitorPolicyPage.offset + fileMonitorPolicyPage.policies.length >= fileMonitorPolicyPage.total"
                @click="refreshFileMonitorPolicies(fileMonitorPolicyPage.offset + fileMonitorPolicyPage.limit)">下一页</el-button>
            </nav>
          </template>
          <AppModuleReport v-else :id="definition.id" :report="sectionReport(section.id)!" :sites="sites" :busy="busy"
            :php-exception-controls="canManageHost && installed && !installedUnknown"
            @select="selected" @php-exception="openPHPException" />
        </section>
        <p v-else-if="definition.id==='load-balance'" class="module-report-empty" role="status">此页面尚无对应操作的报告。请执行本页查询或操作；其他页面的缓存结果不会当作本页回执。</p>
        <el-alert v-if="definition.id==='nfs-manager' && nfsSectionReadError" :title="nfsSectionReadError" type="error" :closable="false" role="status" />
        <p v-if="definition.id==='nfs-manager' && sectionReport(section.id)===undefined" class="module-report-empty" role="status">{{ busy ? '正在读取当前 NFS 页面对应的状态…' : '当前页面暂无已核对的报告，请使用本页刷新按钮读取。' }}</p>
        </template>
        </el-tab-pane>
        <el-tab-pane label="报告与日志" name="reports">
          <AnalyticsQueryContext v-if="definition.id === 'website-statistics-v2' && report !== undefined" :report="report" />
        <section aria-label="执行报告">
          <h3>实际执行结果</h3>
          <el-alert v-if="report && !reportStateUnknown && reportProvenanceNotice" :title="reportProvenanceNotice" type="info" :closable="false" role="status" />
          <p v-if="reportStateUnknown">原报告待核对，未据此认定执行成功、失败或没有执行。</p>
          <p v-else-if="report === undefined">
            选择参数并执行操作，报告将显示在这里。
          </p>
          <AppModuleReport
            v-else
            :id="definition.id"
            :report="report"
            @select="selected"
          />
        </section>
        </el-tab-pane>
        <el-tab-pane v-if="definition.id==='website-statistics-v2'" label="IP 地域数据" name="geodata">
          <StatisticsGeoWorkspace v-if="activeTab==='geodata'" :key="geoActor" :actor="geoActor" :api="api" :on-job="onJob" />
        </el-tab-pane>
        <el-tab-pane label="执行历史" name="history">
          <p>只读查询真实执行摘要；不自动迁移、修复或修剪原历史，不保存输入密码、访问令牌或完整请求正文。</p>
          <el-form inline label-position="top">
            <el-form-item label="关键词"><el-input v-model="historyFilter.search" maxlength="128" clearable /></el-form-item>
            <el-form-item label="开始时间"><el-date-picker v-model="historyFilter.from_time" type="datetime" clearable /></el-form-item>
            <el-form-item label="结束时间"><el-date-picker v-model="historyFilter.to_time" type="datetime" clearable /></el-form-item>
            <el-form-item v-if="scopedHistory" label="网站"><el-select v-model="historyFilter.site_id" clearable filterable placeholder="所有网站"><el-option v-for="site in sites" :key="site.id" :value="site.id" :label="`${site.name} · ${site.domain}`" /></el-select></el-form-item>
            <el-form-item v-if="scopedHistory" label="计划／资源标识"><el-input v-model="historyFilter.resource_id" maxlength="64" clearable /></el-form-item>
          </el-form>
          <el-button :disabled="busy" @click="refreshHistory(true)">查询历史</el-button>
          <el-button :disabled="busy || historyOffset === 0" @click="historyPage(-1)">上一页</el-button>
          <el-button :disabled="busy || !history || historyOffset + historyLimit >= Number(history.total || 0)" @click="historyPage(1)">下一页</el-button>
          <span v-if="history">{{history.total}} 条匹配记录 · 第 {{Math.floor(historyOffset / historyLimit) + 1}} 页</span>
          <FileMonitorHistory v-if="history && definition.id==='file-monitor'" :key="geoActor" :history="history" :api="api" :sites="sites" :can-restore="fileMonitorCanRestore" :active="visible && activeTab==='history'" @restore="openFileMonitorRestore" />
          <AppModuleReport v-else-if="history" :id="definition.id" :report="history" />
          <el-empty v-else :description="busy ? '正在读取执行历史' : '请查询当前筛选条件'" />
        </el-tab-pane>
        <template v-if="definition.id==='network-threat-detection' && installed && access?.role==='admin'">
          <el-tab-pane v-for="tab in [{id:'allow',name:'白名单'},{id:'intel',name:'本地威胁指标'},{id:'rules',name:'威胁情报'},{id:'sync',name:'云控同步'}]" :key="tab.id" :name="'ids-'+tab.id+'-list'" :label="tab.name" lazy>
            <IDSIndicators v-if="activeTab==='ids-'+tab.id+'-list'" :api="api" :mode="tab.id"/>
          </el-tab-pane>
        </template>
        <el-tab-pane v-if="definition.id === 'network-threat-detection' && !workspace.some(section=>section.id==='ids-rules')" label="规则数据" name="rule-feeds" lazy>
          <ThreatIDSRuleFeeds :api="api" :installed="installed" :access="access" :on-job="onJob" :revision="expectedRevision" :native-pending="idsOperationPending || busy" :active-profile="report?.rule_profile" :on-select="definition.actions.includes('ids-rules') ? choice=>execute('ids-rules',choice) : undefined" />
        </el-tab-pane>
        <el-tab-pane label="版本与更新" name="version">
          <el-descriptions :column="1" border>
            <el-descriptions-item label="已安装应用版本">{{ versionStatus?.installed_version || '版本待核对' }}</el-descriptions-item>
            <el-descriptions-item label="签名仓库版本">{{ versionApp?.version || '未加载' }}</el-descriptions-item>
            <el-descriptions-item label="更新状态">{{ versions?.source.stale ? '未能确认最新版本' : versionStatus?.update_available ? '仓库有新版' : versionStatus?.version_known ? '当前目录未发现新版' : '版本记录待核对' }}</el-descriptions-item>
          </el-descriptions>
          <p>{{ versionStatus?.update_detail || '更新成功后才记录新版本，不重置现有配置与报告。' }}</p>
          <el-alert v-if="versions?.source.stale" type="warning" :closable="false" :title="versions.source.error || '仓库连接失败，当前使用已验签缓存'" />
          <el-button :disabled="busy" @click="checkVersions">检查更新</el-button>
          <el-button v-if="versionStatus?.update_available" type="warning" :disabled="busy || !versionStatus.update_supported || versions?.source.stale" @click="updateVersion">{{ versionStatus.update_supported ? '更新应用' : '需升级面板' }}</el-button>
        </el-tab-pane>
        </el-tabs>
      </template>
    </div>
    <template #footer>
      <el-button v-if="definition?.id==='platform-ops' && platformReadRequest" type="warning" :disabled="platformReadRequest.controller.signal.aborted" @click="cancelPlatformHealthRead">{{platformReadRequest.controller.signal.aborted?'已停止等待':'停止等待健康读取'}}</el-button>
      <el-button v-if="definition?.id==='disk-analysis' && diskScanRequest" type="warning" :disabled="diskCancellationRequested" @click="cancelDiskScan">{{ diskCancellationRequested ? '已请求中断，正在结束等待' : '取消扫描' }}</el-button>
      <el-button v-if="definition?.id==='disk-analysis' && installed" :disabled="busy || installedUnknown" @click="readDiskScanReport">只读核对保存报告</el-button>
      <span v-if="definition?.id==='load-balance' && exportableReport" class="report-export-note">{{ nativeReportExportHref ? '下载快照最长保留 5 分钟；过期、账户切换或面板重启后请重新查询本页。' : '本次下载快照未能核对或已失效，请重新查询本页。单份最多 1 MiB；不导出凭据或其他页面的缓存结果。' }}</span>
      <el-button v-if="nativeReportExportHref" tag="a" :href="busy ? undefined : nativeReportExportHref" target="_blank" rel="noopener noreferrer" :disabled="busy" :aria-disabled="busy" @click="busy && $event.preventDefault()">导出真实报告</el-button>
      <el-button
        v-if="exportableReport && !exportableReport.token && !['load-balance', 'website-analytics', 'apache-waf'].includes(definition?.id || '')"
        :disabled="busy || definition?.id === 'website-statistics-v2' && !statisticsExportAllowed"
        @click="exportReport"
        >{{ definition?.id === "site-diagnosis" ? "导出 HTML 报告" : "导出真实报告" }}</el-button
      ><el-button
        v-if="installed"
        type="danger"
        plain
        :disabled="busy"
        @click="uninstall"
        >卸载模块 · 保留报告和备份</el-button
      ><el-button v-if="definition && !installed" type="primary" :disabled="busy || installedUnknown" @click="install">{{installedUnknown ? '安装状态待核对' : '安装并验证'}}</el-button
      ><el-button @click="visible = false">关闭</el-button></template
    >
  </el-dialog>
</template>
<style scoped>
.pm2-project-search { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 8px 0; }
.pm2-project-search .el-input { flex: 1 1 210px; max-width: 340px; }
.pm2-project-search .el-button + .el-button { margin-left: 0; }
.report-export-note { display:block; margin-bottom:12px; color:var(--el-text-color-secondary); font-size:12px; line-height:1.6; text-align:left; }
.module-fields {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0 20px;
  margin-top: 16px;
}
.workflow-result { margin-top: 22px; border-top: 1px solid #e7edf1; padding-top: 12px; }
.remote-plan-interval { width:180px; max-width:100%; min-height:32px; padding:0 11px; box-sizing:border-box; border:1px solid var(--el-border-color); border-radius:4px; background:var(--el-fill-color-blank); color:var(--el-text-color-regular); font:inherit; }
.remote-plan-interval:focus { outline:2px solid var(--el-color-primary); outline-offset:1px; }
.remote-plan-interval:disabled { background:var(--el-disabled-bg-color); color:var(--el-disabled-text-color); }
.module-fields .el-select,
.module-fields .el-date-editor {
  width: 100%;
}
.module-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}
.module-actions .el-button {
  margin-left: 0;
}
.module-workflow {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 30px;
  padding-left: 20px;
  font-size: 12px;
  color: #657181;
}
.module-limits {
  margin: 12px 0;
}
.node-editor {
  width: 100%;
}
.http-health-editor { width:100%; display:flex; flex-direction:column; gap:10px; }
.http-health-editor small { color:#657181; line-height:1.6; }
.http-health-editor label { display:flex; flex-direction:column; gap:5px; font-size:12px; color:#526373; }
.http-health-toggle { display:flex; align-items:center; justify-content:space-between; gap:12px; max-width:460px; font-size:13px; color:#526373; }
.balance-wide {grid-column:1/-1;min-width:0}
.balance-toolbar {display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px;color:var(--el-text-color-regular);font-size:13px}
.module-toolbar{gap:10px;flex-wrap:wrap}.module-toolbar .el-select{margin-left:auto;width:min(220px,100%)}
.module-manager-tabs details {line-height:1.7;margin:8px 0;color:var(--el-text-color-regular)}
.module-manager-tabs summary {cursor:pointer}
.node-line {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 8px;
}
.node-line .el-input {
  min-width: 150px;
  flex: 1;
}
.node-line .el-input-number {
  width: 110px;
}
h3 {
  font-size: 15px;
}
p {
  color: #657181;
}
@media (max-width: 600px) {
  .module-fields {
    grid-template-columns: 1fr;
  }
  .module-workflow {
    display: block;
  }
}
.module-sidebar-tabs :deep(> .el-tabs__content) { min-width: 0; }
.module-sidebar-tabs :deep(> .el-tabs__header .el-tabs__item) {
  height: auto;
  min-height: 38px;
  padding-block: 5px;
  line-height: 1.45;
  white-space: normal;
  text-align: start;
}
@media (min-width: 801px) {
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left) { width: 170px; margin-inline-end: 16px; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__nav) { width: 100%; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__item) { justify-content: flex-start; }
}
@media (max-width: 800px) {
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left) { float: none; width: 100%; height: auto; margin: 0 0 12px; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__nav) { float: none; display: flex; flex-wrap: wrap; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__nav-wrap) { overflow: visible; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__active-bar) { display: none; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__item) { padding-inline: 10px; }
  .module-sidebar-tabs :deep(> .el-tabs__header.is-left .el-tabs__item.is-active) { background: var(--el-color-primary-light-9); }
}
.module-sync-direction { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 12px; margin: 12px 0; }
.module-sync-direction dt { color: var(--el-text-color-secondary); }
.module-sync-direction dd { margin: 0; overflow-wrap: anywhere; }
</style>
<style>
.app-module-dialog {
  max-width: calc(100vw - 24px) !important;
  display: flex;
  flex-direction: column;
  max-height: calc(100vh - 48px);
  max-height: calc(100dvh - 48px);
  margin-top: 24px !important;
  margin-bottom: 24px !important;
}
.app-module-dialog .el-dialog__header,
.app-module-dialog .el-dialog__footer { flex-shrink: 0; }
.app-module-dialog .el-dialog__body {
  min-height: 0;
  overflow-x: hidden;
  overflow-y: auto;
}
.app-module-dialog .module-error-anchor { scroll-margin-block-start: 16px; }
</style>
