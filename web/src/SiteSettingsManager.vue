<script setup lang="ts">
import SitePackages from "./SitePackages.vue";
import SiteDiskQuota from "./SiteDiskQuota.vue";
import PHPWorkerManager from "./PHPWorkerManager.vue";
import WebsiteACME from "./WebsiteACME.vue";
import {omitUnchangedControlDefaults, siteTrafficPlans, trafficPlanName} from './websiteControls';
import { saveWebsiteConfiguration } from "./websiteSave";
import { formatPanelDateTime } from "./panelTime";
import { computed, ref, watch, onUnmounted } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
interface Rule {
  pattern: string;
  replacement: string;
  flag: string;
}
interface PHPSessionCookies {
  http_only?: "on" | "off";
  secure?: "on" | "off";
  strict_mode?: "on" | "off";
  same_site?: "Lax" | "Strict" | "None";
}
interface PHPSettings {
  extensions?: string[];
  memory_mb: number;
  max_execution_seconds: number;
  upload_mb: number;
  post_mb: number;
  sync_nginx_upload_limit?: boolean;
  timezone: string;
  display_errors: boolean;
  max_children: number;
  max_requests: number;
  process_manager?: "ondemand" | "dynamic";
  dynamic_spare?: { start_servers: number; min_spare_servers: number; max_spare_servers: number };
  block_process_functions?: boolean;
  block_url_streams?: boolean;
  disabled_functions?: string[];
  slow_log_seconds?: number;
  session_gc_lifetime_seconds?: number;
  session_cookies?: PHPSessionCookies;
  redis_session_instance?: string;
  max_input_time_seconds?: number;
  max_input_variables?: number;
  max_file_uploads?: number;
}
interface Settings {
  public_ingress?: boolean;
  waf_enabled?: boolean;
  acme?: boolean;
  tls?: { certificate_id: string; redirect: boolean } | null;
  php?: PHPSettings | null;
  domains: string[];
  document_root: string;
  index_files: string[];
  mode: string;
  rewrite: string;
  rules: Rule[];
  proxy_url: string;
  redirect_url: string;
  redirect_code: number;
  preserve_uri: boolean;
  web_server?: "nginx" | "apache";
  traffic_limits?:{enabled:boolean;concurrent:number;per_ip:number;rate_kb:number};
  hotlink?:{enabled:boolean;extensions:string[];domains:string[];allow_empty:boolean;status:number};
  denied_paths?:string[];
  compression?:{enabled:boolean;level:number;min_bytes:number};
  static_cache?:{enabled:boolean;seconds:number};
  load_balance_domain?: string;
}
interface Site {
  id: string;
  name: string;
  domain: string;
  status: string;
  php_version_id: string;
  settings: Settings;
  settings_revision: number;
  created_at?: string;
}
interface Preview {
  php_current?: string;
  php_candidate?: string;
  current: string;
  candidate: string;
  config_sha: string;
  candidate_sha?: string;
  revision: number;
}
const props = defineProps<{
  actor: string;
  csrf: string;
  wafStatus?:{installed:boolean;enabled:boolean;healthy:boolean;state_unknown?:boolean};
  siteId: string;
  initialTab?: string;
  api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
  canBindLoadBalance?: boolean;
  canManageQuota?: boolean;
  canManagePhpSlowLog?: boolean;
  onJob: (id: string) => Promise<void>;
}>();
const emit=defineEmits<{showjobs:[];showsoftware:[]}>();
const visible = defineModel<boolean>({ default: false });
function showJobs(){void close(()=>{visible.value=false;emit('showjobs');});}
function showSoftware(){void close(()=>{visible.value=false;emit('showsoftware');});}
const site = ref<Site | null>(null),
  form = ref<Settings | null>(null),
  domains = ref(""),
  indexes = ref("");
const quotaEditor=ref<InstanceType<typeof SiteDiskQuota>>();
function usePackage(limits:NonNullable<Settings["traffic_limits"]>,disk:number){
 if(!form.value||busy.value)return;
 form.value.traffic_limits=limits;
 if(!disk)ElMessage.info("流量参数已填入，磁盘配额未更改");
 else if(quotaEditor.value?.fill(disk))ElMessage.info("流量和配额已填入，请分别保存");
 else ElMessage.warning("流量参数已填入，磁盘配额不可用或低于已用空间");
}
const domainDraft = ref("");
const sslTab = ref('deploy'), sslBusy = ref(false);
const otherTab=ref('gzip');
const deniedPaths=ref(''),hotlinkExtensions=ref(''),hotlinkDomains=ref('');
function initControls(name:string){
 const f=form.value;if(!f)return;
 if(name==='limit'&&!f.traffic_limits)f.traffic_limits={enabled:false,concurrent:300,per_ip:25,rate_kb:512};
 if(name==='hotlink'&&!f.hotlink){f.hotlink={enabled:false,extensions:['jpg','jpeg','gif','png','js','css'],domains:[],allow_empty:true,status:403};hotlinkExtensions.value=f.hotlink.extensions.join(',');hotlinkDomains.value='';}
 if(name==='other'&&!f.compression)f.compression={enabled:false,level:6,min_bytes:1024};
}
function initCache(){if(form.value&&!form.value.static_cache)form.value.static_cache={enabled:false,seconds:3600};}
const domainList = computed(() => domains.value.split(/\s+/).filter(Boolean));
function addDomains() {
  const incoming = domainDraft.value.split(/\s+/).map(d => d.trim().toLowerCase()).filter(Boolean);
  if (!incoming.length) return;
  if (incoming.some(d => d === site.value?.domain || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(d) || !d.includes("."))) { ElMessage.warning("请填写不重复的完整域名，不含协议、路径和端口。"); return; }
  const next = [...new Set([...domainList.value, ...incoming])];
  if (next.length > 20) { ElMessage.warning("附加域名最多 20 个"); return; }
  domains.value = next.join("\n"); domainDraft.value = "";
}
function removeDomain(domain: string) { domains.value = domainList.value.filter(d => d !== domain).join("\n"); }
const tab = ref("basic"),
  loading = ref(false),
  busy = ref(false),
  error = ref(""),
  preview = ref<Preview | null>(null);
const logKind = ref("access"),
  logText = ref(""),
  logTime = ref(""),
  logLoading = ref(false),
  logError = ref("");
const baseline = ref("");
let loadGeneration=0,disposed=false;
let loadIdentity={site:'',actor:'',csrf:''};
const activeLoad=(epoch:number)=>!disposed&&visible.value&&epoch===loadGeneration&&props.siteId===loadIdentity.site&&props.actor===loadIdentity.actor&&props.csrf===loadIdentity.csrf;
const currentConfig = ref(""), configLoading = ref(false);
const certificates = ref<
  {
    id: string;
    name: string;
    domains: string[];
    not_after: string;
    status: string;
    trusted: boolean;
  }[]
>([]);
const certificateError = ref("");
interface LoadBalanceChoice {
  domain: string;
  tls: boolean;
  sticky: boolean;
}
const balanceEntries = ref<LoadBalanceChoice[]>([]),
  balanceInstalled = ref(false),
  balanceLoading = ref(false),
  balanceError = ref("");
let balanceRequest = 0;
async function loadBalanceEntries() {
  const request = ++balanceRequest;
  balanceEntries.value = [];
  balanceInstalled.value = false;
  balanceError.value = "";
  balanceLoading.value = false;
  if (!visible.value || !props.siteId || !props.canBindLoadBalance) return;
  balanceLoading.value = true;
  try {
    const result = await props.api<{ installed: boolean; entries: LoadBalanceChoice[] }>(
      endpoint("/load-balancers"),
    );
    if (request !== balanceRequest) return;
    balanceEntries.value = result.entries;
    balanceInstalled.value = result.installed;
  } catch (e) {
    if (request === balanceRequest) balanceError.value = (e as Error).message;
  } finally {
    if (request === balanceRequest) balanceLoading.value = false;
  }
}
const configuredBalance = computed(() =>
  balanceEntries.value.some((item) => item.domain === form.value?.load_balance_domain),
);

async function loadCertificates() {
  const epoch=loadGeneration;
  certificateError.value = "";
  try {
    const value=await props.api<typeof certificates.value>("/certificates");
    if(activeLoad(epoch))certificates.value=value;
  } catch (e) {
    if(activeLoad(epoch))certificateError.value = (e as Error).message;
  }
}
function setACME(value: unknown) {
  if (form.value) form.value.acme = !!value;
}
function setPublicIngress(value: unknown) {
  if (form.value) form.value.public_ingress = !!value;
}
function setWebServer(value: unknown) {
  if (!form.value) return;
  form.value.web_server = value === "apache" ? "apache" : "nginx";
  if (form.value.web_server === "apache" && form.value.mode !== "files") {
    form.value.mode = "files";
  }
}
function setTLS(enabled: unknown) {
  if (form.value)
    form.value.tls = enabled ? { certificate_id: "", redirect: false } : null;
}
const extensions = ref<
    {
      extension: { id: string; name: string; version: string };
      status: string;
    }[]
  >([]),
  extensionError = ref("");
interface PHPSessionRedisChoice { id: string; name: string; status: string; php_session_site_id?: string }
const sessionRedisChoices = ref<PHPSessionRedisChoice[]>([]);
const sessionRedisLoading = ref(false);
const sessionRedisError = ref("");
let sessionRedisSequence = 0;
async function loadSessionRedis() {
  const epoch = loadGeneration, ticket = ++sessionRedisSequence;
  const id = site.value?.id;
  sessionRedisChoices.value = [];
  sessionRedisError.value = "";
  sessionRedisLoading.value = false;
  if (!id || !form.value?.php || !props.canManagePhpSlowLog || tab.value !== "php") return;
  sessionRedisLoading.value = true;
  try {
    const result = await props.api<{ instances: PHPSessionRedisChoice[] }>("/redis/instances");
    if (!activeLoad(epoch) || ticket !== sessionRedisSequence) return;
    if (!Array.isArray(result.instances)) throw new Error("Redis 会话实例清单无法核对");
    sessionRedisChoices.value = result.instances.filter(row => row.php_session_site_id === id &&
      /^[a-f0-9]{32}$/.test(row.id) && typeof row.name === "string");
  } catch (e) {
    if (activeLoad(epoch) && ticket === sessionRedisSequence) {
      sessionRedisError.value = e instanceof Error ? e.message : "无法读取专用 Redis 会话实例";
    }
  } finally {
    if (activeLoad(epoch) && ticket === sessionRedisSequence) sessionRedisLoading.value = false;
  }
}
const selectedSessionRedis = computed(() => form.value?.php?.redis_session_instance || "");
const siteUsesRedisExtension = computed(() => !!form.value?.php?.extensions?.includes("redis-6.3.0"));
function chooseSessionRedis(value: string) {
  const php = form.value?.php;
  if (!php || !props.canManagePhpSlowLog) return;
  if (value === "files") {
    php.redis_session_instance = "";
    return;
  }
  if (siteUsesRedisExtension.value && sessionRedisChoices.value.some(row => row.id === value && row.status === "running")) {
    php.redis_session_instance = value;
  }
}
async function loadExtensions() {
  const epoch=loadGeneration;
  extensions.value = [];
  extensionError.value = "";
  if (!site.value?.php_version_id) return;
  try {
    const value = await props.api<typeof extensions.value>(
      `/php/extensions/${site.value.php_version_id}`,
    );
    if(activeLoad(epoch))extensions.value=value;
  } catch (e) {
    if(activeLoad(epoch))extensionError.value = (e as Error).message;
  }
}

function setPHP(enabled: unknown) {
  if (!form.value) return;
  form.value.php = enabled
    ? {
        memory_mb: 128,
        max_execution_seconds: 60,
        upload_mb: 2,
        post_mb: 8,
        timezone: "UTC",
        display_errors: false,
        max_children: 3,
        max_requests: 500,
        process_manager: "dynamic",
      }
    : null;
}

function setPHPProcessManager(mode: "ondemand" | "dynamic") {
  const php = form.value?.php;
  if (!php) return;
  php.process_manager = mode;
  if (mode === "ondemand") php.dynamic_spare = undefined;
}

const sessionCookieSwitches = [
  { key: "http_only", label: "Cookie HttpOnly" },
  { key: "secure", label: "Cookie Secure" },
  { key: "strict_mode", label: "严格会话 ID" },
] as const;

function setSessionCookie<K extends keyof PHPSessionCookies>(
  key: K,
  value: PHPSessionCookies[K] | "inherit",
) {
  const php = form.value?.php;
  if (!php) return;
  php.session_cookies = { ...php.session_cookies, [key]: value === "inherit" ? undefined : value };
}

function setDynamicSpare(enabled: unknown) {
  const php = form.value?.php;
  if (php?.process_manager !== "dynamic") return;
  php.dynamic_spare = enabled ? {start_servers: 1, min_spare_servers: 1, max_spare_servers: 1} : undefined;
}

function payload(): Settings {
  return omitUnchangedControlDefaults({
    ...form.value!,
    denied_paths:deniedPaths.value.split(/\s+/).filter(Boolean),
    hotlink:form.value?.hotlink?{...form.value.hotlink,extensions:hotlinkExtensions.value.split(/[\s,，]+/).filter(Boolean),domains:hotlinkDomains.value.split(/\s+/).filter(Boolean)}:undefined,
    domains: domains.value
      .split(/\s+/)
      .map((x) => x.trim().toLowerCase())
      .filter(Boolean),
    index_files: indexes.value.split(/[\s,，]+/).filter(Boolean),
  },site.value?.settings as unknown as Record<string,unknown> || {}) as unknown as Settings;
}
const signature = computed(() => (form.value ? JSON.stringify(payload()) : ""));
const dirty = computed(() => signature.value !== baseline.value);
watch(signature, () => {
  preview.value = null;
});
const endpoint = (suffix = "") => `/sites/${props.siteId}/settings${suffix}`;
watch(
  () => [visible.value, props.siteId, props.canBindLoadBalance, tab.value],
  () => {
    if (tab.value === "routing") void loadBalanceEntries();
    else balanceRequest++;
  },
);

async function load() {
  if (!props.siteId) return;
  const epoch=++loadGeneration;
  loadIdentity={site:props.siteId,actor:props.actor,csrf:props.csrf};
  loading.value = true;
  error.value = "";
  try {
    const value = await props.api<Site>(endpoint());
    if(!activeLoad(epoch))return;
    site.value = value;
    form.value = structuredClone(value.settings);
    deniedPaths.value=value.settings.denied_paths?.join('\n')||'';hotlinkExtensions.value=value.settings.hotlink?.extensions.join(',')||'';hotlinkDomains.value=value.settings.hotlink?.domains.join('\n')||'';
    domains.value = value.settings.domains.join("\n");
    indexes.value = value.settings.index_files.join("\n");
    baseline.value = JSON.stringify(payload());
    initControls(tab.value);
    preview.value = null;
    await Promise.all([loadExtensions(), loadCertificates(), loadSessionRedis()]);
  } catch (e) {
    if(activeLoad(epoch))error.value = (e as Error).message;
  } finally {
    if(activeLoad(epoch))loading.value = false;
  }
}
watch(
  () => [visible.value, props.siteId,props.actor,props.csrf],
  () => {
    ++loadGeneration;
    busy.value=false;
    if (visible.value) {
      tab.value = props.initialTab || "basic";
      sslTab.value = 'deploy';
      domainDraft.value = "";
      currentConfig.value = "";
      logText.value='';logError.value='';logTime.value='';logLoading.value=false;
      site.value = null;
      form.value = null;
      void load();
    }
  },{immediate:true},
);
onUnmounted(()=>{disposed=true;++loadGeneration;});
async function close(done: () => void) {
  if (busy.value || sslBusy.value) return;
  if (dirty.value && form.value) {
    try {
      await ElMessageBox.confirm(
        "关闭后将丢弃尚未提交的网站设置。",
        "放弃本次修改",
        { confirmButtonText: "放弃修改", cancelButtonText: "继续编辑" },
      );
    } catch {
      return;
    }
  }
  done();
}
async function reload() {
  if (dirty.value) {
    try {
      await ElMessageBox.confirm(
        "重新读取会替换尚未提交的表单。",
        "重新读取设置",
        { confirmButtonText: "重新读取", cancelButtonText: "保留编辑" },
      );
    } catch {
      return;
    }
  }
  await load();
}
async function makePreview() {
  if (!site.value || !form.value) return;
  busy.value = true;
  error.value = "";
  try {
    preview.value = await props.api<Preview>(endpoint("/preview"), "POST", {
      settings: payload(),
      expected_revision: site.value.settings_revision,
    });
    tab.value = "preview";
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    busy.value = false;
  }
}
async function save() {
  if (busy.value || loading.value || !site.value || !form.value) return;
  const epoch=loadGeneration, originalID = props.siteId, revision = site.value.settings_revision, originalSignature = signature.value;
  busy.value = true; error.value = "";
  try {
    const result = await saveWebsiteConfiguration({siteId: originalID, revision, settings: payload()}, {
      current: () => activeLoad(epoch) && props.siteId === originalID && site.value?.settings_revision === revision && signature.value === originalSignature,
      preview: body => props.api<Preview>(`/sites/${originalID}/settings/preview`, "POST", body),
      commit: body => props.api<{job_id: string}>(`/sites/${originalID}/settings`, "POST", body),
    });
    if(!activeLoad(epoch))return;
    baseline.value = originalSignature; visible.value = false;
    ElMessage.success("任务已提交");
    try { await props.onJob(result.job_id); } catch { ElMessage.warning("任务已登记：" + result.job_id); }
  } catch(e) { if(activeLoad(epoch))error.value = (e as Error).message; }
  finally { if(epoch===loadGeneration)busy.value = false; }
}
async function readConfig() {
  const epoch=loadGeneration,originalID = props.siteId; configLoading.value = true;
  try { const value = await props.api<{content:string}>(`/sites/${originalID}/config`); if (activeLoad(epoch)) currentConfig.value = value.content; }
  catch(e) { if (activeLoad(epoch)) error.value = (e as Error).message; }
  finally { if (activeLoad(epoch)) configLoading.value = false; }
}
async function logs() {
  if (!props.siteId) return;
  const epoch=loadGeneration,id=props.siteId;
  logLoading.value = true;
  logError.value = "";
  try {
    const data = await props.api<{ content: string; sampled_at: string }>(
      `/sites/${id}/logs?kind=${logKind.value}`,
    );
    if(!activeLoad(epoch))return;
    logText.value = data.content;
    logTime.value = data.sampled_at;
  } catch (e) {
    if(activeLoad(epoch))logError.value = (e as Error).message;
  } finally {
    if(activeLoad(epoch))logLoading.value = false;
  }
}
watch(tab, (value: unknown) => {
  initControls(String(value));
  if (value === "php") void loadSessionRedis();
  if (value === "logs") void logs();
  if (value === "preview") void readConfig();
});
const rewriteOptions = [
  { value: "none", label: "无伪静态" },
  { value: "wordpress", label: "WordPress / 通用 PHP 前端入口" },
  { value: "thinkphp", label: "ThinkPHP 路径参数" },
  { value: "spa", label: "单页应用 · index.html" },
  { value: "custom", label: "自定义规则" },
];
</script>
<template>
  <el-dialog
    v-model="visible"
    :title="site ? '站点修改[' + site.domain + ']' + (site.created_at ? ' — 添加时间[' + formatPanelDateTime(site.created_at) + ']' : '') : '网站设置'"
    width="min(860px, 95vw)"
    top="6vh"
    :close-on-click-modal="false"
    :before-close="close"
    class="website-settings-dialog"
    destroy-on-close
  >
    <div v-loading="loading || busy" :inert="busy" class="website-settings">
      <el-alert
        v-if="error"
        :title="error"
        type="error"
        :closable="false"
        show-icon
        class="settings-error"
      />
      <el-tabs v-if="form" v-model="tab" tab-position="left" class="website-settings-navigation">
        <el-tab-pane label="域名管理" name="basic"><el-form :disabled="busy" class="settings-form domain-settings-form" label-position="top">
          <div class="domain-add-row"><el-input v-model="domainDraft" type="textarea" :rows="5" aria-label="新增域名" placeholder="example.com&#10;www.example.com"/><el-button type="primary" @click="addDomains">添加</el-button></div>
          <p class="domain-port-note">HTTPS端口：{{form.tls ? (form.public_ingress ? '443' : '19102') : '未开启'}}</p>
          <table class="website-domain-table"><thead><tr><th>域名</th><th>端口</th><th>操作</th></tr></thead><tbody><tr><td>{{site?.domain}}</td><td>{{form.public_ingress ? 80 : 19101}}</td><td class="muted">不可操作</td></tr><tr v-for="domain in domainList" :key="domain"><td>{{domain}}</td><td>{{form.public_ingress ? 80 : 19101}}</td><td><el-button link type="primary" @click="removeDomain(domain)">删除</el-button></td></tr></tbody></table>
          
          <el-form-item label="标准网站端口（80 / 443）"><el-switch :model-value="!!form.public_ingress" @change="setPublicIngress" aria-label="标准网站端口"/></el-form-item>
        </el-form></el-tab-pane>
        <el-tab-pane label="网站目录" name="directory"><el-form label-position="top" :disabled="busy" class="settings-form">
          <el-form-item label="网站根目录"><el-input :model-value="'/srv/panel/sites/' + siteId + '/public'" readonly/></el-form-item>
          <el-form-item label="运行目录"><el-input v-model="form.document_root" aria-label="网站文档目录" placeholder="留空使用根目录，例如 app/public"/></el-form-item>
          <el-form-item label="Web 服务"><el-radio-group :model-value="form.web_server || 'nginx'" @change="setWebServer" aria-label="Web 服务"><el-radio-button value="nginx">Nginx</el-radio-button><el-radio-button value="apache">Apache</el-radio-button></el-radio-group></el-form-item>
        </el-form></el-tab-pane>
        <el-tab-pane label="访问限制" name="access"><el-tabs model-value="denied" class="website-subtabs"><el-tab-pane label="禁止访问" name="denied"><el-form class="website-control-form" label-width="98px" :disabled="busy"><el-form-item label="禁止路径"><el-input v-model="deniedPaths" type="textarea" :rows="8" aria-label="禁止访问路径" placeholder="/private&#10;/backup"/></el-form-item></el-form></el-tab-pane></el-tabs></el-tab-pane>
        <el-tab-pane label="流量限制" name="limit"><el-tabs model-value="flow" class="website-subtabs"><el-tab-pane label="流量限制" name="flow"><el-form v-if="form.traffic_limits" class="website-control-form" label-width="98px" :disabled="busy">
          <el-form-item label="流量资源包">
            <el-button v-for="plan in siteTrafficPlans" :key="plan.name"
              :type="trafficPlanName(form.traffic_limits) === plan.name ? 'primary' : 'default'"
              :aria-pressed="trafficPlanName(form.traffic_limits) === plan.name"
              @click="form.traffic_limits = {enabled:true, concurrent:plan.concurrent, per_ip:plan.per_ip, rate_kb:plan.rate_kb}">
              {{ plan.name }}
            </el-button>
            <span class="website-unit">{{ trafficPlanName(form.traffic_limits) }}</span>
          </el-form-item>
          <el-form-item label="作用范围">
            此网站的所有域名共用并发上限，速率按单个请求计算。保存后对所有访问者生效。
          </el-form-item>
          <el-form-item label="流量控制"><el-switch v-model="form.traffic_limits.enabled" aria-label="启用流量控制"/></el-form-item><el-form-item label="并发连接"><el-input-number v-model="form.traffic_limits.concurrent" :min="1" :max="65535" aria-label="网站并发连接"/></el-form-item><el-form-item label="单 IP 并发"><el-input-number v-model="form.traffic_limits.per_ip" :min="1" :max="65535" aria-label="单 IP 并发连接"/></el-form-item><el-form-item label="流量限制"><el-input-number v-model="form.traffic_limits.rate_kb" :min="1" :max="1048576" aria-label="单请求速率"/><span class="website-unit">KB/秒</span></el-form-item></el-form>
          <SitePackages v-if="visible && canManageQuota && tab==='limit' && form.traffic_limits" :key="'package-'+siteId" :api="api" :limits="form.traffic_limits" :disabled="!!busy" @use="usePackage"/>
          <SiteDiskQuota ref="quotaEditor" v-if="visible && canManageQuota && tab === 'limit' && form.mode === 'files'" :key="siteId" :site-id="siteId" :api="api" />
        </el-tab-pane></el-tabs></el-tab-pane>
        <el-tab-pane label="伪静态" name="routing"><el-form label-position="top" :disabled="busy" class="settings-form"><el-form-item label="服务模式"><el-radio-group v-model="form.mode" aria-label="网站服务模式"><el-radio-button value="files">网站文件</el-radio-button><el-radio-button value="proxy" :disabled="form.web_server==='apache'">反向代理</el-radio-button><el-radio-button value="redirect" :disabled="form.web_server==='apache'">重定向</el-radio-button></el-radio-group></el-form-item>            <el-form-item v-if="canBindLoadBalance || form.load_balance_domain" label="负载均衡入口">
              <el-select
                v-if="canBindLoadBalance"
                :model-value="form.load_balance_domain || ''"
                aria-label="负载均衡入口"
                :loading="balanceLoading"
                :disabled="form.web_server === 'apache'"
                @update:model-value="form.load_balance_domain = $event"
              >
                <el-option label="无绑定（使用原服务模式）" value="" />
                <el-option
                  v-if="form.load_balance_domain && !configuredBalance"
                  :label="form.load_balance_domain + '（当前绑定）'"
                  :value="form.load_balance_domain"
                  disabled
                />
                <el-option v-for="entry in balanceEntries" :key="entry.domain"
                  :label="entry.domain + (entry.tls ? ' · HTTPS' : ' · HTTP')"
                  :value="entry.domain" />
              </el-select>
              <span v-else>{{ form.load_balance_domain }}</span>
              <el-button v-if="canBindLoadBalance && form.load_balance_domain" link
                @click="form.load_balance_domain = ''">解除绑定</el-button>
              <div v-if="balanceError" class="settings-help" role="alert">{{ balanceError }}</div>
              <div v-else-if="canBindLoadBalance && !balanceLoading && !balanceInstalled" class="settings-help">请先在软件商店安装负载均衡。</div>
              <div v-else-if="canBindLoadBalance && !balanceLoading && !balanceEntries.length" class="settings-help">请在负载均衡的「入口与节点」保存可用的 HTTP 或 HTTPS 入口。</div>
              <div v-if="form.load_balance_domain" class="settings-help">绑定期间使用该入口转发业务请求。解除后恢复当前选择的网站服务模式。证书、网站文件和统计采集入口由网站继续管理。</div>
            </el-form-item>
            <template v-if="form.mode === 'files'"
              ><el-form-item label="伪静态模板"
                ><el-select v-model="form.rewrite" aria-label="伪静态模板"
                  ><el-option
                    v-for="option in rewriteOptions"
                    :key="option.value"
                    :value="option.value"
                    :label="option.label"
                    :disabled="
                      ['wordpress', 'thinkphp'].includes(option.value) &&
                      !site?.php_version_id
                    "
                /></el-select>
                </el-form-item
              >
              <div v-if="form.rewrite === 'custom'" class="rewrite-rules">
                <div
                  v-for="(rule, index) in form.rules"
                  :key="index"
                  class="rewrite-rule"
                >
                  <el-input
                    v-model="rule.pattern"
                    :aria-label="'规则正则 ' + (index + 1)"
                    placeholder="^/post/([0-9]+)$"
                  /><el-input
                    v-model="rule.replacement"
                    :aria-label="'替换路径 ' + (index + 1)"
                    placeholder="/index.php?id=$1&amp;$args"
                  /><el-select
                    v-model="rule.flag"
                    :aria-label="'规则动作 ' + (index + 1)"
                    ><el-option
                      label="last · 重新匹配"
                      value="last" /><el-option
                      label="break · 停止重写"
                      value="break" /></el-select
                  ><el-button
                    link
                    type="danger"
                    :aria-label="'删除规则 ' + (index + 1)"
                    @click="form.rules.splice(index, 1)"
                    >删除</el-button
                  >
                </div>
                <el-button
                  :disabled="form.rules.length >= 20"
                  @click="
                    form.rules.push({
                      pattern: '^/post/([0-9]+)$',
                      replacement: '/index.php?id=$1&$args',
                      flag: 'last',
                    })
                  "
                  >添加规则</el-button
                >
                
              </div></template
            >
</el-form></el-tab-pane>
        <el-tab-pane label="默认文档" name="indexes"><el-input v-model="indexes" type="textarea" :rows="10" aria-label="网站默认首页" :disabled="busy"/></el-tab-pane>
        <el-tab-pane label="配置文件" name="preview"
          ><template v-if="preview"
            >
            <div class="config-comparison">
              <section>
                <h3>当前配置</h3>
                <pre tabindex="0" aria-label="当前网站配置">{{
                  preview.current
                }}</pre>
              </section>
              <section>
                <h3>待应用配置</h3>
                <pre tabindex="0" aria-label="待应用网站配置">{{
                  preview.candidate
                }}</pre>
              </section>
            </div>
            <div
              v-if="preview.php_current || preview.php_candidate"
              class="config-comparison"
            >
              <section>
                <h3>当前 FPM 配置</h3>
                <pre tabindex="0" aria-label="当前 FPM 配置">{{
                  preview.php_current || "未绑定 PHP"
                }}</pre>
              </section>
              <section>
                <h3>候选 FPM 配置</h3>
                <pre tabindex="0" aria-label="候选 FPM 配置">{{
                  preview.php_candidate || "不启用 FPM"
                }}</pre>
              </section>
            </div></template
          >
          <pre v-else v-loading="configLoading" class="website-current-config" tabindex="0" aria-label="当前网站配置">{{currentConfig}}</pre>
          <div class="config-toolbar"><el-button :disabled="busy" @click="readConfig">刷新</el-button><el-button :disabled="busy" @click="makePreview">预览</el-button></div>
        </el-tab-pane>
        <el-tab-pane label="SSL" name="tls">
          <el-tabs v-model="sslTab" class="website-subtabs">
          <el-tab-pane label="当前证书" name="deploy">
          <el-form label-position="top" :disabled="busy" class="settings-form">
            <el-form-item label="ACME HTTP 验证入口"
              ><el-switch
                :model-value="!!form.acme"
                @change="setACME"
                aria-label="ACME HTTP 验证入口"
              />
              </el-form-item
            >
            <el-form-item label="启用 HTTPS">
              <el-switch
                :model-value="!!form.tls"
                aria-label="启用 HTTPS"
                @change="setTLS"
              />
            </el-form-item>
            <el-alert
              v-if="certificateError"
              :title="certificateError"
              type="error"
              :closable="false"
            />
            <template v-if="form.tls">
              <el-form-item label="站点证书">
                <el-select
                  v-model="form.tls.certificate_id"
                  aria-label="站点证书"
                  placeholder="选择已上传的证书"
                  style="width: 100%"
                >
                  <el-option
                    v-for="cert in certificates"
                    :key="cert.id"
                    :value="cert.id"
                    :label="cert.name + ' · ' + cert.domains.join(', ')"
                    :disabled="
                      ['expired', 'not_yet_valid'].includes(cert.status)
                    "
                  />
                </el-select>
                
              </el-form-item>
              <el-form-item label="强制 HTTPS">
                <el-switch
                  v-model="form.tls.redirect"
                  aria-label="强制 HTTPS"
                />
                
              </el-form-item>
              
            </template>
          </el-form>
          </el-tab-pane>
          <el-tab-pane label="在线申请" name="online"><WebsiteACME v-if="sslTab==='online' && tab==='tls' && site && visible" :actor="actor" :csrf="csrf" :site="site" :dirty="dirty" :api="api" :on-job="onJob" @busy="sslBusy=$event" @deployed="load" @showjobs="showJobs"/></el-tab-pane>
          </el-tabs>
        </el-tab-pane>
        <el-tab-pane label="PHP" name="php">
          
          
          <el-checkbox :model-value="!!form.php" @change="setPHP"
            >使用本站点的独立 PHP 参数</el-checkbox
          >
          <el-form
            v-if="form.php"
            label-position="top"
            class="settings-grid php-settings-form"
          >
            <el-form-item
              label="本站启用的独立扩展"
              class="php-extension-selection"
            >
              <el-alert
                v-if="extensionError"
                :title="extensionError"
                type="error"
                :closable="false"
              />
              <el-checkbox-group
                :model-value="form.php.extensions || []"
                @update:model-value="
                  (value: unknown) => {
                    if (form?.php) form.php.extensions = value as string[];
                  }
                "
              >
                <el-checkbox
                  v-for="item in extensions"
                  :key="item.extension.id"
                  :value="item.extension.id"
                  :disabled="
                    item.status !== 'installed' &&
                    !form.php.extensions?.includes(item.extension.id)
                  "
                  >{{ item.extension.name }} {{ item.extension.version
                  }}{{
                    item.status === "installed"
                      ? ""
                      : item.status === "needs_attention"
                        ? "（需核对）"
                        : "（尚未安装）"
                  }}</el-checkbox
                >
              </el-checkbox-group>
              
            </el-form-item>
            <el-form-item label="内存限制（MiB）"
              ><el-input-number
                v-model="form.php.memory_mb"
                :min="32"
                :max="2048"
                :step="32"
                aria-label="PHP 内存限制"
            /></el-form-item>
            <el-form-item label="脚本执行上限（秒）"
              ><el-input-number
                v-model="form.php.max_execution_seconds"
                :min="0"
                :max="3600"
                aria-label="PHP 执行时间"
              /></el-form-item
            >
            <el-form-item label="请求输入解析上限（秒）">
              <el-input-number v-model="form.php.max_input_time_seconds" :min="-1" :max="3600" :precision="0"
                placeholder="运行时默认" aria-label="PHP 输入解析上限" />
              <small class="settings-help">留空采用运行时默认。-1 沿用脚本执行上限，0 为不限。</small>
            </el-form-item>
            <el-form-item label="每类输入变量上限">
              <el-input-number v-model="form.php.max_input_variables" :min="1" :max="100000" :precision="0"
                placeholder="运行时默认" aria-label="PHP 输入变量上限" />
            </el-form-item>
            <el-form-item v-if="canManagePhpSlowLog" label="慢请求记录阈值（秒）">
              <el-input-number
                :model-value="form.php.slow_log_seconds || 0"
                @update:model-value="(value: number | undefined) => { if (form?.php) form.php.slow_log_seconds = value || 0; }"
                :min="0" :max="300" aria-label="PHP 慢日志阈值"
              />
              <small class="settings-help">0 为关闭。保存后可在该 PHP 版本的「慢请求日志」中查看超过阈值的调用栈。</small>
            </el-form-item>
            <el-form-item label="单文件上传上限（MiB）"
              ><el-input-number
                v-model="form.php.upload_mb"
                :min="1"
                :max="512"
                aria-label="PHP 上传上限"
            /></el-form-item>
            <el-form-item label="POST 请求上限（MiB）"
              ><el-input-number
                v-model="form.php.post_mb"
                :min="1"
                :max="512"
                aria-label="PHP POST 上限"
              /></el-form-item
            >
            <el-form-item label="单次上传文件数上限">
              <el-input-number v-model="form.php.max_file_uploads" :min="1" :max="1024" :precision="0"
                placeholder="运行时默认" aria-label="PHP 上传文件数上限" />
            </el-form-item>
            <el-form-item v-if="form.mode === 'files' && form.web_server !== 'apache' && !form.load_balance_domain"
              label="同步 Nginx 请求体上限">
              <el-switch
                :model-value="form.php.sync_nginx_upload_limit === true"
                aria-label="同步 Nginx 请求体上限"
                @update:model-value="(value: boolean) => { if (form?.php) form.php.sync_nginx_upload_limit = value || undefined; }"
              />
              <small class="settings-help">启用后，此站点的 Nginx 请求体上限采用 PHP POST 上限。</small>
            </el-form-item>
            <el-form-item label="本站禁用函数">
              <el-select
                :model-value="form.php.disabled_functions || []"
                multiple filterable allow-create default-first-option :multiple-limit="64"
                aria-label="本站禁用函数" placeholder="输入函数名后按回车"
                @update:model-value="(names: string[]) => {
                  const normalized = [...new Set(names.map(name => name.trim().toLowerCase()).filter(Boolean))];
                  if (form?.php) form.php.disabled_functions = normalized.length ? normalized : undefined;
                }"
              >
                <el-option v-for="name in ['phpinfo', 'show_source', 'putenv', 'dl', 'exec', 'shell_exec', 'system', 'proc_open', 'popen']"
                  :key="name" :value="name" :label="name" />
              </el-select>
              <small class="settings-help">保存后对本站 PHP-FPM、受管 PHP 进程及任务生效。</small>
            </el-form-item>
            <el-form-item label="PHP 会话存储">
              <template v-if="canManagePhpSlowLog">
                <el-select :model-value="selectedSessionRedis || 'files'" aria-label="PHP 会话存储" :loading="sessionRedisLoading"
                  :disabled="busy" @update:model-value="chooseSessionRedis">
                  <el-option label="网站私有文件" value="files" />
                  <el-option v-if="selectedSessionRedis && !sessionRedisChoices.some(row => row.id === selectedSessionRedis)"
                    label="当前专用 Redis · 状态待核对" :value="selectedSessionRedis" disabled />
                  <el-option v-for="row in sessionRedisChoices" :key="row.id" :value="row.id" :label="row.name"
                    :disabled="row.status !== 'running' || !siteUsesRedisExtension" />
                </el-select>
                <small v-if="!sessionRedisChoices.length || !siteUsesRedisExtension" class="settings-help">
                  使用 Redis 前，请为本站创建专用实例，并在 PHP 扩展中启用 Redis。
                </small>
                <small v-else class="settings-help">切换后应用会使用所选存储。原会话数据会保留在原存储中。</small>
                <small v-if="sessionRedisError" class="settings-help">{{ sessionRedisError }}</small>
              </template>
              <span v-else>{{ selectedSessionRedis ? '网站专用 Redis' : '网站私有文件' }}</span>
            </el-form-item>
            <el-form-item label="会话文件清理阈值（秒）">
              <el-input-number
                :model-value="form.php.session_gc_lifetime_seconds ?? 0"
                :min="0"
                :max="2592000"
                :precision="0"
                aria-label="PHP 会话文件清理阈值"
                @update:model-value="(value: number | undefined) => { if (form?.php) form.php.session_gc_lifetime_seconds = value || undefined; }"
              />
              <small class="settings-help">0 为沿用 PHP 运行时设置。该值也用于 Redis 会话的过期时间。</small>
            </el-form-item>
            <el-form-item v-for="field in sessionCookieSwitches" :key="field.key" :label="field.label">
              <el-select :model-value="form.php.session_cookies?.[field.key] ?? 'inherit'" :aria-label="field.label"
                @update:model-value="(value: 'on' | 'off' | 'inherit') => setSessionCookie(field.key, value)">
                <el-option label="沿用运行时" value="inherit" />
                <el-option label="开启" value="on" />
                <el-option label="关闭" value="off" />
              </el-select>
              <small v-if="field.key === 'secure'" class="settings-help">开启后，浏览器只通过 HTTPS 回传此会话 Cookie。</small>
            </el-form-item>
            <el-form-item label="Cookie SameSite">
              <el-select :model-value="form.php.session_cookies?.same_site ?? 'inherit'" aria-label="Cookie SameSite"
                @update:model-value="(value: 'Lax' | 'Strict' | 'None' | 'inherit') => setSessionCookie('same_site', value)">
                <el-option label="沿用运行时" value="inherit" />
                <el-option label="Lax" value="Lax" />
                <el-option label="Strict" value="Strict" />
                <el-option label="None" value="None" :disabled="form.php.session_cookies?.secure !== 'on'" />
              </el-select>
              <small class="settings-help">None 允许跨站发送会话 Cookie，需要同时开启 Secure。</small>
            </el-form-item>
            <el-form-item label="PHP 时区"
              ><el-select
                v-model="form.php.timezone"
                filterable
                allow-create
                default-first-option
                aria-label="PHP 时区"
                ><el-option
                  v-for="zone in [
                    'UTC',
                    'Asia/Shanghai',
                    'Asia/Hong_Kong',
                    'Asia/Tokyo',
                    'Europe/London',
                    'America/New_York',
                  ]"
                  :key="zone"
                  :label="zone"
                  :value="zone" /></el-select
            ></el-form-item>
            <el-form-item label="页面错误信息"
              ><el-switch
                v-model="form.php.display_errors"
                aria-label="显示 PHP 错误"
              /></el-form-item
            >
            <el-form-item label="进程管理模式">
              <el-select
                :model-value="form.php.process_manager || 'ondemand'"
                @update:model-value="setPHPProcessManager"
                aria-label="FPM 进程管理模式"
              >
                <el-option label="动态（推荐）" value="dynamic" />
                <el-option label="按需" value="ondemand" />
              </el-select>
              
            </el-form-item>
            <el-form-item v-if="form.php.process_manager === 'dynamic'" label="自定义空闲子进程">
              <el-switch :model-value="!!form.php.dynamic_spare" aria-label="自定义 FPM 空闲子进程" @update:model-value="setDynamicSpare" />
            </el-form-item>
            <template v-if="form.php.dynamic_spare">
              <el-form-item label="最少空闲子进程">
                <el-input-number v-model="form.php.dynamic_spare.min_spare_servers" :min="1" :max="form.php.max_children" :precision="0" aria-label="FPM 最少空闲子进程" />
              </el-form-item>
              <el-form-item label="预启动子进程">
                <el-input-number v-model="form.php.dynamic_spare.start_servers" :min="1" :max="form.php.max_children" :precision="0" aria-label="FPM 预启动子进程" />
              </el-form-item>
              <el-form-item label="最多空闲子进程">
                <el-input-number v-model="form.php.dynamic_spare.max_spare_servers" :min="1" :max="form.php.max_children" :precision="0" aria-label="FPM 最多空闲子进程" />
                <small class="settings-help">预启动数量需在最少与最多空闲子进程之间。</small>
              </el-form-item>
            </template>
            <el-form-item label="限制 PHP 调用系统命令">
              <el-switch
                v-model="form.php.block_process_functions"
                aria-label="限制 PHP 调用系统命令"
              />
              <small class="settings-help">禁用 exec、system、shell_exec 等进程函数。保存后应用于此网站的 PHP-FPM。</small>
            </el-form-item>
            <el-form-item label="禁止 PHP 文件函数使用远程 URL">
              <el-switch v-model="form.php.block_url_streams" aria-label="禁止 PHP 文件函数使用远程 URL" />
              <small class="settings-help">通过 PHP-FPM 关闭 URL 文件和包含功能，使用这些功能的采集和远程下载会受影响。cURL 扩展仍使用原配置。</small>
            </el-form-item>
            <el-form-item label="FPM 最大子进程"
              ><el-input-number
                v-model="form.php.max_children"
                :min="1"
                :max="32"
                aria-label="FPM 最大子进程"
            /></el-form-item>
            <el-form-item label="每个子进程的回收请求数"
              ><el-input-number
                v-model="form.php.max_requests"
                :min="1"
                :max="10000"
                aria-label="FPM 回收请求数"
            /></el-form-item>
          </el-form>
        </el-tab-pane>
        <el-tab-pane label="PHP 进程" name="workers">
          <PHPWorkerManager v-if="tab === 'workers' && site" :key="site.id" :site-id="site.id" :php-version="site.php_version_id" :site-status="site.status" :api="api" />
        </el-tab-pane>
        <el-tab-pane label="重定向" name="redirect"><el-form label-position="top" :disabled="busy" class="settings-form"><el-form-item label="服务模式"><el-radio-group v-model="form.mode" aria-label="网站服务模式"><el-radio-button value="files">网站文件</el-radio-button><el-radio-button value="proxy" :disabled="form.web_server==='apache'">反向代理</el-radio-button><el-radio-button value="redirect" :disabled="form.web_server==='apache'">重定向</el-radio-button></el-radio-group></el-form-item>            <template v-if="form.mode === 'redirect'"
              ><el-form-item label="目标地址"
                ><el-input
                  v-model="form.redirect_url"
                  aria-label="重定向目标地址"
                  placeholder="https://www.example.com"
              /></el-form-item>
              <div class="settings-grid">
                <el-form-item label="重定向状态码"
                  ><el-select
                    v-model="form.redirect_code"
                    aria-label="重定向状态码"
                    ><el-option :value="302" label="302 · 临时跳转" /><el-option
                      :value="301"
                      label="301 · 永久跳转" /><el-option
                      :value="307"
                      label="307 · 临时，保留方法" /><el-option
                      :value="308"
                      label="308 · 永久，保留方法" /></el-select></el-form-item
                ><el-form-item label="访问路径"
                  ><el-checkbox v-model="form.preserve_uri"
                    >保留原路径和查询参数</el-checkbox
                  >
                  </el-form-item
                >
              </div></template
            >
</el-form></el-tab-pane>
        <el-tab-pane label="反向代理" name="proxy"><el-form label-position="top" :disabled="busy" class="settings-form"><el-form-item label="服务模式"><el-radio-group v-model="form.mode" aria-label="网站服务模式"><el-radio-button value="files">网站文件</el-radio-button><el-radio-button value="proxy" :disabled="form.web_server==='apache'">反向代理</el-radio-button><el-radio-button value="redirect" :disabled="form.web_server==='apache'">重定向</el-radio-button></el-radio-group></el-form-item>            <template v-if="form.mode === 'proxy'"
              ><el-form-item label="上游地址"
                ><el-input
                  v-model="form.proxy_url"
                  aria-label="代理上游地址"
                  placeholder="http://127.0.0.1:8080/"
                />
                </el-form-item
              ></template>
</el-form></el-tab-pane>
        <el-tab-pane label="网站防护" name="waf">
          <el-form label-position="top" :disabled="busy" class="settings-form">
            <el-form-item label="继承全局 WAF">
              <el-switch :model-value="form.waf_enabled !== false" aria-label="继承全局 WAF" @change="form.waf_enabled = !!$event" />
              <el-tag style="margin-left:12px" :type="wafStatus?.installed && wafStatus?.enabled && wafStatus?.healthy ? 'success' : 'info'">{{!wafStatus || wafStatus.state_unknown?'待核对':!wafStatus.installed?'未安装':!wafStatus.enabled?'已关闭':!wafStatus.healthy?'异常':'全局运行中'}}</el-tag>
              <el-button link type="primary" style="margin-left:12px" @click="showSoftware">管理 WAF</el-button>
              
            </el-form-item>
            
          </el-form>
        </el-tab-pane>
        <el-tab-pane label="防盗链" name="hotlink"><el-form v-if="form.hotlink" class="website-control-form" label-width="98px" :disabled="busy"><el-form-item label="URL 后缀"><el-input v-model="hotlinkExtensions" aria-label="防盗链 URL 后缀"/></el-form-item><el-form-item label="许可域名"><el-input v-model="hotlinkDomains" type="textarea" :rows="5" aria-label="防盗链许可域名" :placeholder="site?.domain"/></el-form-item><el-form-item label="响应状态"><el-select v-model="form.hotlink.status" aria-label="防盗链响应状态"><el-option label="403" :value="403"/><el-option label="404" :value="404"/></el-select></el-form-item><el-form-item><el-checkbox v-model="form.hotlink.enabled" aria-label="启用防盗链">启用防盗链</el-checkbox><el-checkbox v-model="form.hotlink.allow_empty" aria-label="允许空 Referer">允许空 Referer</el-checkbox></el-form-item></el-form></el-tab-pane>
        <el-tab-pane label="网站日志" name="logs"
          ><div class="logs-toolbar">
            <el-radio-group v-model="logKind" @change="logs"
              ><el-radio-button value="access">访问日志</el-radio-button
              ><el-radio-button value="error"
                >错误日志</el-radio-button
              ></el-radio-group
            ><el-button :loading="logLoading" @click="logs">刷新日志</el-button
            ><small v-if="logTime">{{
              formatPanelDateTime(logTime)
            }}</small>
          </div>
          <el-alert
            v-if="logError"
            :title="logError"
            type="error"
            :closable="false"
          />
          <pre
            v-loading="logLoading"
            class="website-log"
            tabindex="0"
            aria-label="网站日志内容"
            >{{
              logText ||
              "暂无日志"
            }}</pre>
          </el-tab-pane
        >
        <el-tab-pane label="其他设置" name="other"><el-tabs v-model="otherTab" class="website-subtabs" @tab-change="(value:unknown)=>{if(value==='cache')initCache();}"><el-tab-pane label="Gzip 压缩" name="gzip"><el-form v-if="form.compression" class="website-control-form" label-width="98px" :disabled="busy"><el-form-item label="启用 Gzip"><el-switch v-model="form.compression.enabled" aria-label="启用 Gzip"/></el-form-item><el-form-item label="压缩等级"><el-input-number v-model="form.compression.level" :min="1" :max="9" aria-label="Gzip 压缩等级"/></el-form-item><el-form-item label="最小长度"><el-input-number v-model="form.compression.min_bytes" :min="256" :max="1048576" aria-label="Gzip 最小长度"/><span class="website-unit">字节</span></el-form-item></el-form></el-tab-pane><el-tab-pane label="静态缓存" name="cache"><el-form v-if="form.static_cache" class="website-control-form" label-width="98px" :disabled="busy"><el-form-item label="静态缓存"><el-switch v-model="form.static_cache.enabled" aria-label="启用静态缓存"/></el-form-item><el-form-item label="缓存时间"><el-input-number v-model="form.static_cache.seconds" :min="1" :max="31536000" aria-label="静态缓存时间"/><span class="website-unit">秒</span></el-form-item></el-form></el-tab-pane></el-tabs></el-tab-pane>
      </el-tabs>
    </div>
    <template #footer><div class="settings-footer">
      <el-button v-if="error" :disabled="busy" @click="reload">重新读取</el-button>
      <el-button :disabled="busy || sslBusy" @click="close(() => (visible = false))">关闭</el-button>
      <el-button v-if="!['workers', 'logs'].includes(tab) && !(tab==='tls' && sslTab==='online')" type="primary" :loading="busy" :disabled="loading || !form || sslBusy" @click="save">保存</el-button>
    </div></template>
  </el-dialog>
</template>
<style scoped>
.website-settings {
  min-height: 550px;
}
.website-settings-navigation { min-height: 550px; }
.website-settings-navigation > :deep(.el-tabs__header) { width: 132px; margin-right: 20px; background: #f0f1f3; }
.website-settings-navigation > :deep(.el-tabs__header .el-tabs__nav-wrap::after), .website-settings-navigation > :deep(.el-tabs__header .el-tabs__active-bar) { display: none; }
.website-settings-navigation > :deep(.el-tabs__header .el-tabs__item) { justify-content: flex-start; padding: 0 20px; height: 42px; font-size: 14px; font-weight: 400; color: #363839; }
.website-settings-navigation > :deep(.el-tabs__header .el-tabs__item.is-active) { background: var(--el-bg-color); color: #20a53a; }
.website-settings-navigation > :deep(.el-tabs__content) { padding: 16px 10px 16px 0; min-width: 0; max-height: 61vh; overflow: auto; }
.domain-add-row { display: flex; gap: 22px; align-items: center; }
.domain-add-row .el-textarea { flex: 1; }
.domain-port-note { text-align: right; margin: 14px 0; font-size: 12px; color: #606266; }
.website-domain-table { width: 100%; border-collapse: collapse; color: #606266; }
.website-domain-table th { text-align: left; background: #f6f6f6; font-weight: 400; padding: 11px 12px; }
.website-domain-table td { padding: 12px; border-bottom: 1px solid #ebeef5; color: #20a53a; }
.website-domain-table th:last-child,.website-domain-table td:last-child { text-align: right; }
.website-domain-table td.muted { color: #909399; }
.settings-context {
  display: flex;
  align-items: center;
  gap: 14px;
  color: #8b9a90;
  font-size: 12px;
  margin-bottom: 16px;
  flex-wrap: wrap;
}
.settings-context > span:first-child {
  font-size: 13px;
  color: #3e6150;
  overflow-wrap: anywhere;
}
.settings-context .el-button {
  margin-left: auto;
}
.settings-error {
  margin-bottom: 15px;
}
.settings-form {
  padding: 14px 1px 6px;
}
.settings-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 30px;
}
.settings-help {
  font-size: 12px;
  line-height: 1.8;
  color: #8c9b90;
  margin: 8px 0 0;
}
.settings-form .el-select {
  width: 100%;
}
.rewrite-rules {
  padding: 4px 0 15px;
}
.rewrite-rule {
  display: grid;
  grid-template-columns: 1.05fr 1.25fr 180px 45px;
  gap: 10px;
  margin-bottom: 12px;
}
.rewrite-rule :deep(input) {
  font-family: ui-monospace, monospace;
  font-size: 12px;
}
.preview-note {
  font-size: 12px;
  line-height: 1.8;
  color: #84938a;
  padding: 10px 0 18px;
}
.config-comparison {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 18px;
}
.config-comparison section {
  min-width: 0;
}
.config-comparison h3 {
  font-size: 12px;
  margin: 0 0 10px;
  color: #5b7163;
}
.config-comparison pre,
.website-log {
  font:
    11px/1.85 ui-monospace,
    SFMono-Regular,
    Menlo,
    monospace;
  max-height: 420px;
  min-height: 260px;
  overflow: auto;
  background: #f5f8f5;
  border: 1px solid #e4eae5;
  border-radius: 6px;
  color: #557263;
  padding: 16px;
  margin: 0;
  white-space: pre;
}
.config-comparison pre {
  height: 400px;
}
.logs-toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 0 18px;
}
.logs-toolbar small {
  margin-left: auto;
  font-size: 11px;
  color: #95a095;
}
.website-log {
  min-height: 340px;
}
.settings-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}
.settings-footer > span {
  font-size: 11px;
  color: #8c9e8e;
}
.settings-footer > div {
  display: flex;
  gap: 8px;
}
.settings-footer .el-button + .el-button {
  margin-left: 0;
}
@media (max-width: 760px) {
  .website-settings-navigation { display: block; min-height: 300px; }
  .website-settings-navigation > :deep(.el-tabs__header) { width: 100%; float: none; margin: 0 0 12px; }
  .website-settings-navigation :deep(.el-tabs__nav-wrap),.website-settings-navigation :deep(.el-tabs__nav-scroll) { height: auto; }
  .website-settings-navigation :deep(.el-tabs__nav) { display: flex; flex-wrap: wrap; float: none; }
  .website-settings-navigation > :deep(.el-tabs__header .el-tabs__item) { padding: 0 12px; height: 36px; font-size: 12px; }
  .website-settings-navigation > :deep(.el-tabs__content) { max-height: 55vh; padding: 4px 0; }
  .domain-add-row { gap: 10px; align-items: flex-start; }
  .website-settings { min-height: 320px; }
  .settings-grid,
  .config-comparison {
    grid-template-columns: 1fr;
    gap: 15px;
  }
  .settings-context {
    gap: 9px;
  }
  .settings-context .el-button {
    margin-left: 0;
  }
  .rewrite-rule {
    grid-template-columns: 1fr auto;
    gap: 8px;
    padding: 12px 0;
    border-bottom: 1px solid #edf1ee;
  }
  .rewrite-rule > .el-input {
    grid-column: 1/-1;
  }
  .rewrite-rule > .el-select {
    grid-column: 1;
  }
  .settings-footer {
    flex-direction: column;
    align-items: stretch;
  }
  .settings-footer > div {
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .settings-footer .el-button {
    padding: 10px;
    font-size: 12px;
  }
  .config-comparison pre {
    height: 280px;
    min-height: 200px;
  }
  .logs-toolbar small {
    width: 100%;
    margin-left: 0;
  }
  .website-log {
    min-height: 280px;
  }
  .website-settings :deep(.el-tabs__item) {
    font-size: 12px;
    padding: 0 14px;
  }
}
</style>

<style scoped>
.php-settings-form {
  gap: 18px 24px;
  margin-top: 20px;
}
.php-settings-form .el-select,
.php-settings-form .el-input-number {
  width: 100%;
}
.php-settings-form small {
  width: 100%;
  margin-top: 6px;
}
</style>



<style scoped>
.php-extension-selection {
  grid-column: 1 / -1;
}
</style>
