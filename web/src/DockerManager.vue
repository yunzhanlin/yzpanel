<script setup lang="ts">
import { formatPanelDateTime } from "./panelTime";
import DockerRegistries from "./DockerRegistries.vue";
import DockerMonitor from "./DockerMonitor.vue";
import DockerContainerMetrics from "./DockerContainerMetrics.vue";
import DockerVolumeReferences from "./DockerVolumeReferences.vue";
import RabbitMQQueues from "./RabbitMQQueues.vue";
import MongoDBDatabases from "./MongoDBDatabases.vue";
import OpenLiteSpeedListeners from "./OpenLiteSpeedListeners.vue";
import PhpMyAdminAccess from "./PhpMyAdminAccess.vue";
import ComposeServiceControls from "./ComposeServiceControls.vue";
import LegacyPHPRuntime from "./LegacyPHPRuntime.vue";
import RabbitMQMigrationPreflight from "./RabbitMQMigrationPreflight.vue";
import { randomId } from "./randomId";
import { composeHostPortSettings, isComposeHostPort, isPhpMyAdminTemplate } from "./composeHostPorts";
import { canBindDockerProjectSite } from "./dockerProjectSiteBinding";
import { dockerCreateFingerprint, dockerCreateStorageKey, readDockerCreateRequest, type RetainedDockerCreate } from "./dockerCreateRequest";
import { computed, ref, watch, onBeforeUnmount, onMounted } from "vue";
import { canOpenAppModule, type AccessPlan } from "./menuPermissions";
import { ElMessage, ElMessageBox, ElDialog } from "element-plus";
import {
  Box,
  Delete,
  Document,
  Plus,
  Refresh,
  Search,
  VideoPlay,
} from "@element-plus/icons-vue";

interface Overview {
  available: boolean;
  active: boolean;
  version: string;
  api_version: string;
  architecture: string;
  containers: number;
  running: number;
  stopped: number;
  images: number;
  storage_driver: string;
  data_root: string;
}
interface DockerContainer {
  Id: string;
  Names: string[];
  Image: string;
  ImageID: string;
  Command: string;
  Created: number;
  State: string;
  Status: string;
  Ports: {
    IP: string;
    PrivatePort: number;
    PublicPort: number;
    Type: string;
  }[];
  Labels: Record<string, string>;
  NetworkSettings?: {
    Networks?: Record<string, { IPAddress?: string; GlobalIPv6Address?: string }> | null;
  };
  PanelProtected?: boolean;
  PanelProtectionReason?: string;
}
interface DockerImage {
  Id: string;
  RepoTags: string[];
  RepoDigests: string[];
  Created: number;
  Size: number;
  Containers: number;
}
interface DockerNetwork {
  Id: string;
  Name: string;
  Driver: string;
  Scope: string;
  Internal: boolean;
  Attachable: boolean;
  Labels: Record<string, string> | null;
  Containers: Record<string, unknown> | null;
}
interface DockerVolume {
  Name: string;
  Driver: string;
  Mountpoint: string;
  Scope: string;
  Labels: Record<string, string> | null;
}
interface DockerProject {
  id: string;
  name: string;
  engine_name: string;
  services: number;
  containers: number;
  running: number;
  state: string;
  template_id?: string;
  initial_credentials?: boolean;
  mysql_server_id?: string;
  healthy?: number;
  host_port?: number;
  site_name?: string;
  created_at: string;
}

const credentialTemplates = {
  rabbitmq: {
    usernameKey: "RABBITMQ_DEFAULT_USER", passwordKey: "RABBITMQ_DEFAULT_PASS",
    defaultUsername: "", primary: "管理界面（HTTP）", secondary: "消息连接（AMQP）",
  },
  mongodb: {
    usernameKey: "MONGO_INITDB_ROOT_USERNAME", passwordKey: "MONGO_INITDB_ROOT_PASSWORD",
    defaultUsername: "", primary: "数据库连接（MongoDB）", secondary: null,
  },
  openlitespeed: {
    usernameKey: null, passwordKey: "CLOUDSTACK_ADMIN_PASSWORD",
    defaultUsername: "admin", primary: "网站（HTTP）", secondary: "WebAdmin 管理端口",
  },
  elasticsearch: {
    usernameKey: null, passwordKey: "ELASTIC_PASSWORD",
    defaultUsername: "elastic", primary: "检索接口（HTTP）", secondary: null,
  },
} as const;

function isRabbitMQTemplate(value?: string): boolean {
  return value === "rabbitmq" || value === "rabbitmq-440";
}

type CredentialTemplate = keyof typeof credentialTemplates | "openlitespeed-194" | "openlitespeed-194-php8337" | "rabbitmq-440" | "mongodb-8038" | "elasticsearch-snapshot" | "elasticsearch-957-snapshot";
interface CredentialDetails {
  projectName: string;
  template: CredentialTemplate;
  username: string;
  password: string;
  endpoints: { label: string; address: string }[];
}

const credentialsOpen = ref(false);
const credentials = ref<CredentialDetails>();
const credentialsLoading = ref(false);
const credentialsError = ref("");
const passwordVisible = ref(false);

function isElasticsearchSnapshotTemplate(value?: string): value is "elasticsearch-snapshot" | "elasticsearch-957-snapshot" {
  return value === "elasticsearch-snapshot" || value === "elasticsearch-957-snapshot";
}

function isCredentialTemplate(value?: string): value is CredentialTemplate {
  return value === "openlitespeed-194" || value === "openlitespeed-194-php8337" || value === "rabbitmq-440" || value === "mongodb-8038" || isElasticsearchSnapshotTemplate(value) || (value !== undefined && Object.hasOwn(credentialTemplates, value));
}

function readCredentials(item: DockerProject, value: unknown): CredentialDetails {
  const template = item.template_id;
  if (!isCredentialTemplate(template) || !value || typeof value !== "object") {
    throw new Error("无法核对项目凭据");
  }
  const response = value as Record<string, unknown>;
  const credentialTemplate = (template === "openlitespeed-194" || template === "openlitespeed-194-php8337") ? "openlitespeed" :
    template === "rabbitmq-440" ? "rabbitmq" : template === "mongodb-8038" ? "mongodb" :
    isElasticsearchSnapshotTemplate(template) ? "elasticsearch" : template;
  const definition = credentialTemplates[credentialTemplate];
  const port = response.host_port;
  const fields = response.credentials;
  if (response.project_id !== item.id || response.template_id !== template ||
      !isComposeHostPort(template, port) ||
      (item.host_port && port !== item.host_port) || !fields || typeof fields !== "object") {
    throw new Error("无法核对项目凭据");
  }
  const secrets = fields as Record<string, unknown>;
  const username = definition.usernameKey ? secrets[definition.usernameKey] : definition.defaultUsername;
  const password = secrets[definition.passwordKey];
  if (typeof username !== "string" || !username || typeof password !== "string" || !password) {
    throw new Error("项目缺少初始账号或密码");
  }
  const endpoints: CredentialDetails["endpoints"] = [{ label: definition.primary, address: `127.0.0.1:${port}` }];
  if (definition.secondary) endpoints.push({ label: definition.secondary, address: `127.0.0.1:${port + 1}` });
  return { projectName: item.name, template, username, password, endpoints };
}

interface DockerTemplate {
  compatibility_detail?: string;
  id: string;
  name: string;
  image: string;
  description: string;
  container_port: number;
}
interface DockerJob {
  job_id: string;
  kind?: string;
  project_id?: string;
  state: string;
  error?: string;
  message?: string;
  container_id?: string;
  image?: string;
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown, idempotencyKey?: string) => Promise<T>;
  csrf: string;
  access: AccessPlan | null;
  rabbitMQTargetSHA?: string;
  canMigrateRabbitMQ?: boolean;
  embedded?: boolean;
  installable?: boolean;
  registered?: boolean;
}>();
const emit = defineEmits<{ install: []; recheck: []; "rabbitmq-changed": [] }>();
const inventoryNames = {
  overview: "引擎概览",
  containers: "容器",
  images: "镜像",
  projects: "Compose 项目",
  networks: "网络",
  volumes: "卷",
  templates: "应用模板",
};
type InventoryPart = keyof typeof inventoryNames;
type InventoryTab = Exclude<InventoryPart, "overview"> | "ports" | "monitor" | "sources" | "websites" | "online";
const inventorySearchHint: Record<InventoryTab, string> = {
  templates: "搜索应用名称、模板或镜像",
  ports: "搜索容器、IP、端口或协议",
  monitor: "搜索运行中容器或镜像",
  websites: "搜索网站、项目或模板",
  online: "搜索模板镜像",
  sources: "搜索镜像来源、仓库或标签",
  projects: "搜索项目名称、ID 或关联网站",
  containers: "搜索容器名称、ID 或镜像",
  images: "搜索镜像标签、ID 或摘要",
  networks: "搜索网络名称、ID 或驱动",
  volumes: "搜索卷名称、驱动或挂载点",
};
const inventoryParts = Object.keys(inventoryNames) as InventoryPart[];
const inventoryState = ref<Partial<Record<InventoryPart, "loading" | "unavailable">>>({});
const inventoryFailures = computed(() =>
  inventoryParts.filter(part => inventoryState.value[part] === "unavailable").map(part => inventoryNames[part]),
);
const visible = ref(false),
  busy = ref(false),
  tab = ref<InventoryTab>("projects"),
  currentPart = computed<InventoryPart>(() => tab.value === "websites" ? "projects" : tab.value === "online" ? "templates" : tab.value === "ports" || tab.value === "monitor" ? "containers" : tab.value === "sources" ? "images" : tab.value),
  loading = computed(() => inventoryState.value[currentPart.value] === "loading"),
  overview = ref<Overview | null>(null),
  containers = ref<DockerContainer[]>([]),
  images = ref<DockerImage[]>([]),
  projects = ref<DockerProject[]>([]),
  networks = ref<DockerNetwork[]>([]),
  volumes = ref<DockerVolume[]>([]),
  templates = ref<DockerTemplate[]>([]),
  createOpen = ref(false),
  projectOpen = ref(false),
  bindingOpen = ref(false),
  bindingProject = ref<DockerProject | null>(null),
  networkOpen = ref(false),
  logsOpen = ref(false),
  logs = ref(""),
  logsName = ref("");
const inventorySearch = ref<Partial<Record<InventoryTab, string>>>({});
const containerStateFilter = ref("all");
const inventoryKeyword = computed(() => inventorySearch.value[tab.value]?.trim().toLowerCase() ?? "");
const inventoryFiltered = computed(() =>
  inventoryKeyword.value !== "" || (tab.value === "containers" && containerStateFilter.value !== "all"),
);

function matchesInventory(fields: (string | undefined)[]) {
  return !inventoryKeyword.value || fields.some(field => field?.toLowerCase().includes(inventoryKeyword.value));
}

const filteredContainers = computed(() => containers.value.filter(item =>
  (containerStateFilter.value === "all" || item.State === containerStateFilter.value) &&
  matchesInventory([item.Id, item.Image, ...(item.Names ?? [])]),
));
const summaryLabels = {running:"运行中",exited:"已退出",images:"镜像",projects:"编排项目",networks:"网络",volumes:"存储卷"};
type SummaryKey = keyof typeof summaryLabels;
const summaryEntries = computed(() => (Object.keys(summaryLabels) as SummaryKey[]).map(key => {
  const resources = { images, projects, networks, volumes };
  const value = key === "running" || key === "exited"
    ? inventoryState.value.containers ? "—" : containers.value.filter(c => c.State === key).length
    : inventoryState.value[key] ? "—" : resources[key].value.length;
  return {key,label:summaryLabels[key],value};
}));
function selectSummary(key: SummaryKey) {
  if (key === "running" || key === "exited") {
    tab.value = "containers";
    containerStateFilter.value = key;
  } else tab.value = key;
  inventorySearch.value[tab.value] = "";
}
const portScope = ref("all");
const mappings = computed(() => containers.value.flatMap(item => (item.Ports || []).flatMap(port => {
  if (!port.PublicPort) return [];
  const ip = port.IP || "";
  const scope = ip === "::1" || ip.startsWith("127.") ? "回环" : ip === "0.0.0.0" || ip === "::" ? "全部接口" : ip ? "指定地址" : "未知";
  if (portScope.value !== "all" && portScope.value !== scope) return [];
  if (!matchesInventory([nameOf(item),ip,String(port.PublicPort),String(port.PrivatePort),port.Type])) return [];
  return [{item,port,scope}];
})).sort((a,b)=>a.port.PublicPort-b.port.PublicPort));
const monitorItems = computed(()=>containers.value.filter(item=>matchesInventory([item.Id,item.Image,nameOf(item)])));
function inspectContainer(id:string, logs=false){
  const item=containers.value.find(c=>c.Id===id);
  if(!item || busy.value || inventoryState.value.containers)return;
  if(logs)void showLogs(item);else metricsContainer.value=item;
}
const imageSources = computed(()=>images.value.flatMap(image=>(image.RepoTags?.filter(tag=>tag!=="<none>:<none>").length ? image.RepoTags.filter(tag=>tag!=="<none>:<none>") : image.RepoDigests || []).map(tag=>{
  const first=tag.split("/")[0];
  const registry=tag.includes("/") && (first.includes(".")||first.includes(":")||first==="localhost") ? first : "docker.io";
  return {image,tag,registry};
})).filter(row=>matchesInventory([row.tag,row.registry])));
const filteredImages = computed(() => images.value.filter(item =>
  matchesInventory([item.Id, ...(item.RepoTags ?? []), ...(item.RepoDigests ?? [])]),
));
const filteredNetworks = computed(() => networks.value.filter(item =>
  matchesInventory([item.Name, item.Id, item.Driver]),
));
const filteredVolumes = computed(() => volumes.value.filter(item =>
  matchesInventory([item.Name, item.Driver, item.Mountpoint]),
));

const logSource = ref<{ kind: "containers" | "projects"; id: string }>();
const logDraft = ref({ start: "", end: "", tail: 200 });
const logConfirmed = ref<string>();
const logError = ref("");
const logLoading = ref(false);
const logQuery = computed(() => {
  const { start, end, tail } = logDraft.value;
  const since = start ? Date.parse(start) / 1000 : 0;
  const until = end ? Date.parse(end) / 1000 : 0;
  if (!Number.isInteger(since) || start && since < 1 ||
      !Number.isInteger(until) || end && (until < 1 || since >= until) ||
      !Number.isInteger(tail) || tail < 1 || tail > 200) return undefined;
  return { since, until, tail };
});
const logQueryKey = computed(() => logQuery.value ? JSON.stringify(logQuery.value) : undefined);
const canDownloadLogs = computed(() => logsOpen.value && !logLoading.value && !!logs.value &&
  logConfirmed.value !== undefined && (logSource.value?.kind === "projects" || logConfirmed.value === logQueryKey.value));
const managedTemplate = ref<{ id: string; target: string; name: string }>();
const hostReview = ref<{ packageVersion: string; engineVersion?: string }>();
const metricsContainer = ref<DockerContainer>();
const volumeReference = ref("");
const hostVolume = ref("");
const rabbitQueues = ref<DockerProject>();
const mongoDatabases = ref<DockerProject>();
const openLiteSpeedID = ref("");
const openLiteSpeedListeners = computed(() => projects.value.find(project =>
  project.id === openLiteSpeedID.value && isOpenLiteSpeedTemplate(project.template_id),
));
watch(openLiteSpeedListeners, (current, previous) => {
  if (!current && previous) openLiteSpeedID.value = "";
});
const phpMyAdminAccessID = ref("");
const directAdmin = ref(false)
const phpMyAdminAccess = computed(() => projects.value.find(project =>
  project.id === phpMyAdminAccessID.value && isPhpMyAdminTemplate(project.template_id),
));
watch(phpMyAdminAccess, (current, previous) => {
  if (!current && previous) phpMyAdminAccessID.value = "";
});
const legacyPHPID = ref("");
const legacyPHPProject = computed(() => projects.value.find(project =>
  project.id === legacyPHPID.value && isLegacyPHP8Template(project.template_id),
));
watch(legacyPHPProject, (current, previous) => {
  if (!current && previous) legacyPHPID.value = "";
});
const rabbitMigration = ref<DockerProject>();
type ElasticSnapshotRow = {
  snapshot: string;
  indices: string[] | null;
  index_count: number;
  state: string;
  start_time_in_millis: number;
  restorable: boolean;
};
type ElasticSnapshotInventory = {
  project_id: string;
  repository_ready: boolean;
  snapshots: ElasticSnapshotRow[];
  next?: string;
};
type ElasticIndexOverview = {
  project_id: string;
  indices: { name: string; state: "open" | "closed" }[];
  truncated: boolean;
};
const elasticIndexOverview = ref<ElasticIndexOverview>();
const elasticIndexPrefix = ref("");
const elasticIndexPage = ref(1);
const elasticIndexError = ref("");
watch(elasticIndexPrefix, () => {
  elasticIndexOverview.value = undefined;
  elasticIndexPage.value = 1;
  elasticIndexError.value = "";
});
const elasticIndexRows = computed(() => {
  const offset = (elasticIndexPage.value - 1) * 20;
  return elasticIndexOverview.value?.indices.slice(offset, offset + 20) || [];
});
const elasticInventory = ref<ElasticSnapshotInventory>();
const elasticInventoryCursors = ref<string[]>([]);
const elasticSnapshotStates: Record<string, string> = {
  IN_PROGRESS: "进行中", SUCCESS: "已完成", FAILED: "失败", PARTIAL: "部分完成", INCOMPATIBLE: "不兼容",
};
const elasticSnapshotProject = ref<DockerProject>();
const elasticSnapshotMode = ref<"create" | "restore">("create");
const elasticSnapshotForm = ref({ index: "", snapshot: "", restore_index: "", password: "" });
const elasticSnapshotResult = ref("");
const elasticSnapshotStatus = ref<"success" | "warning">("success");
const elasticSnapshotSubmitted = ref<string[]>([]);
type ElasticPolicySettings = { daily_time: string; expire_days: number; min_count: number; max_count: number };
type ElasticPolicy = {
  project_id: string;
  index: string;
  revision?: string;
  settings?: ElasticPolicySettings;
  next_execution_millis?: number;
  last_success?: string;
  last_failure?: string;
};
const elasticPolicy = ref<ElasticPolicy>();
const elasticPolicySettings = ref<ElasticPolicySettings>({ daily_time: "01:30", expire_days: 30, min_count: 3, max_count: 30 });
const elasticPolicyMessage = ref("");
const elasticPolicyAction = ref<"save" | "remove">();
const elasticPolicyInputValid = computed(() => {
  const { daily_time, expire_days, min_count, max_count } = elasticPolicySettings.value;
  return /^(0[0-9]|1[0-9]|2[0-3]):[0-5][0-9]$/.test(daily_time) &&
    [expire_days, min_count, max_count].every(Number.isInteger) &&
    expire_days >= 1 && expire_days <= 3650 && min_count >= 1 && max_count <= 1000 && min_count <= max_count;
});

const elasticSnapshotOperation = computed(() => {
  const { index, snapshot, restore_index } = elasticSnapshotForm.value;
  return JSON.stringify([elasticSnapshotMode.value, index, snapshot,
    elasticSnapshotMode.value === "restore" ? restore_index : ""]);
});
const canSubmitElasticSnapshot = computed(() =>
  elasticSnapshotValid.value && !elasticSnapshotSubmitted.value.includes(elasticSnapshotOperation.value));
const elasticSnapshotOpen = computed({
  get: () => Boolean(elasticSnapshotProject.value),
  set: (open: boolean) => { if (!open) closeElasticSnapshots(); },
});
const elasticSnapshotName = /^[a-z0-9][a-z0-9_-]{0,79}$/;
const elasticRestoreIndex = /^restored-[a-z0-9][a-z0-9_-]{0,36}-[a-f0-9]{32}$/;
function generateElasticRestoreIndex() {
  const index = elasticSnapshotForm.value.index;
  if (elasticSnapshotName.test(index)) {
    elasticSnapshotForm.value.restore_index = `restored-${index.slice(0, 37)}-${randomId().replaceAll("-", "")}`;
    elasticSnapshotResult.value = "";
  }
}
const elasticSnapshotValid = computed(() => {
  const { index, snapshot, restore_index, password } = elasticSnapshotForm.value;
  if (!elasticSnapshotName.test(index) || !elasticSnapshotName.test(snapshot) || !password) return false;
  return elasticSnapshotMode.value === "create" ||
    (elasticRestoreIndex.test(restore_index) && restore_index !== index);
});
const visibleProjects = computed(() => {
  const app = managedTemplate.value;
  if (!app) return projects.value;
  return projects.value.filter(({template_id: template}) => {
    if (!template) return false;
    if (template === app.target) return true;
    switch (app.id) {
      case "phpmyadmin": return isPhpMyAdminTemplate(template);
      case "mongodb": return isMongoDBTemplate(template);
      case "rabbitmq": return isRabbitMQTemplate(template);
      case "openlitespeed": return isOpenLiteSpeedTemplate(template);
      case "elasticsearch": return template === "elasticsearch" || isElasticsearchSnapshotTemplate(template);
      case "php-80": return template.startsWith("php-legacy-80-");
      case "php-81": return template.startsWith("php-legacy-81-");
      default: return false;
    }
  });
});

const needsReview = ref(false);
const filteredProjects = computed(() => visibleProjects.value.filter(item =>
  (!managedTemplate.value || !needsReview.value || item.state !== "running" || item.running !== item.containers ||
    !Number.isSafeInteger(item.healthy) || item.healthy !== item.services) &&
  matchesInventory([item.name, item.engine_name, item.id, item.site_name]),
));

function openRabbitQueues(item: DockerProject) {
  if (contextCurrent(contextToken()) && isRabbitMQTemplate(item.template_id) && item.state === "running" && /^[a-f0-9]{32}$/.test(item.id)) {
    rabbitQueues.value = item;
  }
}

function isMongoDBTemplate(template?: string) {
  return template === "mongodb" || template === "mongodb-8038";
}

function openMongoDatabases(item: DockerProject) {
  if (contextCurrent(contextToken()) && isMongoDBTemplate(item.template_id) && item.state === "running" && /^[a-f0-9]{32}$/.test(item.id)) {
    mongoDatabases.value = item;
  }
}

function isOpenLiteSpeedTemplate(template?: string) {
  return template === "openlitespeed" || template === "openlitespeed-194" || template === "openlitespeed-194-php8337";
}

function isLegacyPHP8Template(template?: string) {
  return /^(php-legacy-80(?:-bullseye(?:-compat[23])?)?|php-legacy-81(?:-bookworm(?:-compat[23])?)?)$/.test(template || "");
}

function openLegacyPHP(item: DockerProject) {
  if (contextCurrent(contextToken()) && isLegacyPHP8Template(item.template_id) && /^[a-f0-9]{32}$/.test(item.id)) {
    legacyPHPID.value = item.id;
  }
}

const phpMyAdminMovedSite = ref("");
function openMovedPhpMyAdmin(project: string, site: string) {
  if (!contextCurrent(contextToken()) || !/^[a-f0-9]{32}$/.test(project) || !/^[a-f0-9]{32}$/.test(site)) return;
  phpMyAdminMovedSite.value = site;
  phpMyAdminAccessID.value = project;
  void load();
}

function openPhpMyAdminAccess(item: DockerProject) {
  if (contextCurrent(contextToken()) && isPhpMyAdminTemplate(item.template_id) && /^[a-f0-9]{32}$/.test(item.id)) {
    phpMyAdminMovedSite.value = "";
    phpMyAdminAccessID.value = item.id;
  }
}

function appProjectService(project: DockerProject | undefined, operation: "start" | "stop" | "restart") {
  if (!project || busy.value || inventoryState.value.projects ||
      project.state !== (operation === "start" ? "stopped" : "running")) return;
  void projectAction(project, operation);
}

function databaseService(item: DockerProject | undefined, operation: "start" | "stop" | "restart" | "logs") {
  if (!item || busy.value || inventoryState.value.projects || !contextCurrent(contextToken())) return;
  const current = projects.value.find(project => project.id === item.id && project.template_id === item.template_id);
  if (!current || current.state !== item.state || current.name !== item.name) {
    ElMessage.warning("实例状态已变化，请重新打开管理页面");
    return;
  }
  if (operation === "logs") return appProjectLogs(current);
  if (current.state !== (operation === "start" ? "stopped" : "running")) return;
  if (item === mongoDatabases.value) mongoDatabases.value = undefined;
  else if (item === rabbitQueues.value) rabbitQueues.value = undefined;
  else if (item === elasticSnapshotProject.value) closeElasticSnapshots();
  else return;
  appProjectService(current, operation);
}

function appProjectLogs(project: DockerProject | undefined) {
  if (project && !busy.value && !inventoryState.value.projects) void showProjectLogs(project);
}

function openOpenLiteSpeedManagement(item: DockerProject) {
  if (contextCurrent(contextToken()) && isOpenLiteSpeedTemplate(item.template_id) && /^[a-f0-9]{32}$/.test(item.id)) {
    openLiteSpeedID.value = item.id;
  }
}

function openRabbitMigration(item: DockerProject) {
  if (contextCurrent(contextToken()) && isRabbitMQTemplate(item.template_id) && /^[a-f0-9]{32}$/.test(item.id)) {
    rabbitMigration.value = item;
  }
}

function closeElasticSnapshots() {
  elasticPolicy.value = undefined;
  elasticPolicyAction.value = undefined;
  elasticPolicyMessage.value = "";
  elasticIndexOverview.value = undefined;
  elasticIndexPrefix.value = "";
  elasticIndexPage.value = 1;
  elasticIndexError.value = "";
  elasticInventory.value = undefined;
  elasticInventoryCursors.value = [];
  elasticSnapshotProject.value = undefined;
  elasticSnapshotForm.value = { index: "", snapshot: "", restore_index: "", password: "" };
  elasticSnapshotResult.value = "";
  elasticSnapshotMode.value = "create";
  elasticSnapshotSubmitted.value = [];
}

function openElasticSnapshots(item: DockerProject) {
  if (!contextCurrent(contextToken()) || props.canMigrateRabbitMQ !== true ||
      !isElasticsearchSnapshotTemplate(item.template_id) || item.state !== "running" || !/^[a-f0-9]{32}$/.test(item.id)) return;
  closeElasticSnapshots();
  elasticSnapshotProject.value = item;
}

async function loadElasticIndexOverview() {
  const project = elasticSnapshotProject.value;
  const token = contextToken();
  const { password } = elasticSnapshotForm.value;
  const prefix = elasticIndexPrefix.value.trim();
  if (!project || !contextCurrent(token) || props.canMigrateRabbitMQ !== true || busy.value || !password) return;
  elasticIndexOverview.value = undefined;
  elasticIndexPage.value = 1;
  elasticIndexError.value = "";
  if (prefix && !elasticSnapshotName.test(prefix)) {
    elasticIndexError.value = "索引前缀只能包含小写字母、数字、连字符和下划线，且须以字母或数字开头";
    return;
  }
  const current = () => elasticSnapshotProject.value === project && props.canMigrateRabbitMQ === true;
  const api = contextAPI(token, current);
  const ticket = startBusy();
  try {
    const overview = await api<ElasticIndexOverview>(
      `/docker/projects/${project.id}/elasticsearch-indexes/overview`, "POST", { password, prefix },
    );
    if (overview.project_id !== project.id) throw new Error("索引概览与当前项目不一致");
    elasticIndexOverview.value = overview;
  } catch (error) {
    if (contextCurrent(token) && current() && !(error instanceof ObsoleteContext)) {
      elasticIndexError.value = error instanceof Error ? error.message : "无法读取索引概览";
    }
  } finally {
    finishBusy(token, ticket);
  }
}

async function loadElasticSnapshotInventory(direction: "first" | "next" | "previous" = "first") {
  const project = elasticSnapshotProject.value;
  const token = contextToken();
  const password = elasticSnapshotForm.value.password;
  const cursors = elasticInventoryCursors.value;
  const cursor = direction === "next" ? elasticInventory.value?.next :
    direction === "previous" ? cursors.at(-2) : "";
  if (!project || !contextCurrent(token) || props.canMigrateRabbitMQ !== true || busy.value || !password || (direction === "next" && !cursor) || (direction === "previous" && cursors.length < 2)) return;
  const current = () => elasticSnapshotProject.value === project && props.canMigrateRabbitMQ === true;
  const api = contextAPI(token, current);
  const ticket = startBusy();
  elasticSnapshotResult.value = "";
  try {
    const page = await api<ElasticSnapshotInventory>(
      `/docker/projects/${project.id}/elasticsearch-snapshots/inventory`, "POST", { password, cursor },
    );
    if (page.project_id !== project.id) throw new Error("快照清单与当前项目不一致");
    elasticInventory.value = page;
    elasticInventoryCursors.value = direction === "next" ? [...cursors, cursor || ""] :
      direction === "previous" ? cursors.slice(0, -1) : [""];
  } catch (error) {
    if (contextCurrent(token) && current() && !(error instanceof ObsoleteContext)) {
      elasticSnapshotStatus.value = "warning";
      elasticSnapshotResult.value = error instanceof Error ? error.message : "无法读取快照清单";
    }
  } finally {
    finishBusy(token, ticket);
  }
}

function selectElasticSnapshot(row: ElasticSnapshotRow) {
  if (busy.value || !row.restorable || !row.indices || row.indices.length !== 1) return;
  elasticSnapshotMode.value = "restore";
  elasticSnapshotForm.value.index = row.indices[0];
  elasticSnapshotForm.value.snapshot = row.snapshot;
  generateElasticRestoreIndex();
}

async function changeElasticPolicy(action: "read" | "save" | "remove") {
  const project = elasticSnapshotProject.value;
  const token = contextToken();
  const form = elasticSnapshotForm.value;
  const { index, password } = form;
  const previous = elasticPolicy.value;
  if (!project || !contextCurrent(token) || props.canMigrateRabbitMQ !== true || busy.value ||
      !elasticSnapshotName.test(index) || !password || (action !== "read" && previous?.index !== index)) return;
  if (action === "save" && !elasticPolicyInputValid.value) return;
  if (action === "remove" && !previous?.revision) return;
  const current = () => elasticSnapshotProject.value === project && props.canMigrateRabbitMQ === true;
  const api = contextAPI(token, current);
  const ticket = startBusy();
  elasticPolicyAction.value = undefined;
  elasticPolicyMessage.value = "";
  try {
    const result = await api<ElasticPolicy>(`/docker/projects/${project.id}/elasticsearch-policies/${action}`, "POST", {
      index, password,
      ...(action !== "read" && previous?.revision ? { revision: previous.revision } : {}),
      ...(action === "save" ? { settings: { ...elasticPolicySettings.value } } : {}),
    });
    if (result.project_id !== project.id || result.index !== index) throw new Error("快照策略与当前项目或索引不一致");
    elasticPolicy.value = result;
    elasticPolicySettings.value = result.settings ? { ...result.settings } :
      { daily_time: "01:30", expire_days: 30, min_count: 3, max_count: 30 };
    if (action === "save") elasticPolicyMessage.value = "快照策略已保存。";
    if (action === "remove") elasticPolicyMessage.value = "已停止自动创建和保留清理。";
  } catch (error) {
    if (contextCurrent(token) && current() && !(error instanceof ObsoleteContext)) {
      elasticPolicy.value = undefined;
      elasticPolicyMessage.value = error instanceof Error ? error.message : "快照策略结果待核对";
    }
  } finally {
    form.password = "";
    finishBusy(token, ticket);
  }
}

function elasticSnapshotStarted(milliseconds: number) {
  return milliseconds > 0 ? new Date(milliseconds).toLocaleString() : "—";
}

async function submitElasticSnapshot(observe = false) {
  const item = elasticSnapshotProject.value;
  const token = contextToken();
  if (!item || !contextCurrent(token) || props.canMigrateRabbitMQ !== true || busy.value ||
      !(observe ? elasticSnapshotValid : canSubmitElasticSnapshot).value) return;
  const mode = elasticSnapshotMode.value;
  const action = observe ? "status" : mode;
  const form = elasticSnapshotForm.value;
  const body = {
    index: form.index, snapshot: form.snapshot, password: form.password,
    ...(mode === "restore" ? { restore_index: form.restore_index } : {}),
  };
  const current = () => elasticSnapshotProject.value === item && props.canMigrateRabbitMQ === true;
  const api = contextAPI(token, current);
  const ticket = startBusy();
  elasticSnapshotResult.value = "";
  if (!observe) elasticSnapshotSubmitted.value.push(elasticSnapshotOperation.value);
  try {
    const result = await api<{
      project_id: string; index: string; snapshot: string; restore_index?: string; state: string;
    }>(`/docker/projects/${item.id}/elasticsearch-snapshots/${action}`, "POST", body);
    if (result.project_id !== item.id || result.index !== body.index || result.snapshot !== body.snapshot ||
        (result.restore_index || "") !== (body.restore_index || "") ||
        (!observe && result.state !== "accepted") ||
        (observe && !["missing", "running", "complete", "failed"].includes(result.state))) {
      throw new Error("原请求结果无法核对");
    }
    elasticSnapshotStatus.value = "success";
    if (observe) {
      const restoring = mode === "restore";
      const labels: Record<string, string> = {
        missing: restoring ? "尚无恢复目标索引。" : "尚未发现所选快照。",
        running: restoring ? "目标索引的主分片尚未全部就绪。" : "快照正在进行。",
        complete: restoring ? "目标索引的主分片已就绪，请核对内容。" : "所选源索引快照已完成。",
        failed: "原快照失败或不完整。",
      };
      elasticSnapshotStatus.value = result.state === "complete" ? "success" : "warning";
      elasticSnapshotResult.value = labels[result.state];
      return;
    }
    elasticSnapshotResult.value = mode === "create"
      ? `已提交快照 ${body.snapshot}。等待 Elasticsearch 完成后再恢复。`
      : `已提交恢复到 ${body.restore_index}。请在检索接口检查索引及数据。`;
  } catch (error) {
    if (contextCurrent(token) && current() && !(error instanceof ObsoleteContext)) {
      elasticSnapshotStatus.value = "warning";
      elasticSnapshotResult.value = error instanceof Error ? error.message : "原快照请求待核对";
    }
  } finally {
    body.password = "";
    form.password = "";
    finishBusy(token, ticket);
  }
}

function phpMyAdminURL(project: DockerProject): string {
  if (!isPhpMyAdminTemplate(project.template_id) || project.state !== "running" ||
      project.services !== 1 || project.running !== 1 || project.healthy !== 1 ||
      !isComposeHostPort("phpmyadmin", project.host_port)) return "";
  return `http://127.0.0.1:${project.host_port}/`;
}

const projectForm = ref({
  name: "",
  mode: "template",
  templateId: "nginx-static",
  hostPort: "18080",
  compose:
    "services:\n  app:\n    image: alpine:3.22\n    restart: unless-stopped\n",
});
const projectPorts = computed(() => composeHostPortSettings(projectForm.value.templateId));
const bindingForm = ref({ name: "", slug: "", domain: "" });
const networkForm = ref({ name: "", internal: false });
const form = ref({
  name: "",
  image: "",
  restart: "unless-stopped",
  hostPort: "",
  containerPort: "",
  protocol: "tcp",
  command: "",
  environment: "",
});
const pendingCreate=ref<RetainedDockerCreate|null>(null),originalCreateJob=ref<DockerJob|null>(null),createRecoveryError=ref(""),createBlocked=ref(false);
const createActor=()=>(props.access as (AccessPlan & {user_id?:string})|null)?.user_id||"";
let managerEpoch = 0, alive = true, resetting = false, loadSequence = 0, logSequence = 0, credentialSequence = 0, bindingEpoch = 0, projectEpoch=0, busySequence = 0;
const authority = () => JSON.stringify([props.csrf, props.access]);
function contextToken() { return { epoch: managerEpoch, authority: authority() }; }
function contextCurrent(token: ReturnType<typeof contextToken>) {
  return alive && visible.value && Boolean(props.csrf) && canOpenAppModule(props.access, "docker-manager") && token.epoch === managerEpoch && token.authority === authority();
}
class ObsoleteContext extends Error {}
function contextAPI(token: ReturnType<typeof contextToken>, current = () => true) {
  return async <T>(path: string, method?: string, body?: unknown, key?: string): Promise<T> => {
    if (!contextCurrent(token) || !current()) throw new ObsoleteContext();
    const value = await props.api<T>(path, method, body, key);
    if (!contextCurrent(token) || !current()) throw new ObsoleteContext();
    return value;
  };
}
const validVolumeReferenceName = (name: string) => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/.test(name);
const referenceableVolumes = computed(() => volumes.value.filter(item => validVolumeReferenceName(item.Name)));
function openVolumeReference(name: string) {
  if (!contextCurrent(contextToken()) || inventoryState.value.volumes ||
      !referenceableVolumes.value.some(item => item.Name === name)) return;
  volumeReference.value = name;
}
async function volumeReferenceAPI<T>(path: string): Promise<T> {
  const volume = volumeReference.value;
  return contextAPI(contextToken(), () => volume !== "" && volume === volumeReference.value)<T>(path);
}
function startBusy() { busy.value = true; return ++busySequence; }
function finishBusy(token: ReturnType<typeof contextToken>, ticket: number) { if (contextCurrent(token) && ticket === busySequence) busy.value = false; }
function reportError(token: ReturnType<typeof contextToken>, error: unknown) {
  if (contextCurrent(token) && !(error instanceof ObsoleteContext) && error instanceof Error && error.message) ElMessage.error(error.message);
}
function resetManager() {
  if (resetting) return;
  resetting = true;
  try {
    managerEpoch++; loadSequence++; logSequence++; credentialSequence++; bindingEpoch++; busySequence++;
    visible.value = false; inventoryState.value = {}; busy.value = false;
    managedTemplate.value = undefined; hostReview.value = undefined;
    inventorySearch.value = {}; containerStateFilter.value = "all"; portScope.value="all";
    volumeReference.value = ""; hostVolume.value = "";
    overview.value = null; containers.value = []; images.value = []; projects.value = []; networks.value = []; volumes.value = []; templates.value = [];
    credentialsOpen.value = false; clearCredentials(); logsOpen.value = false; logs.value = ""; logsName.value = ""; metricsContainer.value = undefined; rabbitQueues.value = undefined; rabbitMigration.value = undefined;
    mongoDatabases.value = undefined;
    openLiteSpeedID.value = "";
    directAdmin.value=false;phpMyAdminAccessID.value = "";
    legacyPHPID.value = "";
    closeElasticSnapshots();
    createOpen.value = false; projectOpen.value = false; bindingOpen.value = false; networkOpen.value = false; bindingProject.value = null;
    form.value = { name: "", image: "", restart: "unless-stopped", hostPort: "", containerPort: "", protocol: "tcp", command: "", environment: "" };
    projectForm.value = { name: "", mode: "template", templateId: "nginx-static", hostPort: "18080", compose: "" };
    bindingForm.value = { name: "", slug: "", domain: "" }; networkForm.value = { name: "", internal: false };
    pendingCreate.value=null;originalCreateJob.value=null;createRecoveryError.value="";createBlocked.value=false;
    // Already submitted jobs and retained original requests belong to the server/history.
    // Closing this UI must neither cancel them nor discard/replay their request keys.
  } finally { resetting = false; }
}
watch(() => [props.csrf, JSON.stringify(props.access)], resetManager, { flush: "sync" });
watch(visible, value => { if (!value) resetManager(); }, { flush: "sync" });
function clearCredentials() {
  credentials.value = undefined;
  credentialsLoading.value = false;
  credentialsError.value = "";
  passwordVisible.value = false;
}
watch(credentialsOpen, value => {
  if (!value) {
    credentialSequence++;
    clearCredentials();
  }
}, { flush: "sync" });
watch(logsOpen, value => {
  if (value) return;
  logSequence++;
  logs.value = logsName.value = logError.value = "";
  logSource.value = undefined;
  logConfirmed.value = undefined;
  logLoading.value = false;
}, { flush: "sync" });
watch(() => [bindingOpen.value, bindingProject.value?.id], () => { bindingEpoch++; }, { flush: "sync" });
watch(projectOpen,()=>{projectEpoch++;},{flush:"sync"});
watch(elasticSnapshotOperation, () => { elasticSnapshotResult.value = ""; });
onBeforeUnmount(() => { alive = false; resetManager(); });

async function showCredentials(item: DockerProject) {
  const token = contextToken();
  if (!contextCurrent(token) || !isCredentialTemplate(item.template_id)) return;
  clearCredentials();
  credentialsLoading.value = true;
  credentialsOpen.value = true;
  const sequence = ++credentialSequence, current = () => credentialsOpen.value && sequence === credentialSequence;
  try {
    const response = await contextAPI(token, current)<unknown>(`/docker/projects/${item.id}/credentials`, "POST", {});
    if (contextCurrent(token) && current()) credentials.value = readCredentials(item, response);
  } catch {
    if (contextCurrent(token) && current()) credentialsError.value = "无法读取此项目的初始凭据，请重新打开后重试。";
  } finally {
    if (contextCurrent(token) && current()) credentialsLoading.value = false;
  }
}

async function copyCredential(field: "username" | "password") {
  const token = contextToken();
  const sequence = credentialSequence;
  const current = () => contextCurrent(token) && credentialsOpen.value && sequence === credentialSequence;
  const details = credentials.value;
  if (!current() || !details || (field === "password" && !passwordVisible.value)) return;
  try {
    await navigator.clipboard.writeText(details[field]);
    if (current()) ElMessage.success(field === "password" ? "已复制密码" : "已复制用户名");
  } catch {
    if (current()) ElMessage.error("无法访问剪贴板，请手动复制。");
  }
}
const taggedImages = computed(() =>
  images.value
    .flatMap((image) => image.RepoTags || [])
    .filter((name) => name !== "<none>:<none>"),
);
const short = (id: string) => id.replace(/^sha256:/, "").slice(0, 12);
const nameOf = (item: DockerContainer) =>
  item.Names?.[0]?.replace(/^\//, "") || short(item.Id);
function containerPortBinding(port: DockerContainer["Ports"][number]) {
  const target = `${port.PrivatePort}/${port.Type}`;
  if (!port.PublicPort) return `容器端口 ${target}`;
  const host = port.IP?.includes(":") ? `[${port.IP}]` : port.IP;
  const source = host ? `${host}:${port.PublicPort}` : String(port.PublicPort);
  return `${source} → ${target}`;
}
type ContainerAction = "start" | "stop" | "restart" | "pause" | "unpause";

const containerStates = {
  created: { label: "已创建", tone: "info" },
  running: { label: "运行中", tone: "success" },
  paused: { label: "已暂停", tone: "warning" },
  restarting: { label: "重启中", tone: "warning" },
  exited: { label: "已退出", tone: "info" },
  dead: { label: "异常停止", tone: "danger" },
  removing: { label: "正在移除", tone: "warning" },
} as const;

function containerState(item: DockerContainer) {
  if (retainedContainer(item)) return { label: "镜像保留（受保护）", tone: "info" as const };
  if (Object.hasOwn(containerStates, item.State)) return containerStates[item.State as keyof typeof containerStates];
  return { label: "状态未知", tone: "info" as const };
}

function containerActions(item: DockerContainer): ContainerAction[] {
  if (retainedContainer(item)) return [];
  switch (item.State) {
    case "running": return ["stop", "restart", "pause"];
    case "paused": return ["unpause"];
    case "restarting": return ["stop"];
    case "created":
    case "exited": return ["start"];
    default: return [];
  }
}

const containerActionLabels: Record<ContainerAction, { title: string; result: string; tone: "success" | "warning" | "primary" }> = {
  start: { title: "启动", result: "容器已启动", tone: "success" },
  stop: { title: "停止", result: "容器已停止", tone: "warning" },
  restart: { title: "重启", result: "容器已重启", tone: "primary" },
  pause: { title: "暂停", result: "容器已暂停", tone: "warning" },
  unpause: { title: "恢复", result: "容器已恢复", tone: "success" },
};

function canRemoveContainer(item: DockerContainer) {
  return !retainedContainer(item) && ["created", "exited", "dead"].includes(item.State);
}

function retainedContainer(item: DockerContainer) {
  return item.PanelProtected === true || item.Names?.some(name => name.replace(/^\//, "").startsWith("yunzhan-retain-memcached-")) || item.Labels?.["io.yunzhan.owner"] === "yunzhan.memcached-image-retention.v1" || Object.hasOwn(item.Labels || {}, "io.yunzhan.retention-sha256");
}
const retentionWarning = "应用更新原镜像保留锚点必须保持未启动，禁止通用操作或删除";
const bytes = (n: number) =>
  n >= 1073741824
    ? (n / 1073741824).toFixed(1) + " GB"
    : n >= 1048576
      ? (n / 1048576).toFixed(1) + " MB"
      : (n / 1024).toFixed(1) + " KB";
const date = (seconds: number) =>
  formatPanelDateTime(seconds * 1000);

async function load() {
  const token = contextToken(), sequence = ++loadSequence;
  const current = () => contextCurrent(token) && sequence === loadSequence;
  if (!current()) return;
  const api = contextAPI(token, current);
  async function readPart<T>(part: InventoryPart, path: string, apply: (value?: T) => void) {
    inventoryState.value[part] = "loading";
    try {
      const value = await api<T>(path);
      if (!current()) return;
      apply(value);
      delete inventoryState.value[part];
    } catch {
      if (!current()) return;
      apply(undefined);
      inventoryState.value[part] = "unavailable";
    }
  }

  if (managedTemplate.value) {
    await readPart<{ projects: DockerProject[] }>("projects", "/docker/projects", value => { projects.value = value?.projects ?? []; });
    return;
  }
  await Promise.all([
    readPart<Overview>("overview", "/docker", value => { overview.value = value ?? null; }),
    readPart<{ containers: DockerContainer[] }>("containers", "/docker/containers", value => { containers.value = value?.containers ?? []; }),
    readPart<{ images: DockerImage[] }>("images", "/docker/images", value => { images.value = value?.images ?? []; }),
    readPart<{ projects: DockerProject[] }>("projects", "/docker/projects", value => { projects.value = value?.projects ?? []; }),
    readPart<{ networks: DockerNetwork[] }>("networks", "/docker/networks", value => { networks.value = value?.networks ?? []; }),
    readPart<{ volumes: DockerVolume[] }>("volumes", "/docker/volumes", value => { volumes.value = value?.volumes ?? []; }),
    readPart<{ templates: DockerTemplate[] }>("templates", "/docker/templates", value => { templates.value = value?.templates ?? []; }),
  ]);
}

function open(template?: { id: string; target: string; name: string }) {
  if (!alive || !props.csrf || !canOpenAppModule(props.access, "docker-manager")) return;
  resetManager();
  needsReview.value = false;
  managedTemplate.value = template && { ...template };
  tab.value = template ? "projects" : "containers";
  visible.value = true;
  if (!template) restoreCreateRequest();
  const opening = contextToken()
  const choice = managedTemplate.value
  void load().then(() => {
    if (choice?.id === "rabbitmq" && managedTemplate.value === choice && contextCurrent(opening) &&
        !inventoryState.value.projects && !busy.value && !rabbitQueues.value && visibleProjects.value.length === 1) {
      openRabbitQueues(visibleProjects.value[0]);
      return;
    }
    if (choice?.id !== "phpmyadmin" || managedTemplate.value !== choice ||
        !contextCurrent(opening) || inventoryState.value.projects || busy.value || phpMyAdminAccessID.value) return
    if (visibleProjects.value.length === 1) {openPhpMyAdminAccess(visibleProjects.value[0]);directAdmin.value=!!phpMyAdminAccessID.value}
  });
}
function openHostReview(packageVersion: string, engineVersion?: string) {
  if (!alive || !props.csrf || !canOpenAppModule(props.access, "docker-manager")) return;
  resetManager();
  hostReview.value = { packageVersion, engineVersion };
  visible.value = true;
  void load();
}
async function openTemplate(templateId: string) {
  if (!alive || !props.csrf || !canOpenAppModule(props.access, "docker-manager")) return;
  hostReview.value = undefined;
  managedTemplate.value = undefined;
  visible.value = true;
  const token = contextToken();
  await load();
  if (!contextCurrent(token)) return;
  if (inventoryState.value.templates || inventoryState.value.containers) {
    ElMessage.error("应用模板或容器端口清单尚未核对，请刷新后重试");
    return;
  }
  const template = templates.value.find((item) => item.id === templateId);
  if (!template || template.compatibility_detail) {
    ElMessage.error(template?.compatibility_detail || "应用模板暂不可用");
    return;
  }
  newProject();
  if (pendingCreate.value || createBlocked.value) return;
  projectForm.value.templateId = templateId;
  const occupied = new Set(containers.value.flatMap((item) => item.Ports?.map((port) => port.PublicPort) || []));
  const ports = composeHostPortSettings(templateId);
  let port = ports.preferred;
  while (port <= ports.max && (occupied.has(port) || (ports.usesNextPort && occupied.has(port + 1)))) port++;
  projectForm.value.hostPort = port <= ports.max ? String(port) : "";
  projectOpen.value = true;
}
if (props.embedded) onMounted(() => open());
defineExpose({ open, openTemplate, openHostReview, refresh: load });

async function waitJob(job: DockerJob, token: ReturnType<typeof contextToken>, compose = false, expectedProject?: string) {
  const api = contextAPI(token);
  const id = job?.job_id, project = job?.project_id;
  function validate(value: DockerJob) {
    if (!value || !/^[a-f0-9]{32}$/.test(id || "") || value.job_id !== id || (value.kind || "") !== (compose ? "compose" : "") ||
      compose && (!/^[a-f0-9]{32}$/.test(project || "") || value.project_id !== project || expectedProject !== undefined && value.project_id !== expectedProject) ||
      !compose && value.project_id !== undefined && value.project_id !== "")
      throw new Error("Docker 任务身份无法核对；请在任务列表核对原任务，未自动重发");
    if (!["queued", "running", "succeeded", "failed"].includes(value.state) || value.error !== undefined && (typeof value.error !== "string" || value.error.length > 4096) ||
      value.state !== "failed" && Boolean(value.error))
      throw new Error("Docker 任务状态无法核对；保留原任务，未自动重发");
  }
  validate(job);
  const deadline = Date.now() + 20 * 60 * 1000;
  while (["queued", "running"].includes(job.state) && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 900));
    job = await api<DockerJob>(`/docker/job-observations/${id}`);
    validate(job);
  }
  if (!contextCurrent(token)) throw new ObsoleteContext();
  if (job.state !== "succeeded")
    throw new Error(job.error || "Docker 作业未完成");
  return job;
}
async function pull(initial = "") {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token);
  let image = "";
  try {
    const result = await ElMessageBox.prompt(
      "输入完整镜像名称与标签，例如 alpine:3.22。拉取过程在后台执行。",
      "拉取镜像",
      {
        inputValue: initial, inputPlaceholder: "alpine:3.22",
        confirmButtonText: "开始拉取",
        cancelButtonText: "取消",
        inputValidator: (value: string) => !!value.trim() || "请输入镜像名称",
      },
    );
    if (!contextCurrent(token)) return;
    image = result.value.trim();
  } catch {
    return;
  }
  const ticket = startBusy();
  try {
    let job = await api<DockerJob>("/docker/jobs", "POST", {
      action: "pull",
      image,
    });
    job = await waitJob(job, token);
    if (!contextCurrent(token)) return;
    ElMessage.success(`镜像 ${job.image} 已拉取`);
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
function newContainer() {
  form.value = {
    name: "",
    image: taggedImages.value[0] || "",
    restart: "unless-stopped",
    hostPort: "",
    containerPort: "",
    protocol: "tcp",
    command: "",
    environment: "",
  };
  createOpen.value = true;
}
function parseEnvironment() {
  return form.value.environment
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const i = line.indexOf("=");
      if (i < 1) throw new Error(`环境变量格式错误：${line}`);
      return { name: line.slice(0, i), value: line.slice(i + 1) };
    });
}
async function createContainer() {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token);
  const ticket = startBusy();
  try {
    const ports = [];
    if (form.value.hostPort || form.value.containerPort) {
      if (!form.value.hostPort || !form.value.containerPort)
        throw new Error("主机端口与容器端口需要同时填写");
      ports.push({
        host_port: Number(form.value.hostPort),
        container_port: Number(form.value.containerPort),
        protocol: form.value.protocol,
      });
    }
    const command = form.value.command.trim()
      ? ["sh", "-c", form.value.command.trim()]
      : [];
    const name = form.value.name.trim();
    let job = await api<DockerJob>("/docker/jobs", "POST", {
      action: "create",
      image: form.value.image.trim(),
      name,
      restart: form.value.restart,
      ports,
      environment: parseEnvironment(),
      command,
    });
    job = await waitJob(job, token);
    if (!contextCurrent(token)) return;
    createOpen.value = false;
    ElMessage.success(`容器 ${name} 已创建`);
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
async function action(
  item: DockerContainer,
  actionName: ContainerAction,
) {
  if (retainedContainer(item)) { ElMessage.warning(retentionWarning); return; }
  if (busy.value || !containerActions(item).includes(actionName) || !/^[a-f0-9]{64}$/.test(item.Id)) return;
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token);
  const ticket = startBusy();
  try {
    await api(`/docker/containers/${item.Id}/${actionName}`, "POST", {});
    if (!contextCurrent(token)) return;
    ElMessage.success(containerActionLabels[actionName].result);
    await load();
  } catch (e) {
    reportError(token, e);
    if (contextCurrent(token)) await load();
  } finally {
    finishBusy(token, ticket);
  }
}
async function openLogs(kind: "containers" | "projects", id: string, name: string) {
  if (!contextCurrent(contextToken())) return;
  const length = kind === "containers" ? 64 : 32;
  if (!/^[a-f0-9]+$/.test(id) || id.length !== length) return;
  logSource.value = { kind, id };
  logDraft.value = { start: "", end: "", tail: 200 };
  logsName.value = name;
  logsOpen.value = true;
  await refreshLogs();
}
async function refreshLogs() {
  const token = contextToken();
  const source = logSource.value;
  const query = logQuery.value;
  if (!contextCurrent(token) || !source || !query || !logsOpen.value) return;
  const queryKey = JSON.stringify(query);
  const params = new URLSearchParams();
  if (source.kind === "containers") {
    if (query.since) params.set("since", String(query.since));
    if (query.until) params.set("until", String(query.until));
    if (query.tail !== 200) params.set("tail", String(query.tail));
  }
  logs.value = logError.value = "";
  logConfirmed.value = undefined;
  logLoading.value = true;
  const sequence = ++logSequence;
  const current = () => logsOpen.value && sequence === logSequence;
  const api = contextAPI(token, current);
  const ticket = startBusy();
  try {
    const suffix = params.size ? "?" + params.toString() : "";
    const data = await api<{ logs: string; container_id?: string; query?: typeof query }>(
      `/docker/${source.kind}/${source.id}/logs${suffix}`,
    );
    if (typeof data?.logs !== "string" ||
        source.kind === "containers" && (params.size || data.container_id !== undefined) &&
        (data.container_id !== source.id || data.query?.since !== query.since ||
         data.query?.until !== query.until || data.query?.tail !== query.tail))
      throw new Error("日志回执与所选容器或查询条件不一致，请重新读取。");
    logs.value = data.logs;
    logConfirmed.value = queryKey;
  } catch (cause) {
    if (current() && !(cause instanceof ObsoleteContext))
      logError.value = cause instanceof Error ? cause.message : String(cause);
  } finally {
    if (current()) logLoading.value = false;
    finishBusy(token, ticket);
  }
}
async function showLogs(item: DockerContainer) {
  await openLogs("containers", item.Id, nameOf(item));
}
function downloadLogs() {
  if (!canDownloadLogs.value || !contextCurrent(contextToken()) || !logSource.value) return;
  const link = document.createElement("a");
  const href = URL.createObjectURL(new Blob([logs.value], { type: "text/plain;charset=utf-8" }));
  link.href = href;
  link.download = `docker-${logSource.value.id.slice(0, 12)}.log`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}
async function removeContainer(item: DockerContainer) {
  if (retainedContainer(item)) { ElMessage.warning(retentionWarning); return; }
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token); let ticket = 0;
  if (!canRemoveContainer(item)) {
    ElMessage.warning("请确认容器已停止，再执行删除");
    return;
  }
  const id = short(item.Id);
  try {
    const result = await ElMessageBox.prompt(
      `请输入容器 ID ${id} 确认删除。`,
      "删除容器",
      {
        inputPlaceholder: id,
        inputValidator: (value: string) => value === id || "容器 ID 不匹配",
        confirmButtonText: "永久删除",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    if (!contextCurrent(token)) return;
    ticket = startBusy();
    await api(`/docker/containers/${item.Id}`, "DELETE", {
      confirm_id: result.value,
    });
    ElMessage.success("容器已删除");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
async function removeImage(item: DockerImage) {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token); let ticket = 0;
  const id = short(item.Id);
  try {
    const result = await ElMessageBox.prompt(
      `请输入镜像 ID ${id} 确认删除。被容器引用时会拒绝。`,
      "删除镜像",
      {
        inputPlaceholder: id,
        inputValidator: (value: string) => value === id || "镜像 ID 不匹配",
        confirmButtonText: "永久删除",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    if (!contextCurrent(token)) return;
    ticket = startBusy();
    await api(
      `/docker/images/${item.Id.replace(/^sha256:/, "")}`,
      "DELETE",
      { confirm_id: result.value },
    );
    ElMessage.success("镜像已删除");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}

function newProject() {
  restoreCreateRequest();
  if(pendingCreate.value||createBlocked.value){projectOpen.value=true;return;}
  projectForm.value = {
    name: "",
    mode: "template",
    templateId: templates.value.find((item) => !item.compatibility_detail)?.id || "nginx-static",
    hostPort: "18080",
    compose:
      "services:\n  app:\n    image: alpine:3.22\n    restart: unless-stopped\n",
  };
  projectOpen.value = true;
}
async function createProject() {
  const token = contextToken(),epoch=projectEpoch; if (!contextCurrent(token)||!projectOpen.value||busy.value) return;
  restoreCreateRequest();if(pendingCreate.value||createBlocked.value)return;
  const { mode, templateId, hostPort } = projectForm.value;
  if (mode === "template" && !isComposeHostPort(templateId, Number(hostPort))) {
    ElMessage.error(`请输入 1024–${composeHostPortSettings(templateId).max} 之间的本机端口。`);
    return;
  }
  const current=()=>projectOpen.value&&projectEpoch===epoch;
  const api = contextAPI(token,current);
  const ticket = startBusy();
  try {
    const body =
      projectForm.value.mode === "template"
        ? {
            name: projectForm.value.name.trim(),
            template_id: projectForm.value.templateId,
            host_port: Number(projectForm.value.hostPort),
            compose: "",
          }
        : {
            name: projectForm.value.name.trim(),
            template_id: "",
            host_port: 0,
            compose: projectForm.value.compose,
          };
    const actor=createActor(),storageKey=dockerCreateStorageKey(actor);
    if(!storageKey)throw new Error("无法核对创建请求所属账户，未提交");
    const fingerprint=await dockerCreateFingerprint(body);
    if(!contextCurrent(token)||!current())return;
    const retained:RetainedDockerCreate={format:1,actor,key:randomId(),fingerprint};
    sessionStorage.setItem(storageKey,JSON.stringify(retained));
    pendingCreate.value=retained;originalCreateJob.value=null;createRecoveryError.value="";
    const completed=await waitJob(await api<DockerJob>("/docker/projects", "POST", body,retained.key), token, true);
    if (!contextCurrent(token)||!current()) return;
    finishCreateRequest(retained,completed);
    projectOpen.value = false;
    ElMessage.success(`Compose 项目 ${body.name} 已创建并启动`);
    await load();
  } catch (e) {
    if(contextCurrent(token)&&current()&&!(e instanceof ObsoleteContext))createRecoveryError.value=(e instanceof Error?e.message:"创建结果未确认；请只核对原任务").slice(0,4096);
    if(contextCurrent(token)&&current()&&(e as {status?:number;requestNotAccepted?:boolean})?.status===400&&(e as {requestNotAccepted?:boolean})?.requestNotAccepted===true){
      const retained=pendingCreate.value,key=dockerCreateStorageKey(createActor());
      if(retained&&retained.actor===createActor()&&sessionStorage.getItem(key)===JSON.stringify(retained)){sessionStorage.removeItem(key);pendingCreate.value=null;}
    }
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
function restoreCreateRequest(){
  const actor=createActor(),key=dockerCreateStorageKey(actor);
  if(!key){createBlocked.value=true;createRecoveryError.value="无法核对原请求所属账户，未提交创建";return;}
  try{
    const raw=sessionStorage.getItem(key),retained=readDockerCreateRequest(raw,actor);
    if(raw&&!retained){createBlocked.value=true;createRecoveryError.value="原创建请求记录无法核对；未覆盖记录或重新创建";return;}
    pendingCreate.value=retained;createBlocked.value=false;
  }catch{createBlocked.value=true;createRecoveryError.value="浏览器无法保留原始创建请求，未提交创建";}
}
function finishCreateRequest(retained:RetainedDockerCreate,job:DockerJob){
  if(createActor()!==retained.actor||pendingCreate.value?.key!==retained.key||job.kind!=="compose"||!/^[a-f0-9]{32}$/.test(job.job_id)||!/^[a-f0-9]{32}$/.test(job.project_id||"")||!["succeeded","failed"].includes(job.state))throw new Error("原始创建完成回执无法核对，未清除原请求");
  const key=dockerCreateStorageKey(retained.actor),raw=sessionStorage.getItem(key);
  if(raw!==JSON.stringify(retained))throw new Error("原创建请求记录已改变，未清除其他请求");
  sessionStorage.removeItem(key);pendingCreate.value=null;originalCreateJob.value=null;createRecoveryError.value="";createBlocked.value=false;
}
async function checkOriginalCreate(){
  const token=contextToken(),retained=pendingCreate.value;
  if(!retained||!contextCurrent(token)||busy.value||retained.actor!==createActor())return;
  const current=()=>pendingCreate.value?.key===retained.key&&createActor()===retained.actor,api=contextAPI(token,current),ticket=startBusy();
  try{
    const out=await api<{found:boolean;job_id?:string;project_id?:string;pending?:boolean;job?:DockerJob;error?:string}>("/docker/project-requests/"+retained.key);
    if(out?.found===false){createRecoveryError.value="尚未发现原请求回执；未重发请求，请核对后台任务";return;}
    if(out?.found!==true||!/^[a-f0-9]{32}$/.test(out.job_id||"")||!/^[a-f0-9]{32}$/.test(out.project_id||""))throw new Error("原创建请求身份无法核对，未重新创建");
    if(out.pending===true&&!out.job){createRecoveryError.value="原请求已保存，执行状态尚未确认；未重新创建";return;}
    const job=out.job;
    if(!job||job.job_id!==out.job_id||job.project_id!==out.project_id||job.kind!=="compose"||!["queued","running","succeeded","failed"].includes(job.state)||job.state!=="failed"&&Boolean(job.error))throw new Error("原创建任务回执无法核对，未重新创建");
    originalCreateJob.value=job;
    if(job.state==="succeeded"){
      finishCreateRequest(retained,job);projectOpen.value=false;ElMessage.success("已核对原始创建任务成功，未重复提交");await load();
    }else createRecoveryError.value=job.state==="failed"?(job.error||"原任务失败，保留原回执"): "原始创建任务仍在执行；仅核对，不重新提交";
  }catch(e){if(contextCurrent(token)&&current()&&!(e instanceof ObsoleteContext))createRecoveryError.value=(e instanceof Error?e.message:"原任务暂时无法核对").slice(0,4096);reportError(token,e);}
  finally{finishBusy(token,ticket);}
}
function acknowledgeFailedCreate(){
  const retained=pendingCreate.value,job=originalCreateJob.value;
  if(!retained||!job||job.state!=="failed"||!contextCurrent(contextToken())||busy.value)return;
  try{finishCreateRequest(retained,job);newProject();}catch(e){reportError(contextToken(),e);}
}
function openBinding(item: DockerProject) {
  if (!contextCurrent(contextToken())) return;
  bindingProject.value = item;
  const slug = item.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-|-$/g, "").slice(0, 32);
  bindingForm.value = { name: item.name + " 网站", slug: /^[a-z][a-z0-9-]{2,31}$/.test(slug) ? slug : "wordpress-site", domain: "" };
  bindingOpen.value = true;
}
async function bindProjectSite() {
  const token = contextToken(), epoch = bindingEpoch;
  const item = bindingProject.value;
  const current = () => bindingOpen.value && bindingProject.value?.id === item?.id && epoch === bindingEpoch;
  if (!item || !contextCurrent(token) || !current()) return;
  const api = contextAPI(token, current), ticket = startBusy();
  try {
    const body = { ...bindingForm.value, domain: bindingForm.value.domain.trim().toLowerCase() };
    const signature = JSON.stringify([item.id, body]);
    const stored = sessionStorage.getItem("panel-pending-app-site");
    let pending: { signature: string; key: string } | null = null;
    try { pending = stored ? JSON.parse(stored) : null; } catch { /* Ignore stale browser state. */ }
    const key = pending?.signature === signature ? pending.key : randomId();
    const retainedRequest = JSON.stringify({ signature, key });
    sessionStorage.setItem("panel-pending-app-site", retainedRequest);
    const result = await api<{ job_id: string }>(`/docker/projects/${item.id}/sites`, "POST", body, key);
    if (!/^[a-f0-9]{32}$/.test(result?.job_id || "")) throw new Error("网站创建任务身份无法核对；保留原请求，未自动重发");
    const deadline = Date.now() + 3 * 60 * 1000;
    let state = "queued", error = "", siteID = "";
    while (["queued", "running"].includes(state) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 900));
      const job = await api<{ id: string; site_id: string; kind: string; state: string; error: string }>(`/jobs/${result.job_id}`);
      if (!job || job.id !== result.job_id || job.kind !== "create_site" || !/^[a-f0-9]{32}$/.test(job.site_id || "") || siteID && job.site_id !== siteID)
        throw new Error("网站创建任务身份无法核对；保留原请求，未自动重发");
      if (!["queued", "running", "succeeded", "failed", "needs_attention"].includes(job.state) || typeof job.error !== "string" || ["queued", "running", "succeeded"].includes(job.state) && job.error !== "")
        throw new Error("网站创建任务状态无法核对；保留原请求，未自动重发");
      siteID = job.site_id;
      state = job.state;
      error = job.error;
    }
    if (state !== "succeeded") throw new Error(error || "网站创建任务尚未确认成功，请在任务列表核对原任务；保留原请求，未自动重发");
    if (sessionStorage.getItem("panel-pending-app-site") === retainedRequest) sessionStorage.removeItem("panel-pending-app-site");
    bindingOpen.value = false;
    ElMessage.success(`网站 ${body.domain} 已绑定，域名请解析到本机并在网站设置中启用公网入口`);
  } catch (e) {
    if (current()) reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
async function projectAction(
  item: DockerProject,
  actionName: "start" | "stop" | "restart" | "update",
) {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token);
  const ticket = startBusy();
  try {
    const job = await api<DockerJob>(
      `/docker/projects/${item.id}/${actionName}`,
      "POST",
      {},
    );
    await waitJob(job, token, true, item.id);
    if (!contextCurrent(token)) return;
    ElMessage.success(
      {
        start: "项目已启动",
        stop: "项目已停止",
        restart: "项目已重启",
        update: "镜像已更新并重新部署",
      }[actionName],
    );
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
async function showProjectLogs(item: DockerProject) {
  await openLogs("projects", item.id, item.name);
}
async function removeProject(item: DockerProject) {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token); let ticket = 0;
  try {
    const result = await ElMessageBox.prompt(
      `请输入项目名称 ${item.name} 确认删除。命名卷和镜像会保留。`,
      "删除 Compose 项目",
      {
        inputPlaceholder: item.name,
        inputValidator: (value: string) =>
          value === item.name || "项目名称不匹配",
        confirmButtonText: "删除项目",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    if (!contextCurrent(token)) return;
    ticket = startBusy();
    await waitJob(
      await api<DockerJob>(`/docker/projects/${item.id}`, "DELETE", {
        confirm_name: result.value,
      }),
      token,
      true,
      item.id,
    );
    if (!contextCurrent(token)) return;
    ElMessage.success("项目已删除，命名卷和镜像已保留");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
function newNetwork() {
  networkForm.value = { name: "", internal: false };
  networkOpen.value = true;
}
async function createNetwork() {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token);
  const ticket = startBusy();
  try {
    await api("/docker/networks", "POST", { ...networkForm.value });
    networkOpen.value = false;
    ElMessage.success("Docker 网络已创建");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
async function createVolume() {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token); let ticket = 0;
  try {
    const result = await ElMessageBox.prompt(
      "输入新卷名称。卷由 local 驱动创建。",
      "创建 Docker 卷",
      {
        inputPlaceholder: "例如 app-data",
        confirmButtonText: "创建",
        cancelButtonText: "取消",
        inputValidator: (value: string) => !!value.trim() || "请输入卷名称",
      },
    );
    if (!contextCurrent(token)) return;
    ticket = startBusy();
    await api("/docker/volumes", "POST", { name: result.value.trim() });
    ElMessage.success("Docker 卷已创建");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
const managed = (labels: Record<string, string> | null) =>
  labels?.["com.yunzhan.panel.managed"] === "true";
const composeProjectOf = (labels: Record<string, string> | null) =>
  labels?.["com.docker.compose.project"] || "";
const orphanComposeVolume = (item: DockerVolume) => {
  const project = composeProjectOf(item.Labels);
  return (
    /^panel_[a-f0-9]{12}$/.test(project) &&
    !projects.value.some((candidate) => candidate.engine_name === project)
  );
};
const deletableVolume = (item: DockerVolume) =>
  managed(item.Labels) || orphanComposeVolume(item);
async function removeNetwork(item: DockerNetwork) {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token); let ticket = 0;
  try {
    const result = await ElMessageBox.prompt(
      `请输入网络名称 ${item.Name} 确认删除。`,
      "删除 Docker 网络",
      {
        inputPlaceholder: item.Name,
        inputValidator: (value: string) =>
          value === item.Name || "网络名称不匹配",
        confirmButtonText: "永久删除",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    if (!contextCurrent(token)) return;
    ticket = startBusy();
    await api(`/docker/networks/${item.Id}`, "DELETE", {
      confirm_name: result.value,
    });
    ElMessage.success("Docker 网络已删除");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
async function removeVolume(item: DockerVolume) {
  const token = contextToken(); if (!contextCurrent(token)) return;
  const api = contextAPI(token); let ticket = 0;
  try {
    const result = await ElMessageBox.prompt(
      `请输入卷名称 ${item.Name} 确认删除。被容器引用时会拒绝。`,
      "删除 Docker 卷",
      {
        inputPlaceholder: item.Name,
        inputValidator: (value: string) =>
          value === item.Name || "卷名称不匹配",
        confirmButtonText: "永久删除",
        cancelButtonText: "取消",
        type: "warning",
      },
    );
    if (!contextCurrent(token)) return;
    ticket = startBusy();
    await api(`/docker/volumes/${item.Name}`, "DELETE", {
      confirm_name: result.value,
    });
    ElMessage.success("Docker 卷已删除");
    await load();
  } catch (e) {
    reportError(token, e);
  } finally {
    finishBusy(token, ticket);
  }
}
</script>

<template>
  <component :is="embedded ? 'section' : ElDialog"
    v-model="visible"
    :title="hostReview ? 'Docker 宿主核对' : managedTemplate ? managedTemplate.name + ' 管理' : 'Docker 管理'"
    top="5vh" width="min(1260px, 96vw)"
    :close-on-click-modal="false"
    class="docker-dialog app-management-surface" :class="{ 'panel-card docker-workspace': embedded, 'stack-underlay': directAdmin && phpMyAdminAccess }"
  >
    <section v-if="embedded && !overview?.active" class="docker-install">
      <Box aria-hidden="true"/>
      <h2>{{ inventoryState.overview === 'loading' ? '正在核对 Docker 引擎' : installable ? '安装 Docker' : registered ? 'Docker 已安装，引擎暂不可用' : '无法核对 Docker 引擎' }}</h2>
      <p>应用模板 · 容器管理 · 镜像 · Compose 编排 · 网络 · 存储卷</p>
      <p v-if="installable">通过软件商店核验安装包签名，安装 Docker Engine 和 Compose。</p>
      <p v-else-if="inventoryState.overview!=='loading'">请检查服务状态和当前账号权限，避免重复安装。</p>
      <el-button v-if="installable" type="primary" :disabled="!!inventoryState.overview && inventoryState.overview==='loading'" @click="emit('install')">立即安装</el-button>
      <el-button :loading="inventoryState.overview==='loading'" @click="emit('recheck');load()">重新检测</el-button>
    </section>
    <template v-else-if="hostReview">
      <div class="docker-summary">
        <div>
          <span>当前运行的 Engine</span>
          <strong>{{ inventoryState.overview || !overview?.available || !overview.active ? "待核对" : overview.version }}</strong>
          <small v-if="!inventoryState.overview && overview?.architecture">{{ overview.architecture }}</small>
        </div>
        <div>
          <span>目标 Engine</span><strong>{{ hostReview.engineVersion || "待核对" }}</strong>
          <small>签名应用包 {{ hostReview.packageVersion }}</small>
        </div>
        <div>
          <span>运行中的容器</span>
          <strong>{{ inventoryState.overview || !overview?.available || !overview.active ? "待核对" : overview.running }}</strong>
          <small v-if="!inventoryState.overview && overview?.available && overview.active">共 {{ overview.containers }} 个容器</small>
        </div>
        <div>
          <span>Compose 项目 / 数据卷</span>
          <strong>{{ inventoryState.projects ? "待核对" : projects.length }} / {{ inventoryState.volumes ? "待核对" : volumes.length }}</strong>
          <small v-if="!inventoryState.overview && overview?.storage_driver">{{ overview.storage_driver }}</small>
        </div>
      </div>
      <el-alert v-if="inventoryFailures.length" :title="inventoryFailures.join('、') + '读取失败'" type="warning" :closable="false" />
      <div class="docker-toolbar">
        <el-button :icon="Refresh" :disabled="inventoryParts.some(part => inventoryState[part] === 'loading')" @click="load">刷新清单</el-button>
        <div v-if="referenceableVolumes.length && !inventoryState.volumes" class="host-volume-reference">
          <label>
            数据卷
            <select v-model="hostVolume">
              <option value="">请选择数据卷</option>
              <option v-for="item in referenceableVolumes" :key="item.Name" :value="item.Name">{{ item.Name }}</option>
            </select>
          </label>
          <el-button :disabled="!hostVolume || !referenceableVolumes.some(item => item.Name === hostVolume)"
            @click="openVolumeReference(hostVolume)">查看卷引用</el-button>
        </div>
      </div>
    </template>
    <template v-else>
    <section v-if="!managedTemplate" class="engine-strip">
      <div><strong>Docker Engine {{overview?.version || '—'}}</strong>
        <el-tag :type="overview?.active && !inventoryState.overview ? 'success' : 'info'">{{ inventoryState.overview || !overview?.available ? '待核对' : overview.active ? '运行中' : '已停止' }}</el-tag>
        <small>{{overview?.architecture}} · API {{overview?.api_version || '—'}} · {{overview?.storage_driver || '—'}} {{overview?.data_root}}</small>
      </div>
      <button v-for="entry in summaryEntries" :key="entry.key" @click="selectSummary(entry.key)">
        {{entry.label}}<strong>{{entry.value}}</strong>
      </button>
    </section>
    <div class="docker-toolbar">
      <el-tabs v-if="!managedTemplate" v-model="tab">
        <el-tab-pane label="容器" name="containers" />
        <el-tab-pane label="应用模板" name="templates" />
        <el-tab-pane label="网站" name="websites" />
        <el-tab-pane label="Compose 项目" name="projects" />
        <el-tab-pane label="容器监控" name="monitor" />
        <el-tab-pane label="端口映射" name="ports" />
        <el-tab-pane label="线上镜像" name="online" />
        <el-tab-pane label="镜像" name="images" />
        <el-tab-pane label="仓库" name="sources" />
        <el-tab-pane label="网络" name="networks" />
        <el-tab-pane label="卷" name="volumes" />
      </el-tabs>
      <div>
        <el-button :icon="Refresh" :disabled="busy" @click="load"
          >刷新</el-button
        >
        <el-button
          v-if="tab === 'images' || tab === 'online'"
          type="primary"
          :icon="Plus"
          :disabled="busy || !!inventoryState[currentPart]"
          @click="pull()"
          >拉取镜像</el-button
        >
        <el-button
          v-if="tab === 'containers'"
          type="primary"
          :icon="Plus"
          :disabled="busy || !!inventoryState.containers || !!inventoryState.images || !images.length"
          data-docker-create
          @click="newContainer"
          >创建容器</el-button
        >
        <el-button
          v-if="tab === 'projects' && !managedTemplate"
          type="primary"
          :icon="Plus"
          :disabled="busy || (!pendingCreate && !!inventoryState.projects)"
          data-compose-create
          @click="newProject"
          >{{ pendingCreate ? "核对原创建" : "创建项目" }}</el-button
        >
        <el-button
          v-if="tab === 'networks'"
          type="primary"
          :icon="Plus"
          :disabled="busy || !!inventoryState[currentPart]"
          @click="newNetwork"
          >创建网络</el-button
        >
        <el-button
          v-if="tab === 'volumes'"
          type="primary"
          :icon="Plus"
          :disabled="busy || !!inventoryState[currentPart]"
          @click="createVolume"
          >创建卷</el-button
        >
      </div>
    </div>
    <el-alert
      v-if="inventoryFailures.length"
      title="部分 Docker 清单暂时不可用"
      :description="inventoryFailures.join('、') + '。可刷新重试。'"
      type="warning"
      :closable="false"
    />
    <div v-if="inventoryState[currentPart] !== 'unavailable'" class="docker-list-filters">
      <el-input
        v-model="inventorySearch[tab]"
        :prefix-icon="Search"
        :placeholder="inventorySearchHint[tab]"
        :aria-label="inventorySearchHint[tab]"
        clearable
        maxlength="256"
      />
      <el-select v-if="tab==='ports'" v-model="portScope" aria-label="绑定范围">
        <el-option label="全部绑定" value="all"/><el-option v-for="k in ['全部接口','回环','指定地址','未知']" :key="k" :label="k" :value="k"/>
      </el-select>
      <el-select v-if="tab === 'containers'" v-model="containerStateFilter" aria-label="容器状态">
        <el-option label="所有状态" value="all" />
        <el-option v-for="(state, value) in containerStates" :key="value" :label="state.label" :value="value" />
      </el-select>
    </div>
    <div v-loading="loading" class="docker-list">
      <p v-if="inventoryState[currentPart] === 'unavailable'" role="status">
        {{ inventoryNames[currentPart] }}清单读取失败，请刷新重试。
      </p>
      <DockerMonitor v-else-if="tab==='monitor' && visible && !loading" :api="contextAPI(contextToken())" :items="monitorItems"
        @inspect="inspectContainer($event)" @logs="inspectContainer($event,true)"/>
      <template v-else-if="tab==='websites'">
        <el-table :data="projects.filter(t=>matchesInventory([t.name,t.site_name,t.template_id]))" empty-text="暂无匹配的编排项目">
          <el-table-column label="项目" prop="name" min-width="170"/>
          <el-table-column label="模板" min-width="166"><template #default="{row}">{{row.template_id || '自定义编排'}}</template></el-table-column>
          <el-table-column label="本机端口" min-width="108"><template #default="{row}">{{row.host_port || '—'}}</template></el-table-column>
          <el-table-column label="网站" min-width="166"><template #default="{row}">{{row.site_name || '未绑定'}}</template></el-table-column>
          <el-table-column label="操作" width="130" fixed="right"><template #default="{row}">
            <el-button v-if="canBindDockerProjectSite(row)" link type="primary" :disabled="busy" @click="openBinding(row)">绑定网站</el-button>
            <el-button v-else link type="primary" @click="inventorySearch.projects=row.id;tab='projects'">查看项目</el-button>
          </template></el-table-column>
        </el-table>
      </template>
      <template v-else-if="tab==='online'">
        <p>列出应用模板引用的镜像。其他镜像可通过“拉取镜像”输入完整名称。</p>
        <el-table :data="templates.filter(t=>t.image && matchesInventory([t.image,t.name]))" empty-text="暂无匹配的模板镜像">
          <el-table-column label="应用" prop="name" min-width="148"/>
          <el-table-column label="镜像引用" prop="image" min-width="240"/>
          <el-table-column label="操作" width="105" fixed="right"><template #default="{row}">
            <el-button link type="primary" :disabled="busy || !!row.compatibility_detail" @click="pull(row.image)">拉取</el-button>
          </template></el-table-column>
        </el-table>
      </template>
      <template v-else-if="tab==='templates'">
        <el-table :data="templates.filter(t=>matchesInventory([t.name,t.image,t.id,t.description]))" empty-text="暂无匹配的应用模板">
          <el-table-column label="应用" min-width="190"><template #default="{row}"><strong>{{row.name}}</strong><div>{{row.description}}</div></template></el-table-column>
          <el-table-column label="镜像" prop="image" min-width="190"/>
          <el-table-column label="容器端口" width="104"><template #default="{row}">{{row.container_port || '—'}}</template></el-table-column>
          <el-table-column label="项目" width="88"><template #default="{row}">{{inventoryState.projects?'—':projects.filter(pr=>pr.template_id===row.id).length}}</template></el-table-column>
          <el-table-column label="操作" width="126" fixed="right"><template #default="{row}">
            <el-button link type="primary" :disabled="busy||!!row.compatibility_detail||!!inventoryState.projects||!!inventoryState.containers" @click="openTemplate(row.id)">创建项目</el-button>
            <small v-if="row.compatibility_detail">{{row.compatibility_detail}}</small>
          </template></el-table-column>
        </el-table>
      </template>
      <template v-else-if="tab==='ports'">
        <p>共 {{mappings.length}} 条已发布映射。绑定全部接口的端口能否从外部访问，取决于主机和上游防火墙。</p>
        <el-table :data="mappings" empty-text="暂无匹配的端口映射">
          <el-table-column label="容器" min-width="160"><template #default="{row}">{{nameOf(row.item)}}</template></el-table-column>
          <el-table-column label="宿主地址 → 容器端口" min-width="230"><template #default="{row}"><code>{{containerPortBinding(row.port)}}</code></template></el-table-column>
          <el-table-column label="绑定范围" width="120"><template #default="{row}"><el-tag :type="row.scope==='全部接口'?'warning':'info'">{{row.scope}}</el-tag></template></el-table-column>
          <el-table-column label="操作" width="120" fixed="right"><template #default="{row}">
            <el-button link type="primary" @click="inspectContainer(row.item.Id)">诊断</el-button>
            <el-button link @click="inspectContainer(row.item.Id,true)">日志</el-button>
          </template></el-table-column>
        </el-table>
      </template>
      <template v-else-if="tab==='sources'">
        <DockerRegistries :api="props.api" :images="images" @pulled="load" />
        <h3>本地镜像来源</h3>
        <el-table :data="imageSources" empty-text="暂无匹配的本地镜像标签">
          <el-table-column label="仓库域名" prop="registry" min-width="160"/>
          <el-table-column label="标签 / 摘要" prop="tag" min-width="215"/>
          <el-table-column label="大小" width="108"><template #default="{row}">{{bytes(row.image.Size)}}</template></el-table-column>
          <el-table-column label="操作" width="108" fixed="right"><template #default="{row}">
            <el-button link type="primary" :disabled="busy||!!inventoryState.containers" @click="newContainer();form.image=row.tag">创建容器</el-button>
          </template></el-table-column>
        </el-table>
      </template>
      <template v-else-if="tab === 'projects'">
        <p v-if="managedTemplate?.id === 'phpmyadmin' && visibleProjects.some(project => phpMyAdminURL(project))">
          管理地址只监听服务器回环端口。远程浏览时，请先将该端口转发到本机，再用数据库账号登录。
        </p>
        <div v-if="managedTemplate && !inventoryState.projects" class="project-summary" aria-label="应用实例汇总">
          <span>实例 <b>{{visibleProjects.length}}</b></span>
          <span>运行中 <b>{{visibleProjects.filter(p=>p.state==='running').length}}</b></span>
          <span>已停止 <b>{{visibleProjects.filter(p=>p.state==='stopped').length}}</b></span>
          <span>运行容器 <b>{{visibleProjects.reduce((n,p)=>n+p.running,0)}}</b></span>
          <el-checkbox v-model="needsReview">仅显示需核对</el-checkbox>
        </div>
        <div class="docker-row project-row docker-columns">
          <span>项目</span><span>服务</span><span>容器</span><span>状态</span
          ><span>操作</span>
        </div>
        <div
          v-for="item in filteredProjects"
          :key="item.id"
          class="docker-row project-row"
          :data-compose-project="item.name"
        >
          <div>
            <strong>{{ item.name }}</strong
            ><small>{{ item.engine_name }} · {{ item.id.slice(0, 12) }}</small><small v-if="item.site_name">网站：{{ item.site_name }}</small>
            <small v-if="phpMyAdminURL(item)"><code>{{ phpMyAdminURL(item) }}</code></small>
            <small v-if="isPhpMyAdminTemplate(item.template_id) && item.mysql_server_id">数据库：云栈 MySQL</small>
          </div>
          <span>{{ item.services }} 个服务</span>
          <span>{{ item.running }} / {{ item.containers }} 运行</span>
          <div>
            <el-tag
              :type="
                item.state === 'running'
                  ? 'success'
                  : item.state === 'stopped'
                    ? 'info'
                    : 'warning'
              "
              size="small"
              >{{
                item.state === "running"
                  ? "运行中"
                  : item.state === "stopped"
                    ? "已停止"
                    : "暂无容器"
              }}</el-tag
            ><small>{{ Number.isSafeInteger(item.healthy) ? item.healthy : "未知" }} / {{ item.services }} 健康检查通过</small><small>{{
              formatPanelDateTime(item.created_at)
            }}</small>
          </div>
          <div class="docker-actions">
            <el-button v-if="isCredentialTemplate(item.template_id) && (!(item.template_id === 'elasticsearch' || isElasticsearchSnapshotTemplate(item.template_id)) || item.initial_credentials)" link type="primary" :disabled="busy" @click="showCredentials(item)">访问凭据</el-button>
            <el-button v-if="isElasticsearchSnapshotTemplate(item.template_id) && canMigrateRabbitMQ" link type="primary"
              :disabled="busy || item.state !== 'running'" @click="openElasticSnapshots(item)">索引快照</el-button>
            <el-button v-if="isRabbitMQTemplate(item.template_id)" link type="primary" :disabled="busy || item.state !== 'running'"
              @click="openRabbitQueues(item)">查看队列</el-button>
            <el-button v-if="isMongoDBTemplate(item.template_id)" link type="primary" :disabled="busy || item.state !== 'running'"
              @click="openMongoDatabases(item)">查看数据库</el-button>
            <el-button v-if="isOpenLiteSpeedTemplate(item.template_id)" link type="primary" :disabled="busy"
              @click="openOpenLiteSpeedManagement(item)">管理 OpenLiteSpeed</el-button>
            <el-button v-if="item.template_id === 'rabbitmq' || item.template_id === 'rabbitmq-440' && canMigrateRabbitMQ" link type="primary"
              :disabled="busy" @click="openRabbitMigration(item)">RabbitMQ 迁移</el-button>
            <el-button v-if="isPhpMyAdminTemplate(item.template_id)" link type="primary"
              :disabled="busy" @click="openPhpMyAdminAccess(item)">管理 phpMyAdmin</el-button>
            <el-button v-if="isLegacyPHP8Template(item.template_id)" link type="primary"
              :disabled="busy" @click="openLegacyPHP(item)">管理 PHP</el-button>
            <el-button
              v-if="canBindDockerProjectSite(item)"
              link
              type="success"
              :disabled="busy"
              @click="openBinding(item)"
              >绑定网站</el-button
            >
            <el-button
              v-if="item.state !== 'running'"
              link
              type="success"
              :disabled="busy || item.state === 'empty'"
              @click="projectAction(item, 'start')"
              >启动</el-button
            >
            <el-button
              v-else
              link
              type="warning"
              :disabled="busy"
              @click="projectAction(item, 'stop')"
              >停止</el-button
            >
            <el-button
              v-if="item.state === 'running'"
              link
              type="primary"
              :disabled="busy"
              @click="projectAction(item, 'restart')"
              >重启</el-button
            >
            <el-button
              link
              type="primary"
              :disabled="busy"
              @click="projectAction(item, 'update')"
              >更新</el-button
            >
            <el-button
              link
              type="primary"
              :icon="Document"
              :disabled="busy"
              @click="showProjectLogs(item)"
              >日志</el-button
            >
            <el-button
              link
              type="danger"
              :icon="Delete"
              :disabled="busy"
              @click="removeProject(item)"
              >删除</el-button
            >
          </div>
        </div>
        <el-empty
          v-if="!loading && !filteredProjects.length"
          :description="inventoryFiltered || (managedTemplate && needsReview) ? '没有匹配的项目' : managedTemplate ? '暂无 ' + managedTemplate.name + ' 实例' : '还没有 Compose 项目，可使用应用模板或受限 Compose 创建'"
          :image-size="72"
        />
      </template>
      <template v-else-if="tab === 'containers'">
        <div class="docker-row docker-columns">
          <span>名称 / ID</span><span>镜像</span><span>端口与网络</span
          ><span>状态</span><span>操作</span>
        </div>
        <div
          v-for="item in filteredContainers"
          :key="item.Id"
          class="docker-row"
          :data-docker-container="nameOf(item)"
        >
          <div>
            <strong>{{ nameOf(item) }}</strong
            ><small>{{ short(item.Id) }}</small>
            <small v-if="retainedContainer(item)">{{ item.PanelProtectionReason || retentionWarning }}</small>
          </div>
          <span :title="item.Image">{{item.Image.split("@sha256:")[0]}}<small v-if="item.Image.includes('@sha256:')">摘要 {{item.Image.split('@sha256:')[1].slice(0,12)}}</small></span>
          <div class="docker-container-addresses">
            <span v-if="!item.Ports?.length">无端口记录</span>
            <code v-for="(port, index) in item.Ports" :key="index">{{ containerPortBinding(port) }}</code>
            <small v-for="(network, name) in item.NetworkSettings?.Networks || {}" :key="name">
              {{ name }}<template v-if="network.IPAddress"> · {{ network.IPAddress }}</template>
              <template v-if="network.GlobalIPv6Address"> · {{ network.GlobalIPv6Address }}</template>
            </small>
          </div>
          <div>
            <el-tag
              :type="containerState(item).tone"
              size="small"
              >{{ containerState(item).label }}</el-tag
            ><small>{{ item.Status }}</small>
          </div>
          <div class="docker-actions">
            <el-button
              v-for="operation in containerActions(item)"
              :key="operation"
              link
              :type="containerActionLabels[operation].tone"
              :icon="operation === 'start' || operation === 'unpause' ? VideoPlay : undefined"
              :disabled="busy || !/^[a-f0-9]{64}$/.test(item.Id)"
              @click="action(item, operation)"
              >{{ containerActionLabels[operation].title }}</el-button
            >
            <el-button link type="primary" :disabled="busy || !/^[a-f0-9]{64}$/.test(item.Id)"
              @click="metricsContainer = item">诊断</el-button>
            <el-button
              link
              type="primary"
              :icon="Document"
              :disabled="busy"
              @click="showLogs(item)"
              >日志</el-button
            >
            <el-button
              link
              type="danger"
              :icon="Delete"
              :disabled="busy || !canRemoveContainer(item)"
              @click="removeContainer(item)"
              >删除</el-button
            >
          </div>
        </div>
        <el-empty
          v-if="!loading && !filteredContainers.length"
          :description="inventoryFiltered ? '没有匹配的容器' : '还没有容器，先拉取镜像并创建容器'"
          :image-size="72"
        />
      </template>
      <template v-else-if="tab === 'images'">
        <div class="docker-row image-row docker-columns">
          <span>仓库标签</span><span>镜像 ID</span><span>大小</span
          ><span>创建时间</span><span>操作</span>
        </div>
        <div
          v-for="item in filteredImages"
          :key="item.Id"
          class="docker-row image-row"
          :data-docker-image="short(item.Id)"
        >
          <div>
            <strong>{{ item.RepoTags?.join(" · ") || "(none)" }}</strong
            ><small>{{ item.RepoDigests?.[0] || "本地镜像" }}</small>
          </div>
          <code>{{ short(item.Id) }}</code
          ><span>{{ bytes(item.Size) }}</span
          ><time>{{ date(item.Created) }}</time>
          <div class="docker-actions">
            <el-button
              link
              type="danger"
              :icon="Delete"
              :disabled="busy"
              @click="removeImage(item)"
              >删除</el-button
            >
          </div>
        </div>
        <el-empty
          v-if="!loading && !filteredImages.length"
          :description="inventoryFiltered ? '没有匹配的镜像' : '还没有镜像'"
          :image-size="72"
        />
      </template>
      <template v-else-if="tab === 'networks'">
        <div class="docker-row resource-row docker-columns">
          <span>网络</span><span>驱动</span><span>范围</span><span>容器</span
          ><span>操作</span>
        </div>
        <div
          v-for="item in filteredNetworks"
          :key="item.Id"
          class="docker-row resource-row"
          :data-docker-network="item.Name"
        >
          <div>
            <strong>{{ item.Name }}</strong
            ><small>{{ short(item.Id) }}</small>
          </div>
          <span
            >{{ item.Driver
            }}<small>{{ item.Internal ? "内部网络" : "普通网络" }}</small></span
          >
          <span>{{ item.Scope }}</span
          ><span>{{ Object.keys(item.Containers || {}).length }}</span>
          <div class="docker-actions">
            <el-tag v-if="!managed(item.Labels)" size="small" type="info"
              >系统</el-tag
            ><el-button
              v-else
              link
              type="danger"
              :icon="Delete"
              :disabled="busy"
              @click="removeNetwork(item)"
              >删除</el-button
            >
          </div>
        </div>
        <el-empty
          v-if="!loading && !filteredNetworks.length"
          :description="inventoryFiltered ? '没有匹配的网络' : '还没有 Docker 网络'"
          :image-size="72"
        />
      </template>
      <template v-else-if="tab === 'volumes'">
        <div class="docker-row resource-row docker-columns">
          <span>卷</span><span>驱动</span><span>范围</span><span>挂载点</span
          ><span>操作</span>
        </div>
        <div
          v-for="item in filteredVolumes"
          :key="item.Name"
          class="docker-row resource-row"
          :data-docker-volume="item.Name"
        >
          <div>
            <strong>{{ item.Name }}</strong
            ><small>{{
              managed(item.Labels) ? "面板创建" : "Compose / 系统资源"
            }}</small>
          </div>
          <span>{{ item.Driver }}</span
          ><span>{{ item.Scope }}</span
          ><code>{{ item.Mountpoint }}</code>
          <div class="docker-actions">
            <el-button v-if="validVolumeReferenceName(item.Name)" link type="primary"
              :disabled="busy || !!inventoryState.volumes" @click="openVolumeReference(item.Name)">使用情况</el-button>
            <el-button
              v-if="deletableVolume(item)"
              link
              type="danger"
              :icon="Delete"
              :disabled="busy"
              @click="removeVolume(item)"
              >删除</el-button
            ><el-tag v-else size="small" type="info">{{
              composeProjectOf(item.Labels) ? "受项目管理" : "系统"
            }}</el-tag>
          </div>
        </div>
        <el-empty
          v-if="!loading && !filteredVolumes.length"
          :description="inventoryFiltered ? '没有匹配的卷' : '还没有 Docker 卷'"
          :image-size="72"
        />
      </template>
    </div>
    </template>
    <template #footer
      ><el-button :disabled="busy" @click="visible = false"
        >关闭</el-button
      ></template
    >
  </component>
  <el-dialog
    v-model="createOpen"
    title="创建容器"
    width="min(700px, 94vw)"
    :close-on-click-modal="false"
  >
    <el-form label-position="top" @submit.prevent="createContainer">
      <div class="docker-form-grid">
        <el-form-item label="容器名称"
          ><el-input
            v-model="form.name"
            maxlength="63"
            placeholder="例如 web-demo"
        /></el-form-item>
        <el-form-item label="镜像"
          ><el-select v-model="form.image" filterable allow-create
            ><el-option
              v-for="image in taggedImages"
              :key="image"
              :label="image"
              :value="image" /></el-select
        ></el-form-item>
        <el-form-item label="重启策略"
          ><el-select v-model="form.restart"
            ><el-option label="除非手动停止" value="unless-stopped" /><el-option
              label="失败时重启"
              value="on-failure" /><el-option
              label="不自动重启"
              value="no" /></el-select
        ></el-form-item>
        <el-form-item label="协议"
          ><el-select v-model="form.protocol"
            ><el-option label="TCP" value="tcp" /><el-option
              label="UDP"
              value="udp" /></el-select
        ></el-form-item>
        <el-form-item label="主机端口（仅监听 127.0.0.1）"
          ><el-input
            v-model="form.hostPort"
            inputmode="numeric"
            placeholder="例如 18080"
        /></el-form-item>
        <el-form-item label="容器端口"
          ><el-input
            v-model="form.containerPort"
            inputmode="numeric"
            placeholder="例如 80"
        /></el-form-item>
      </div>
      <el-form-item label="启动命令（可选）"
        ><el-input v-model="form.command" placeholder="例如 sleep 3600" />
        <div class="form-help">
          命令在容器内通过 sh -c 执行，不挂载宿主机目录。
        </div></el-form-item
      >
      <el-form-item label="环境变量（每行 KEY=value，可选）"
        ><el-input
          v-model="form.environment"
          type="textarea"
          :rows="5"
          spellcheck="false"
      /></el-form-item>
      <el-alert
        title="容器仅支持回环端口映射，禁止挂载宿主机目录、使用特权模式或 Docker Socket。"
        type="info"
        :closable="false"
      />
    </el-form>
    <template #footer
      ><el-button :disabled="busy" @click="createOpen = false">取消</el-button
      ><el-button
        type="primary"
        :loading="busy"
        :disabled="!form.name || !form.image"
        @click="createContainer"
        >创建并启动</el-button
      ></template
    >
  </el-dialog>
  <el-dialog
    v-model="projectOpen"
    title="创建 Compose 项目"
    width="min(780px, 95vw)"
    :close-on-click-modal="false"
  >
    <section v-if="pendingCreate || createBlocked || createRecoveryError" class="docker-create-receipt" role="status">
      <p>{{ createRecoveryError || "已保留原始创建请求；只核对原任务，不重复创建。" }}</p>
      <p v-if="originalCreateJob">原任务：{{ originalCreateJob.job_id }} · {{ originalCreateJob.state }}</p>
      <el-button v-if="pendingCreate" :disabled="busy" @click="checkOriginalCreate">核对原创建任务</el-button>
      <el-button v-if="originalCreateJob?.state === 'failed'" :disabled="busy" @click="acknowledgeFailedCreate">已核对失败，允许新建</el-button>
    </section>
    <el-form label-position="top" :disabled="Boolean(pendingCreate) || createBlocked" @submit.prevent="createProject">
      <div class="docker-form-grid">
        <el-form-item label="项目名称"
          ><el-input
            v-model="projectForm.name"
            maxlength="40"
            placeholder="例如 company-web"
        /></el-form-item>
        <el-form-item label="创建方式"
          ><el-radio-group v-model="projectForm.mode"
            ><el-radio-button value="template">应用模板</el-radio-button
            ><el-radio-button value="compose"
              >自定义 Compose</el-radio-button
            ></el-radio-group
          ></el-form-item
        >
      </div>
      <template v-if="projectForm.mode === 'template'">
        <el-form-item label="应用模板"
          ><el-select v-model="projectForm.templateId"
            ><el-option
              v-for="item in templates"
              :key="item.id"
              :label="`${item.name} · ${item.image}`"
              :value="item.id"
              :disabled="Boolean(item.compatibility_detail)"
              ><strong>{{ item.name }}</strong
              ><span class="template-option">{{
                item.compatibility_detail || item.description
              }}</span></el-option
            ></el-select
          ></el-form-item
        >
        <el-form-item label="主机回环端口"
          ><el-input
            v-model="projectForm.hostPort"
            inputmode="numeric"
            placeholder="例如 18080"
          />
          <div class="form-help">
            只监听 127.0.0.1。{{ projectPorts.detail }}需要公网访问时可绑定受管 Nginx 站点。
          </div></el-form-item
        >
      </template>
      <el-form-item v-else label="Compose YAML"
        ><el-input
          v-model="projectForm.compose"
          type="textarea"
          :rows="14"
          spellcheck="false"
          class="compose-editor"
        />
        <div class="form-help">
          镜像必须写明标签或摘要；端口必须使用 127.0.0.1 和 1024 以上主机端口。
        </div></el-form-item
      >
      <el-alert
        title="项目拒绝 build、宿主机目录、特权/设备、host 网络、外部文件、外部卷与外部网络。删除项目会保留命名卷和镜像。"
        type="info"
        :closable="false"
      />
    </el-form>
    <template #footer
      ><el-button :disabled="busy" @click="projectOpen = false">取消</el-button
      ><el-button
        type="primary"
        :loading="busy"
        :disabled="
          busy || Boolean(pendingCreate) || createBlocked ||
          !projectForm.name ||
          (projectForm.mode === 'template'
            ? !projectForm.templateId || !projectForm.hostPort
            : !projectForm.compose)
        "
        @click="createProject"
        >创建并启动</el-button
      ></template
    >
  </el-dialog>
  <el-dialog
    v-model="bindingOpen"
    :title="`绑定网站 · ${bindingProject?.name || 'WordPress'}`"
    width="min(520px, 94vw)"
    :close-on-click-modal="false"
  >
    <el-form label-position="top" @submit.prevent="bindProjectSite">
      <el-form-item label="网站名称"><el-input v-model="bindingForm.name" maxlength="60" /></el-form-item>
      <el-form-item label="网站标识"><el-input v-model="bindingForm.slug" maxlength="32" placeholder="wordpress-site" /></el-form-item>
      <el-form-item label="主域名"><el-input v-model="bindingForm.domain" placeholder="blog.example.com" /></el-form-item>
      <el-alert title="将创建受管 Nginx 网站并代理到应用回环端口，保留原始 Host。域名解析和公网入口可在网站设置中配置。" type="info" :closable="false" />
    </el-form>
    <template #footer>
      <el-button :disabled="busy" @click="bindingOpen = false">取消</el-button>
      <el-button type="primary" :loading="busy" :disabled="!bindingForm.name || !bindingForm.slug || !bindingForm.domain" @click="bindProjectSite">创建并绑定</el-button>
    </template>
  </el-dialog>
  <el-dialog
    v-model="networkOpen"
    title="创建 Docker 网络"
    width="min(520px, 94vw)"
    :close-on-click-modal="false"
  >
    <el-form label-position="top" @submit.prevent="createNetwork"
      ><el-form-item label="网络名称"
        ><el-input
          v-model="networkForm.name"
          maxlength="63"
          placeholder="例如 app-network" /></el-form-item
      ><el-form-item
        ><el-checkbox v-model="networkForm.internal"
          >内部网络（禁止外部访问）</el-checkbox
        ></el-form-item
      ><el-alert
        title="网络使用 bridge 驱动并带面板归属标签；正在被容器使用时不能删除。"
        type="info"
        :closable="false"
    /></el-form>
    <template #footer
      ><el-button :disabled="busy" @click="networkOpen = false">取消</el-button
      ><el-button
        type="primary"
        :loading="busy"
        :disabled="!networkForm.name"
        @click="createNetwork"
        >创建</el-button
      ></template
    >
  </el-dialog>
  <el-dialog v-model="elasticSnapshotOpen" :title="`索引快照 · ${elasticSnapshotProject?.name || 'Elasticsearch'}`"
    width="min(790px, 94vw)" :close-on-click-modal="false" destroy-on-close>
    <ComposeServiceControls v-if="elasticSnapshotProject" service-name="Elasticsearch"
      impact="会中断索引读写，请先确认快照与恢复任务已结束。"
      :project="elasticSnapshotProject" :busy="busy || !!inventoryState.projects || !!elasticSnapshotSubmitted.length"
      @service="action => databaseService(elasticSnapshotProject, action)" @logs="databaseService(elasticSnapshotProject, 'logs')" />
    <el-form label-position="top" :disabled="busy" @submit.prevent="submitElasticSnapshot()">
      <el-form-item label="操作">
        <el-radio-group v-model="elasticSnapshotMode">
          <el-radio-button value="create">创建快照</el-radio-button>
          <el-radio-button value="restore">恢复到新索引</el-radio-button>
        </el-radio-group>
      </el-form-item>
      <el-form-item label="源索引"><el-input v-model="elasticSnapshotForm.index" maxlength="80" /></el-form-item>
      <el-form-item label="快照名称"><el-input v-model="elasticSnapshotForm.snapshot" maxlength="80" /></el-form-item>
      <el-form-item v-if="elasticSnapshotMode === 'restore'" label="恢复目标">
        <el-input v-model="elasticSnapshotForm.restore_index" maxlength="80" placeholder="restored-…" />
        <el-button link type="primary" :disabled="!elasticSnapshotName.test(elasticSnapshotForm.index)"
          @click="generateElasticRestoreIndex">生成新索引名</el-button>
      </el-form-item>
      <el-form-item label="当前 elastic 密码">
        <el-input v-model="elasticSnapshotForm.password" type="password" autocomplete="off" maxlength="512" />
      </el-form-item>
      <el-alert v-if="elasticSnapshotResult" :title="elasticSnapshotResult" :type="elasticSnapshotStatus" :closable="false" />
    </el-form>
    <details class="elastic-snapshot-inventory">
      <summary>索引概览</summary>
      <el-form label-position="top" :disabled="busy" @submit.prevent="loadElasticIndexOverview">
        <el-form-item label="索引名称前缀">
          <el-input v-model="elasticIndexPrefix" maxlength="80" clearable />
        </el-form-item>
        <el-button native-type="submit" :disabled="!elasticSnapshotForm.password">读取索引</el-button>
      </el-form>
      <el-alert v-if="elasticIndexError" :title="elasticIndexError" type="warning" :closable="false" />
      <template v-if="elasticIndexOverview">
        <p role="status">
          {{ elasticIndexOverview.truncated ? "显示前 1000 个匹配索引。可以按名称前缀缩小范围。" : `共 ${elasticIndexOverview.indices.length} 个匹配索引` }}
        </p>
        <el-table :data="elasticIndexRows" empty-text="没有匹配的索引">
          <el-table-column prop="name" label="索引" min-width="170" show-overflow-tooltip />
          <el-table-column label="状态" width="86">
            <template #default="{ row }">{{ row.state === "open" ? "开启" : "关闭" }}</template>
          </el-table-column>
          <el-table-column label="操作" width="96">
            <template #default="{ row }">
              <el-button v-if="elasticSnapshotMode === 'create' && row.state === 'open' && elasticSnapshotName.test(row.name)"
                link type="primary" :disabled="busy" @click="elasticSnapshotForm.index = row.name">使用索引</el-button>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination v-if="elasticIndexOverview.indices.length > 20"
          v-model:current-page="elasticIndexPage" layout="prev, pager, next" :pager-count="5"
          :page-size="20" :total="elasticIndexOverview.indices.length" />
      </template>
    </details>
    <section aria-label="快照清单">
      <el-button :disabled="busy || !elasticSnapshotForm.password" @click="loadElasticSnapshotInventory()">
        {{ elasticInventory ? "刷新快照清单" : "读取快照清单" }}
      </el-button>
      <template v-if="elasticInventory">
        <p v-if="!elasticInventory.repository_ready" role="status">创建首次快照时会初始化仓库。</p>
        <el-table v-else :data="elasticInventory.snapshots" empty-text="此仓库没有快照" class="elastic-snapshot-inventory">
          <el-table-column prop="snapshot" label="快照" min-width="145" show-overflow-tooltip />
          <el-table-column label="索引" min-width="120" show-overflow-tooltip>
            <template #default="{ row }">
              {{ row.indices?.join("、") || "—" }}
              <span v-if="row.index_count > (row.indices?.length || 0)">等 {{ row.index_count }} 个索引</span>
            </template>
          </el-table-column>
          <el-table-column label="状态" min-width="95">
            <template #default="{ row }">{{ elasticSnapshotStates[row.state] }}</template>
          </el-table-column>
          <el-table-column label="开始时间" min-width="140">
            <template #default="{ row }">{{ elasticSnapshotStarted(row.start_time_in_millis) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="88">
            <template #default="{ row }">
              <el-button link type="primary" :disabled="busy || !row.restorable" @click="selectElasticSnapshot(row)">恢复</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="elasticInventoryCursors.length > 1 || elasticInventory.next" class="elastic-snapshot-inventory">
          <el-button :disabled="busy || !elasticSnapshotForm.password || elasticInventoryCursors.length <= 1"
            @click="loadElasticSnapshotInventory('previous')">上一页</el-button>
          <el-button :disabled="busy || !elasticSnapshotForm.password || !elasticInventory.next"
            @click="loadElasticSnapshotInventory('next')">下一页</el-button>
        </div>
      </template>
    </section>
    <details class="elastic-snapshot-inventory">
      <summary>自动快照与保留</summary>
      <p>使用上方的源索引和管理员密码。保留策略只处理此策略生成的快照。</p>
      <el-button :disabled="busy || !elasticSnapshotName.test(elasticSnapshotForm.index) || !elasticSnapshotForm.password"
        @click="changeElasticPolicy('read')">读取策略</el-button>
      <p v-if="elasticPolicyMessage" role="status">{{ elasticPolicyMessage }}</p>
      <el-form v-if="elasticPolicy?.index === elasticSnapshotForm.index" label-position="top" :disabled="busy"
        class="elastic-snapshot-inventory" @submit.prevent>
        <p v-if="!elasticPolicy.settings">尚未启用自动快照。</p>
        <template v-else>
          <p v-if="elasticPolicy.next_execution_millis">下次运行 {{ elasticSnapshotStarted(elasticPolicy.next_execution_millis) }}</p>
          <p v-if="elasticPolicy.last_success">最近成功 {{ elasticPolicy.last_success }}</p>
          <p v-if="elasticPolicy.last_failure">最近失败 {{ elasticPolicy.last_failure }}</p>
        </template>
        <el-form-item label="每天执行时间（UTC）">
          <el-input v-model="elasticPolicySettings.daily_time" type="time" />
        </el-form-item>
        <el-form-item label="保留天数">
          <el-input-number v-model="elasticPolicySettings.expire_days" :min="1" :max="3650" :step="1" :precision="0" />
        </el-form-item>
        <el-form-item label="最少保留份数">
          <el-input-number v-model="elasticPolicySettings.min_count" :min="1" :max="1000" :step="1" :precision="0" />
        </el-form-item>
        <el-form-item label="最多保留份数">
          <el-input-number v-model="elasticPolicySettings.max_count" :min="1" :max="1000" :step="1" :precision="0" />
        </el-form-item>
        <el-button type="primary" :disabled="busy || !elasticPolicyInputValid || !elasticSnapshotForm.password"
          @click="elasticPolicyAction = 'save'">保存策略</el-button>
        <el-button v-if="elasticPolicy.settings" :disabled="busy || !elasticSnapshotForm.password"
          @click="elasticPolicyAction = 'remove'">停用策略</el-button>
        <div v-if="elasticPolicyAction" class="elastic-snapshot-inventory" role="group" aria-label="确认快照策略">
          <p>{{ elasticPolicyAction === "save" ? "启用后将定期创建快照，并按所填规则清理该策略生成的快照。" : "停用后保留已有快照。" }}</p>
          <el-button :disabled="busy" @click="elasticPolicyAction = undefined">取消</el-button>
          <el-button :disabled="busy || !elasticSnapshotForm.password" type="primary"
            @click="changeElasticPolicy(elasticPolicyAction)">
            {{ elasticPolicyAction === "save" ? "确认保存" : "确认停用" }}
          </el-button>
        </div>
      </el-form>
    </details>
    <template #footer>
      <el-button @click="closeElasticSnapshots">关闭</el-button>
      <el-button :disabled="busy || !elasticSnapshotValid" @click="submitElasticSnapshot(true)">核对状态</el-button>
      <el-button type="primary" :loading="busy" :disabled="!canSubmitElasticSnapshot"
        @click="submitElasticSnapshot()">{{ elasticSnapshotMode === "create" ? "提交快照" : "提交恢复" }}</el-button>
    </template>
  </el-dialog>
  <RabbitMQQueues v-if="rabbitQueues" :key="rabbitQueues.id" :api="api" :project="rabbitQueues"
    @close="rabbitQueues = undefined">
    <template #service="{ pending }">
      <ComposeServiceControls service-name="RabbitMQ" impact="会断开生产者与消费者连接，未确认的消息可能重新入队。"
        :project="rabbitQueues" :busy="pending || busy || !!inventoryState.projects"
        @service="action => databaseService(rabbitQueues, action)" @logs="databaseService(rabbitQueues, 'logs')" />
    </template>
  </RabbitMQQueues>
  <MongoDBDatabases v-if="mongoDatabases" :key="mongoDatabases.id" :api="api" :project="mongoDatabases"
    :can-preview-documents="access?.host_admin === true"
    @close="mongoDatabases = undefined">
    <template #service="{ pending }">
      <ComposeServiceControls service-name="MongoDB" impact="会中断数据库连接，请先确认写入和备份已结束。"
        :project="mongoDatabases" :busy="pending || busy || !!inventoryState.projects"
        @service="action => databaseService(mongoDatabases, action)" @logs="databaseService(mongoDatabases, 'logs')" />
    </template>
  </MongoDBDatabases>
  <OpenLiteSpeedListeners v-if="openLiteSpeedListeners" :key="openLiteSpeedListeners.id" :api="api" :project="openLiteSpeedListeners"
        :busy="busy || inventoryState.projects === 'loading'" :can-read-configuration="canMigrateRabbitMQ === true"
    @service="operation => appProjectService(openLiteSpeedListeners, operation)" @logs="appProjectLogs(openLiteSpeedListeners)" @close="openLiteSpeedID = ''" />
  <PhpMyAdminAccess v-if="phpMyAdminAccess" :key="phpMyAdminAccess.id" :api="api" :project="phpMyAdminAccess"
    :busy="busy || inventoryState.projects === 'loading'"
    :moved-site="phpMyAdminMovedSite" @moved="openMovedPhpMyAdmin"
    @service="operation => appProjectService(phpMyAdminAccess, operation)" @logs="appProjectLogs(phpMyAdminAccess)" @close="phpMyAdminAccessID = ''; phpMyAdminMovedSite = ''; if(directAdmin && !busy)visible=false" />
  <LegacyPHPRuntime v-if="legacyPHPProject" :key="legacyPHPProject.id" :api="api" :project="legacyPHPProject"
    :busy="busy || inventoryState.projects === 'loading'" :can-read-runtime="access?.host_admin === true"
    @service="operation => appProjectService(legacyPHPProject, operation)" @logs="appProjectLogs(legacyPHPProject)"
    @close="legacyPHPID = ''" />
  <RabbitMQMigrationPreflight v-if="rabbitMigration" :key="rabbitMigration.id" :api="api" :project="rabbitMigration"
    :targetSHA="rabbitMQTargetSHA || ''" :can-migrate="canMigrateRabbitMQ === true"
    @changed="load(); emit('rabbitmq-changed')" @close="rabbitMigration = undefined" />
  <DockerContainerMetrics v-if="metricsContainer" :key="metricsContainer.Id" :api="api" :id="metricsContainer.Id"
    :name="nameOf(metricsContainer)" @close="metricsContainer = undefined" />
  <el-dialog
    v-model="logsOpen"
    :title="logsName + ' · 最近日志'"
    width="min(900px, 94vw)"
  >
    <div v-if="logSource?.kind === 'containers'" class="docker-log-filters">
      <label>起始时间（本地）<input v-model="logDraft.start" type="datetime-local" :disabled="logLoading" /></label>
      <label>结束时间（本地）<input v-model="logDraft.end" type="datetime-local" :disabled="logLoading" /></label>
      <label>最多行数<input v-model.number="logDraft.tail" type="number" min="1" max="200" step="1" :disabled="logLoading" /></label>
      <small>结束时间不包含该时刻。每次最多读取 256 KiB。</small>
    </div>
    <p v-if="logLoading" role="status">正在读取日志…</p>
    <el-alert v-else-if="logError" :title="logError" type="error" :closable="false" />
    <template v-else-if="logConfirmed !== undefined">
      <el-alert v-if="logSource?.kind === 'containers' && logConfirmed !== logQueryKey"
        title="已修改查询条件，请刷新后下载新结果。" type="info" :closable="false" />
      <pre v-if="logs" class="docker-logs">{{ logs }}</pre>
      <p v-else role="status">当前范围没有日志。</p>
    </template>
    <template #footer>
      <el-button :disabled="logLoading || !logQuery" @click="refreshLogs">刷新日志</el-button>
      <el-button :disabled="!canDownloadLogs" @click="downloadLogs">下载当前日志</el-button>
      <el-button @click="logsOpen = false">关闭</el-button>
    </template>
  </el-dialog>
  <el-dialog v-model="credentialsOpen" title="连接信息与初始凭据" width="min(640px, 94vw)" destroy-on-close>
    <p v-if="credentialsLoading" role="status">正在读取项目凭据…</p>
    <el-alert v-else-if="credentialsError" :title="credentialsError" type="error" :closable="false" />
    <template v-else-if="credentials">
      <h3 class="credential-project">{{ credentials.projectName }}</h3>
      <p>地址仅在服务器本机可用。远程连接请使用 SSH 隧道。</p>
      <dl class="credential-details">
        <template v-for="endpoint in credentials.endpoints" :key="endpoint.label">
          <dt>{{ endpoint.label }}</dt>
          <dd><code>{{ endpoint.address }}</code></dd>
        </template>
        <template v-if="isMongoDBTemplate(credentials.template)">
          <dt>认证数据库</dt>
          <dd><code>admin</code></dd>
        </template>
        <dt>用户名</dt>
        <dd>
          <code>{{ credentials.username }}</code>
          <el-button link type="primary" @click="copyCredential('username')">复制用户名</el-button>
        </dd>
        <dt>密码</dt>
        <dd>
          <code v-if="passwordVisible">{{ credentials.password }}</code>
          <span v-else>已隐藏</span>
          <el-button link type="primary" :aria-pressed="passwordVisible" @click="passwordVisible = !passwordVisible">
            {{ passwordVisible ? "隐藏密码" : "显示密码" }}
          </el-button>
          <el-button v-if="passwordVisible" link type="primary" @click="copyCredential('password')">复制密码</el-button>
        </dd>
      </dl>
      <p>应用内修改过密码时，请使用修改后的密码。</p>
    </template>
    <template #footer>
      <el-button @click="credentialsOpen = false">关闭</el-button>
    </template>
  </el-dialog>
  <el-dialog :model-value="!!volumeReference" title="Docker 卷使用情况" width="min(620px, 94vw)"
    append-to-body destroy-on-close @update:model-value="(open: boolean) => { if (!open) volumeReference = ''; }">
    <DockerVolumeReferences v-if="volumeReference" :volume="volumeReference" :api="volumeReferenceAPI" />
  </el-dialog>
</template>

<style scoped>
.project-summary{display:flex;align-items:center;gap:10px 24px;flex-wrap:wrap;font-size:14px;font-variant-numeric:tabular-nums;padding:8px 0}
.project-summary b{margin-left:4px}
.docker-workspace{min-width:0;padding:16px;color:var(--el-text-color-primary);font-size:14px}
.docker-workspace .docker-list{max-height:calc(100vh - 375px);min-height:260px}
.docker-install{text-align:center;padding:clamp(40px,10vh,120px) 10px}
.docker-install svg{width:54px;color:var(--el-color-primary)}
.docker-install p{color:var(--el-text-color-secondary);line-height:1.8}
@media(max-width:760px){.docker-workspace{padding:8px}.docker-workspace .docker-list{max-height:none}}

.engine-strip{display:grid;grid-template-columns:minmax(226px,2.5fr) repeat(6,minmax(0,1fr));align-items:center;margin:6px 0 16px;padding:14px;background:var(--el-fill-color-light);border:1px solid var(--el-border-color-lighter);border-radius:6px;font-variant-numeric:tabular-nums}
.engine-strip small{display:block;margin-top:6px;color:var(--el-text-color-secondary);overflow-wrap:anywhere}
.engine-strip .el-tag{margin-left:8px}
.engine-strip button{border:0;border-left:1px solid var(--el-border-color);background:none;cursor:pointer;font:inherit;color:var(--el-text-color-regular)}
.engine-strip button strong{display:block;margin-top:4px;font-size:21px;color:var(--el-text-color-primary)}
.engine-strip button:hover strong{color:var(--el-color-primary)}
.docker-toolbar :deep(.el-tabs){min-width:0;flex:1}
.docker-toolbar>div:last-child{flex-shrink:0}
.docker-list>p{padding:4px 14px;font-size:13px;color:var(--el-text-color-secondary)}
.docker-row>span{overflow-wrap:anywhere}
@media(max-width:980px){
 .engine-strip{grid-template-columns:repeat(3,1fr);row-gap:14px}
 .engine-strip>div{grid-column:1/-1}
 .docker-toolbar{flex-direction:column;align-items:stretch!important}
 .docker-toolbar :deep(.el-tabs){flex:auto;width:100%}
}

.host-volume-reference,.host-volume-reference label{display:flex;align-items:center;gap:8px;min-width:0}
.host-volume-reference{flex-wrap:wrap}
.host-volume-reference select{min-width:0;max-width:min(54vw,300px);height:30px;border:1px solid var(--el-border-color);border-radius:4px;background:var(--el-bg-color);color:var(--el-text-color-primary)}
.credential-project {
  margin-top: 0;
  overflow-wrap: anywhere;
}
.credential-details {
  display: grid;
  gap: 10px 18px;
  grid-template-columns: minmax(100px, max-content) minmax(0, 1fr);
}
.credential-details dd {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 0;
  overflow-wrap: anywhere;
}
.credential-details code {
  min-width: 0;
}
@media (max-width: 520px) {
  .credential-details { grid-template-columns: minmax(0, 1fr); }
  .credential-details dd { margin-bottom: 6px; }
}
.docker-summary {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 10px;
  margin-bottom: 12px;
}
.docker-summary > div {
  display: grid;
  gap: 5px;
  padding: 14px;
  border: 1px solid #e4eaf1;
  border-radius: 7px;
  background: #f9fbfc;
  min-width: 0;
}
.docker-summary span,
.docker-summary small {
  color: #7c8ba0;
  font-size: 11px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.docker-summary strong {
  color: #152a47;
  font-size: 21px;
}
.docker-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid #e8edf3;
}
.docker-toolbar :deep(.el-tabs__header) {
  margin: 0;
}
.docker-container-addresses code {
  display: block;
  overflow-wrap: anywhere;
}
.docker-list-filters {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  padding: 12px;
  border-inline: 1px solid var(--el-border-color-lighter);
}
.docker-list-filters :deep(.el-input) {
  max-width: 320px;
}
.docker-list-filters :deep(.el-select) {
  width: 148px;
}
.docker-list {
  min-height: 260px;
  border: 1px solid var(--el-border-color-lighter);
  border-top: 0;
  border-radius: 0 0 7px 7px;
  overflow: auto;
  max-height: 56vh;
  font-variant-numeric: tabular-nums;
}
.docker-row {
  display: grid;
  grid-template-columns:
    minmax(150px, 1fr) minmax(130px, 1fr) minmax(150px, 1.1fr)
    135px minmax(270px, auto);
  gap: 12px;
  align-items: center;
  min-height: 58px;
  padding: 9px 14px;
  border-bottom: 1px solid var(--el-border-color-lighter);
  color: var(--el-text-color-regular);
  font-size: 13px;
}
.docker-row:last-child {
  border-bottom: 0;
}
.docker-columns {
  min-height: 38px;
  background: var(--el-fill-color-light);
  color: #74849b;
  font-weight: 650;
}
.docker-row > div {
  min-width: 0;
}
.docker-row strong,
.docker-row small {
  display: block;
  overflow-wrap: anywhere;
}
.docker-row strong {
  color: var(--el-text-color-primary);
  font-size: 13px;
}
.docker-row small {
  margin-top: 4px;
  color: #8795a7;
  font-size: 10px;
}
.docker-row code {
  color: var(--el-text-color-primary);
}
.docker-actions {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  white-space: nowrap;
}
.docker-actions .el-button + .el-button {
  margin-left: 7px;
}
.image-row {
  grid-template-columns: minmax(230px, 1.5fr) 110px 90px 155px 90px;
}
.project-row {
  grid-template-columns: minmax(190px, 1.25fr) 85px 100px 135px minmax(
      330px,
      auto
    );
}
.resource-row {
  grid-template-columns:
    minmax(190px, 1.25fr) 120px 90px minmax(180px, 1fr)
    110px;
}
.resource-row code {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.template-option {
  margin-left: 10px;
  color: #8795a7;
  font-size: 11px;
}
.compose-editor :deep(textarea) {
  font:
    12px/1.55 ui-monospace,
    SFMono-Regular,
    Menlo,
    monospace;
}
.docker-form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0 14px;
}
.form-help {
  margin-top: 5px;
  color: #8b98a9;
  font-size: 11px;
}
.docker-log-filters { display: flex; flex-wrap: wrap; align-items: end; gap: 10px 14px; }
.docker-log-filters label { display: grid; gap: 4px; min-width: 7rem; }
.docker-log-filters input { border: 1px solid var(--panel-border, #dce5ed); border-radius: 6px; padding: 6px 8px; }
.docker-log-filters small { flex-basis: 100%; }
.docker-logs {
  min-height: 280px;
  max-height: 60vh;
  margin: 0;
  padding: 16px;
  overflow: auto;
  border-radius: 6px;
  background: #111820;
  color: #d7e6dc;
  font:
    12px/1.65 ui-monospace,
    SFMono-Regular,
    Menlo,
    monospace;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
@media (max-width: 760px) {
  .docker-summary {
    grid-template-columns: 1fr 1fr;
  }
  .docker-toolbar {
    align-items: stretch;
    flex-direction: column;
    gap: 10px;
    padding-bottom: 10px;
  }
  .docker-row,
  .image-row,
  .project-row,
  .resource-row {
    grid-template-columns: 1fr auto;
    gap: 7px 12px;
    padding: 13px;
  }
  .docker-columns {
    display: none;
  }
  .docker-row[data-docker-container] {grid-template-columns:minmax(0,1fr)}
  .docker-row > div:first-child,
  .docker-actions {
    grid-column: 1/-1;
  }
  .docker-actions {
    justify-content: flex-start;
    flex-wrap: wrap;
  }
  .docker-form-grid {
    grid-template-columns: 1fr;
  }
}
.elastic-snapshot-inventory { margin-top: 12px; }
</style>
