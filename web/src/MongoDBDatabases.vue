<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";

type Database = { name: string; size_on_disk_bytes: string; empty: boolean };
type DatabaseReport = { project_id: string; observed_at: string; databases: Database[] };
type Collection = { name: string; type: "collection" | "view" | "timeseries" };
type CreateReport = { project_id: string; database: string; collection: string; already_exists: boolean; observed_at: string };
type CollectionReport = { project_id: string; database: string; observed_at: string; collections: Collection[] };

type DocumentPreview = {
  project_id: string;
  database: string;
  collection: string;
  observed_at: string;
  documents: Record<string, unknown>[];
  omitted: number;
};

type RuntimeReport = {
  project_id: string;
  observed_at: string;
  version: string;
  authorization: "enabled" | "disabled" | "";
  container_bind: string;
  data_path: string;
  storage_engine: string;
  uptime_seconds: number;
  connections: number;
  connection_capacity: number;
};

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  project: { id: string; name: string };
  canPreviewDocuments: boolean;
}>();
const emit = defineEmits<{ close: [] }>();
const loading = ref(false);
const report = ref<DatabaseReport>();
const error = ref("");
const search = ref("");
const page = ref(1);
const pageSize = 25;
let sequence = 0;
let collectionSequence = 0;
const selectedDatabase = ref("");
const collectionLoading = ref(false);
const collectionError = ref("");
const collections = ref<CollectionReport>();
const collectionSearch = ref("");
const collectionPage = ref(1);
const showSystemCollections = ref(false);
const collectionTypes = { collection: "集合", view: "视图", timeseries: "时间序列集合" };
const workspace = ref<"databases" | "runtime">("databases");
const runtime = ref<RuntimeReport>();
const runtimeLoading = ref(false);
const runtimeError = ref("");
let runtimeSequence = 0;

async function readRuntime() {
  if (runtimeLoading.value || workspace.value !== "runtime") return;
  const ticket = ++runtimeSequence;
  runtimeError.value = "";
  runtimeLoading.value = true;
  try {
    const result = await props.api<RuntimeReport>(`/docker/projects/${props.project.id}/mongodb-runtime`);
    if (ticket !== runtimeSequence) return;
    if (result.project_id !== props.project.id || !Number.isFinite(Date.parse(result.observed_at)) ||
        !["enabled", "disabled", ""].includes(result.authorization) || !result.version || !result.storage_engine ||
        ![result.uptime_seconds, result.connections, result.connection_capacity].every(value => Number.isSafeInteger(value) && value >= 0) ||
        result.connection_capacity === 0 || result.connections > result.connection_capacity) {
      throw new Error("MongoDB 运行配置身份无法核对");
    }
    runtime.value = result;
  } catch (cause) {
    if (ticket === runtimeSequence) {
      runtime.value = undefined;
      runtimeError.value = cause instanceof Error ? cause.message : "MongoDB 运行配置读取失败";
    }
  } finally {
    if (ticket === runtimeSequence) runtimeLoading.value = false;
  }
}

function setWorkspace(value: "databases" | "runtime") {
  if (creating.value) return;
  if (value === "runtime") closeDocumentPreview();
  workspace.value = value;
  if (value === "runtime") void readRuntime();
}

const createOpen = ref(false);
const creating = ref(false);
const draftDatabase = ref("");
const draftCollection = ref("");
const createError = ref("");
const createNotice = ref("");
const reservedDatabases = new Set(["admin", "config", "local"]);
const canCreate = computed(() => {
  const database = draftDatabase.value;
  const collection = draftCollection.value;
  const bytes = new TextEncoder();
  const databaseBytes = bytes.encode(database).length;
  return databaseBytes >= 1 && databaseBytes <= 63 && !reservedDatabases.has(database.toLowerCase()) &&
    !/[ /\\."$*<>:|?\p{Cc}]/u.test(database) &&
    collection.trim() === collection && collection.length > 0 &&
    !/[$\p{Cc}]/u.test(collection) && !collection.toLowerCase().startsWith("system.") &&
    databaseBytes + 1 + bytes.encode(collection).length <= 255;
});

function openCreate(database = "") {
  draftDatabase.value = database;
  draftCollection.value = "";
  createError.value = "";
  createNotice.value = "";
  createOpen.value = true;
}

async function createCollection() {
  if (!createOpen.value || !canCreate.value || creating.value || loading.value || collectionLoading.value) return;
  const ticket = sequence;
  const project = props.project.id;
  const database = draftDatabase.value;
  const collection = draftCollection.value;
  creating.value = true;
  createError.value = "";
  try {
    const result = await props.api<CreateReport>(`/docker/projects/${project}/mongodb-collections`, "POST", { database, collection });
    if (ticket !== sequence || props.project.id !== project) return;
    if (result.project_id !== project || result.database !== database || result.collection !== collection ||
        typeof result.already_exists !== "boolean" || !Number.isFinite(Date.parse(result.observed_at))) {
      throw new Error("MongoDB 创建结果无法核对，请刷新集合");
    }
    createOpen.value = false;
    createNotice.value = result.already_exists ? `集合 ${database}.${collection} 已存在` : `已确认集合 ${database}.${collection}`;
  } catch (cause) {
    if (ticket === sequence && props.project.id === project) {
      createError.value = cause instanceof Error ? cause.message : "MongoDB 创建结果无法确认，请刷新集合";
    }
    return;
  } finally {
    if (ticket === sequence) creating.value = false;
  }
  await load(database);
}
const isSystemCollection = (row: Collection) => row.name.startsWith("system.");
const systemCollectionCount = computed(() => collections.value?.collections.filter(isSystemCollection).length ?? 0);
const visibleCollections = computed(() => (collections.value?.collections ?? [])
  .filter(row => showSystemCollections.value || !isSystemCollection(row)));
const matchingCollections = computed(() => {
  const keyword = collectionSearch.value.trim().toLocaleLowerCase();
  return visibleCollections.value.filter(row => row.name.toLocaleLowerCase().includes(keyword));
});
const collectionRows = computed(() => matchingCollections.value.slice((collectionPage.value - 1) * pageSize, collectionPage.value * pageSize));

const selectedCollection = ref("");
const documentPreview = shallowRef<DocumentPreview>();
const documentLoading = ref(false);
const documentError = ref("");
let documentSequence = 0;

function closeDocumentPreview() {
  documentSequence++;
  selectedCollection.value = "";
  documentPreview.value = undefined;
  documentLoading.value = false;
  documentError.value = "";
}

const canPreviewCollection = (row: Collection) => props.canPreviewDocuments &&
  !reservedDatabases.has(selectedDatabase.value.toLowerCase()) &&
  row.type === "collection" && !row.name.toLowerCase().startsWith("system.");

async function readDocumentPreview(row: Collection) {
  if (!canPreviewCollection(row) || creating.value || !collections.value?.collections.includes(row)) return;
  const ticket = ++documentSequence;
  const database = selectedDatabase.value;
  const collection = row.name;
  selectedCollection.value = collection;
  documentPreview.value = undefined;
  documentLoading.value = true;
  documentError.value = "";
  try {
    const result = await props.api<DocumentPreview>(
      "/docker/projects/" + props.project.id + "/mongodb-documents/preview", "POST", { database, collection }
    );
    if (ticket !== documentSequence) return;
    if (result.project_id !== props.project.id || result.database !== database || result.collection !== collection ||
        !Number.isFinite(Date.parse(result.observed_at)) || !Array.isArray(result.documents) ||
        !Number.isInteger(result.omitted) || result.omitted < 0 || result.documents.length + result.omitted > 20 ||
        result.documents.some(row => !row || typeof row !== "object" || Array.isArray(row))) {
      throw new Error("MongoDB 文档预览身份无法核对");
    }
    documentPreview.value = result;
  } catch (cause) {
    if (ticket === documentSequence) documentError.value = cause instanceof Error ? cause.message : "MongoDB 文档读取失败";
  } finally {
    if (ticket === documentSequence) documentLoading.value = false;
  }
}

function downloadDocumentPreview() {
  const value = documentPreview.value;
  if (!value?.documents.length || !props.canPreviewDocuments) return;
  const content = JSON.stringify(value.documents);
  const url = URL.createObjectURL(new Blob([content + "\n"], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "mongodb-document-preview.ejson";
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

watch(() => props.canPreviewDocuments, allowed => { if (!allowed) closeDocumentPreview(); });

function refreshDocumentPreview() {
  const row = collections.value?.collections.find(item => item.name === selectedCollection.value);
  if (row) void readDocumentPreview(row);
}

function closeCollections() {
  closeDocumentPreview();
  collectionSequence++;
  selectedDatabase.value = "";
  collectionLoading.value = false;
  collectionError.value = "";
  collectionSearch.value = "";
  showSystemCollections.value = false;
  collections.value = undefined;
  collectionPage.value = 1;
}

async function readCollections(name: string) {
  if (!report.value?.databases.some(row => row.name === name)) return;
  if (selectedDatabase.value !== name) closeCollections();
  else closeDocumentPreview();
  selectedDatabase.value = name;
  collectionLoading.value = true;
  collectionError.value = "";
  collections.value = undefined;
  collectionPage.value = 1;
  const ticket = ++collectionSequence;
  try {
    const query = new URLSearchParams({ database: name });
    const result = await props.api<CollectionReport>(`/docker/projects/${props.project.id}/mongodb-collections?${query}`);
    if (ticket !== collectionSequence) return;
    if (result.project_id !== props.project.id || result.database !== name || !Number.isFinite(Date.parse(result.observed_at)) ||
      !Array.isArray(result.collections) || result.collections.length > 1024 || result.collections.some(row =>
        !row || typeof row.name !== "string" || !row.name || !Object.hasOwn(collectionTypes, row.type)) ||
      new Set(result.collections.map(row => row.name)).size !== result.collections.length) {
      throw new Error("MongoDB 集合清单身份无法核对");
    }
    collections.value = result;
  } catch (cause) {
    if (ticket === collectionSequence) collectionError.value = cause instanceof Error ? cause.message : "MongoDB 集合读取失败";
  } finally {
    if (ticket === collectionSequence) collectionLoading.value = false;
  }
}

const matches = computed(() => {
  const needle = search.value.trim().toLocaleLowerCase();
  return (report.value?.databases || []).filter(database => database.name.toLocaleLowerCase().includes(needle));
});
const pageRows = computed(() => matches.value.slice((page.value - 1) * pageSize, page.value * pageSize));
const formatBytes = (size: string) => BigInt(size).toLocaleString("zh-CN") + " B";

async function load(reopenDatabase = "") {
  if (loading.value) return;
  closeCollections();
  const ticket = ++sequence;
  loading.value = true;
  error.value = "";
  report.value = undefined;
  page.value = 1;
  try {
    const result = await props.api<DatabaseReport>(`/docker/projects/${props.project.id}/mongodb-databases`);
    if (ticket !== sequence) return;
    if (result.project_id !== props.project.id || !Number.isFinite(Date.parse(result.observed_at)) ||
      !Array.isArray(result.databases) || result.databases.some(database => typeof database.name !== "string" ||
        typeof database.empty !== "boolean" || typeof database.size_on_disk_bytes !== "string" ||
        !/^(0|[1-9][0-9]{0,19})$/.test(database.size_on_disk_bytes))) {
      throw new Error("MongoDB 数据库清单身份无法核对");
    }
    report.value = result;
    if (reopenDatabase) await readCollections(reopenDatabase);
  } catch (cause) {
    if (ticket === sequence) error.value = cause instanceof Error ? cause.message : "MongoDB 数据库读取失败";
  } finally {
    if (ticket === sequence) loading.value = false;
  }
}

onMounted(() => void load());
onBeforeUnmount(() => { sequence++; collectionSequence++; runtimeSequence++; documentSequence++; });
</script>

<template>
  <el-dialog :model-value="true" :title="project.name + ' · MongoDB 数据库'" width="min(760px, 94vw)"
    append-to-body @update:model-value="(value: boolean) => { if (!value) emit('close'); }">
    <slot name="service" :pending="loading || runtimeLoading || creating || createOpen || collectionLoading || documentLoading" />
    <nav class="database-workspace-nav" aria-label="MongoDB 管理">
      <el-button :type="workspace === 'databases' ? 'primary' : 'default'" :aria-pressed="workspace === 'databases'"
        :disabled="creating" @click="setWorkspace('databases')">数据库</el-button>
      <el-button :type="workspace === 'runtime' ? 'primary' : 'default'" :aria-pressed="workspace === 'runtime'"
        :disabled="creating" @click="setWorkspace('runtime')">配置与运行</el-button>
    </nav>
    <section v-if="workspace === 'runtime'" aria-label="MongoDB 运行配置" :aria-busy="runtimeLoading">
      <el-alert v-if="runtimeError" role="alert" type="error" :closable="false" :title="runtimeError" />
      <p v-if="runtimeLoading" role="status">正在读取 MongoDB 实例…</p>
      <template v-if="runtime">
        <el-descriptions border :column="2">
          <el-descriptions-item label="服务器版本">{{ runtime.version }}</el-descriptions-item>
          <el-descriptions-item label="存储引擎">{{ runtime.storage_engine }}</el-descriptions-item>
          <el-descriptions-item label="认证设置">{{ runtime.authorization === "enabled" ? "启用" : runtime.authorization === "disabled" ? "停用" : "未显式声明" }}</el-descriptions-item>
          <el-descriptions-item label="容器内监听地址">{{ runtime.container_bind || "未显式声明" }}</el-descriptions-item>
          <el-descriptions-item label="容器内数据目录">{{ runtime.data_path || "默认路径" }}</el-descriptions-item>
          <el-descriptions-item label="运行时间">{{ runtime.uptime_seconds.toLocaleString("zh-CN") }} 秒</el-descriptions-item>
          <el-descriptions-item label="连接数">{{ runtime.connections.toLocaleString("zh-CN") }} / {{ runtime.connection_capacity.toLocaleString("zh-CN") }}</el-descriptions-item>
          <el-descriptions-item label="采样时间">{{ formatPanelDateTime(runtime.observed_at) }}</el-descriptions-item>
        </el-descriptions>
      </template>
    </section>
    <template v-else>
      <el-alert v-if="createNotice" class="database-create-notice" type="success" :closable="false" :title="createNotice" />
      <form v-if="createOpen" aria-label="创建 MongoDB 集合" class="database-create" @submit.prevent="createCollection">
        <h3>{{ selectedDatabase ? "新建集合" : "新建数据库与集合" }}</h3>
        <label class="database-search">
          <span>数据库名称</span>
          <el-input v-model="draftDatabase" aria-label="创建数据库名称" :disabled="creating || !!selectedDatabase" maxlength="63" />
        </label>
        <label class="database-search">
          <span>{{ selectedDatabase ? "集合名称" : "初始集合名称" }}</span>
          <el-input v-model="draftCollection" aria-label="创建集合名称" :disabled="creating" maxlength="253" />
        </label>
        <el-alert v-if="createError" role="alert" type="error" :closable="false" :title="createError" />
        <div class="database-create-actions">
          <el-button :disabled="creating" @click="createOpen = false">取消</el-button>
          <el-button type="primary" native-type="submit" :disabled="!canCreate" :loading="creating">创建</el-button>
        </div>
      </form>
      <section v-if="selectedCollection" aria-label="MongoDB 文档预览" :aria-busy="documentLoading">
        <div class="database-collection-heading">
          <el-button @click="closeDocumentPreview">返回集合</el-button>
          <h3>{{ selectedDatabase }} / {{ selectedCollection }}</h3>
          <el-button v-if="documentPreview?.documents.length" @click="downloadDocumentPreview">下载当前预览</el-button>
        </div>
        <p>按 _id 升序预览最多 20 个文档。下载为 Extended JSON，可保留 BSON 类型信息。</p>
        <p v-if="documentLoading" role="status">正在读取集合文档…</p>
        <el-alert v-if="documentError" role="alert" type="error" :closable="false" :title="documentError" />
        <template v-if="documentPreview">
          <p role="status">显示 {{ documentPreview.documents.length }} 个文档 · {{ formatPanelDateTime(documentPreview.observed_at) }}</p>
          <el-alert v-if="documentPreview.omitted > 0" type="warning" :closable="false"
            :title="'本次有 ' + documentPreview.omitted + ' 个文档超出预览剩余容量，下载仅包含已显示文档'" />
          <el-empty v-if="!documentPreview.documents.length && !documentPreview.omitted" description="该集合没有可预览的文档" :image-size="64" />
          <div class="database-document-list">
            <details v-for="(row, index) in documentPreview.documents" :key="index">
              <summary>文档 {{ index + 1 }}<code v-if="Object.hasOwn(row, '_id')">{{ JSON.stringify(row._id) }}</code></summary>
              <pre>{{ JSON.stringify(row, null, 2) }}</pre>
            </details>
          </div>
        </template>
      </section>
      <section v-else-if="selectedDatabase" aria-label="MongoDB 集合">
        <div class="database-collection-heading">
          <el-button :disabled="creating" @click="closeCollections(); createOpen = false">返回数据库</el-button>
          <h3>{{ selectedDatabase }}</h3>
          <el-button v-if="collections && !createOpen && !reservedDatabases.has(selectedDatabase.toLowerCase())"
            @click="openCreate(selectedDatabase)">新建集合</el-button>
        </div>
        <el-alert v-if="collectionError" role="alert" type="error" :closable="false" :title="collectionError" />
        <p v-if="collectionLoading" role="status">正在读取所选数据库的集合…</p>
        <template v-if="collections">
          <p role="status">{{ visibleCollections.length }} 项 · 读取时间 {{ formatPanelDateTime(collections.observed_at) }}</p>
          <el-checkbox v-if="systemCollectionCount" v-model="showSystemCollections" @change="collectionPage = 1">
            显示系统集合（{{ systemCollectionCount }}）
          </el-checkbox>
          <label class="database-search">
            <span>集合或视图名称</span>
            <el-input v-model="collectionSearch" clearable maxlength="255" aria-label="搜索集合" @input="collectionPage = 1" />
          </label>
          <div v-if="collectionRows.length" class="database-overflow">
            <table aria-label="MongoDB 集合清单">
              <thead><tr><th scope="col">名称</th><th scope="col">类型</th><th v-if="canPreviewDocuments" scope="col">操作</th></tr></thead>
              <tbody><tr v-for="collection in collectionRows" :key="collection.name">
                <th scope="row">{{ collection.name }}</th><td>{{ isSystemCollection(collection) ? "系统集合" : collectionTypes[collection.type] }}</td>
                <td v-if="canPreviewDocuments">
                  <el-button v-if="canPreviewCollection(collection)" link type="primary" :disabled="creating || createOpen"
                    :aria-label="'查看 ' + collection.name + ' 的文档'" @click="readDocumentPreview(collection)">查看文档</el-button>
                </td>
              </tr></tbody>
            </table>
          </div>
          <el-empty v-else :description="collectionSearch.trim() ? '没有匹配的集合或视图' : '该数据库还没有集合或视图'" :image-size="64" />
          <el-pagination v-if="matchingCollections.length > pageSize" v-model:current-page="collectionPage" :page-size="pageSize"
            :total="matchingCollections.length" layout="prev, pager, next" :pager-count="5" />
        </template>
      </section>
      <template v-else>
        <el-button v-if="report && !createOpen" class="database-create-notice" @click="openCreate()">新建数据库</el-button>
        <label class="database-search">
          <span>数据库名称</span>
          <el-input v-model="search" clearable maxlength="255" aria-label="搜索数据库" @input="page = 1" />
        </label>
        <el-alert v-if="error" role="alert" type="error" :closable="false" :title="error" />
        <p v-if="loading" role="status">正在读取 MongoDB 数据库…</p>
        <template v-if="report">
          <p role="status">{{ report.databases.length }} 个数据库 · 读取时间 {{ formatPanelDateTime(report.observed_at) }}</p>
          <div v-if="pageRows.length" class="database-overflow">
            <table aria-label="MongoDB 数据库清单">
              <thead><tr><th scope="col">数据库</th><th scope="col">磁盘占用</th><th scope="col">状态</th><th scope="col">操作</th></tr></thead>
              <tbody><tr v-for="database in pageRows" :key="database.name">
                <th scope="row">{{ database.name }}</th>
                <td>{{ formatBytes(database.size_on_disk_bytes) }}</td>
                <td>{{ database.empty ? "空数据库" : "有数据" }}</td>
                <td><el-button link type="primary" :disabled="creating" :aria-label="`查看 ${database.name} 的集合`" @click="createOpen = false; readCollections(database.name)">查看集合</el-button></td>
              </tr></tbody>
            </table>
          </div>
          <el-empty v-else :description="search.trim() ? '没有匹配的数据库' : '该实例还没有数据库'" :image-size="64" />
          <el-pagination v-if="matches.length > pageSize" v-model:current-page="page" :page-size="pageSize"
            :total="matches.length" layout="prev, pager, next" :pager-count="5" />
        </template>
      </template>
    </template>
    <template #footer>
      <el-button @click="emit('close')">关闭</el-button>
      <el-button v-if="workspace === 'runtime'" type="primary" :loading="runtimeLoading" @click="readRuntime">刷新运行配置</el-button>
      <el-button v-else-if="selectedCollection" type="primary" :loading="documentLoading" @click="refreshDocumentPreview">刷新预览</el-button>
      <el-button v-else-if="selectedDatabase" type="primary" :loading="collectionLoading" :disabled="creating"
        @click="readCollections(selectedDatabase)">刷新集合</el-button>
      <el-button v-else type="primary" :loading="loading" :disabled="creating" @click="load()">刷新数据库</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.database-workspace-nav, .database-create, .database-create-notice { margin-bottom: 12px; }
.database-create { padding: 12px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; }
.database-create h3 { margin: 0 0 10px; }
.database-create-actions { display: flex; justify-content: flex-end; margin-top: 8px; }
.database-collection-heading { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.database-collection-heading h3 { margin: 0; overflow-wrap: anywhere; }
.database-search { display: grid; gap: 4px; margin-bottom: 12px; }
.database-overflow { overflow-x: auto; margin: 12px 0; }
.database-overflow table { border-collapse: collapse; width: 100%; min-width: 340px; text-align: left; }
.database-overflow th, .database-overflow td { padding: 8px 10px; border-bottom: 1px solid var(--el-border-color-lighter); }
.database-overflow th { overflow-wrap: anywhere; }
.database-overflow td { font-variant-numeric: tabular-nums; }
.database-document-list { display: grid; gap: 8px; }
.database-document-list details { padding: 8px 12px; border: 1px solid var(--el-border-color-lighter); border-radius: 6px; }
.database-document-list summary { cursor: pointer; overflow-wrap: anywhere; }
.database-document-list summary code { margin-left: 8px; }
.database-document-list pre { max-height: 340px; overflow: auto; margin: 8px 0 0; padding: 8px; background: var(--el-fill-color-light); }
</style>
