<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessage } from "element-plus";
interface Extension {
  extension: { id: string; name: string; version: string; sha256: string };
  release_id: string;
  status: string;
  error?: string;
  manifest?: {
    abi: { architecture: string; extension_build: string };
    module_sha256: string;
  };
}
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  onJob: (id: string) => Promise<void>;
  busy: (id: string) => boolean;
  installed: { id: string; version: string; binary: string; status: string; family: string }[];
  sites: { id: string; name: string; domain: string; php_version_id?: string }[];
  canEditSite: boolean;
}>();
const emit = defineEmits<{ site: [id: string] }>();
let request = 0;
const tab = ref<"overview" | "extensions" | "sites">("extensions");
const visible = ref(false),
  release = ref(""),
  loading = ref(false),
  submitting = ref(false),
  error = ref(""),
  rows = ref<Extension[]>([]);
const runtime = computed(() => props.installed.find(item => item.family === "php" && item.id === release.value));
const versions = computed(() => {
  const series = /^php-(\d+\.\d+)\./.exec(release.value)?.[1];
  if (!series) return [];
  return props.installed.filter(item => item.family === "php" && item.version.startsWith(`${series}.`) &&
    (item.status === "installed" || item.status === "verified_base"));
});
const sites = computed(() => props.sites.filter(site => site.php_version_id === release.value));
function close() {
  ++request;
  rows.value = [];
  loading.value = submitting.value = false;
}
onBeforeUnmount(close);
async function refresh() {
  const current = ++request;
  loading.value = true;
  error.value = "";
  rows.value = [];
  try {
    const result = await props.api<Extension[]>(`/php/extensions/${release.value}`);
    if (current === request) rows.value = result;
  } catch (e) {
    if (current === request) error.value = (e as Error).message;
  } finally {
    if (current === request) loading.value = false;
  }
}
async function inspect(id: string, initialTab: "overview" | "extensions" = "extensions") {
  close();
  release.value = id;
  tab.value = initialTab;
  visible.value = true;
  await refresh();
}
function changeRelease(id: string) {
  if (submitting.value || id === release.value || !versions.value.some(item => item.id === id)) return;
  release.value = id;
  void refresh();
}
async function install(extension: string) {
  const current = request;
  submitting.value = true;
  error.value = "";
  try {
    const job = await props.api<{ job_id: string }>(
      `/php/extensions/${release.value}/install`, "POST", { extension_id: extension },
    );
    if (current !== request) return;
    visible.value = false;
    ElMessage.success("扩展安装任务已提交");
    await props.onJob(job.job_id);
  } catch (e) {
    if (current === request) error.value = (e as Error).message;
  } finally {
    if (current === request) submitting.value = false;
  }
}
defineExpose({ inspect });
</script>
<template>
  <el-dialog
    v-model="visible"
    :title="'PHP 运行环境 · ' + release.replace('php-', '')"
    width="min(760px, 95vw)"
    class="php-extension-dialog app-management-surface"
    :close-on-click-modal="false"
    @close="close"
  >
    <el-select v-if="versions.length > 1" class="php-release-select" aria-label="已安装的 PHP 版本"
      :model-value="release" :disabled="submitting" @update:model-value="changeRelease">
      <el-option v-for="version in versions" :key="version.id" :label="version.version" :value="version.id" />
    </el-select>
    <el-tabs v-model="tab">
      <el-tab-pane label="运行环境" name="overview">
        <dl v-if="runtime" class="php-runtime-details">
          <dt>版本</dt><dd>{{ runtime.version }}</dd>
          <dt>安装标识</dt><dd>{{ runtime.id }}</dd>
          <dt>程序</dt><dd>{{ runtime.binary }}</dd>
          <dt>安装状态</dt><dd>{{ runtime.status === 'installed' || runtime.status === 'verified_base' ? '已安装' : runtime.status }}</dd>
          <dt>绑定网站</dt><dd>{{ sites.length }} 个</dd>
        </dl>
        <el-empty v-else description="当前运行时需要重新核对" :image-size="64" />
      </el-tab-pane>
      <el-tab-pane label="扩展管理" name="extensions">
        <p class="extension-intro">
          扩展为当前 PHP 精确版本单独编译。安装后，在「网站设置 → PHP
          参数」为需要的网站启用，CLI 同步生效。
        </p>
        <el-alert v-if="error" :title="error" type="error" :closable="false" />
        <div v-loading="loading" class="extension-list">
          <article
            v-for="row in rows"
            :key="row.extension.id"
            class="extension-card"
            :data-extension="row.extension.id"
          >
            <div class="extension-heading">
              <div>
                <strong>{{ row.extension.name }}</strong
                ><span>{{ row.extension.version }}</span>
              </div>
              <el-tag
                :type="
                  row.status === 'installed'
                    ? 'success'
                    : row.status === 'needs_attention'
                      ? 'danger'
                      : 'info'
                "
                >{{
                  row.status === "installed"
                    ? "已安装并核对"
                    : row.status === "needs_attention"
                      ? "需核对"
                      : "未安装"
                }}</el-tag
              >
            </div>
            <p>用于 PHP 应用连接 Redis 服务。</p>
            <el-alert
              v-if="row.error"
              :title="row.error"
              type="error"
              :closable="false"
            />
            <dl v-if="row.manifest">
              <dt>PHP ABI</dt>
              <dd>{{ row.manifest.abi.extension_build }}</dd>
              <dt>架构</dt>
              <dd>{{ row.manifest.abi.architecture }}</dd>
              <dt>模块 SHA-256</dt>
              <dd class="extension-hash">{{ row.manifest.module_sha256 }}</dd>
            </dl>
            <el-button
              v-if="row.status === 'not_installed'"
              type="primary"
              :loading="submitting"
              :disabled="busy(release)"
              @click="install(row.extension.id)"
              >安装到 PHP {{ release.replace("php-", "") }}</el-button
            >
            <small v-if="row.status === 'installed'"
              >已安装的扩展可供本站 PHP 版本的网站选择。</small
            >
          </article>
        </div>
      </el-tab-pane>
      <el-tab-pane label="网站与 PHP 参数" name="sites">
        <el-table :data="sites" empty-text="没有网站绑定这个精确 PHP 版本" max-height="440">
          <el-table-column prop="name" label="网站" min-width="110" />
          <el-table-column prop="domain" label="域名" min-width="140" show-overflow-tooltip />
          <el-table-column v-if="canEditSite" label="操作" width="122">
            <template #default="{row}">
              <el-button link type="primary" @click="visible = false; emit('site', row.id)">查看 PHP 参数</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
    <template #footer
      ><el-button :loading="loading" :disabled="submitting" @click="refresh"
        >重新核对</el-button
      ><el-button @click="visible = false">关闭</el-button></template
    >
  </el-dialog>
</template>
<style scoped>
.php-release-select { width: min(260px, 100%); margin-bottom: 12px; }
.php-runtime-details { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 10px 14px; }
.php-runtime-details dt { color: var(--el-text-color-secondary); }
.php-runtime-details dd { margin: 0; overflow-wrap: anywhere; }
.extension-intro {
  color: #60756a;
  line-height: 1.8;
  margin: 0 0 20px;
}
.extension-list {
  min-height: 100px;
}
.extension-card {
  border: 1px solid #e4ece7;
  padding: 20px;
  border-radius: 12px;
  background: #fbfdfb;
}
.extension-heading {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}
.extension-heading strong {
  font-size: 22px;
  text-transform: capitalize;
}
.extension-heading span {
  margin-left: 10px;
  color: #73867c;
}
.extension-card p,
.extension-card small {
  color: #6b7c72;
  line-height: 1.7;
}
.extension-card dl {
  display: grid;
  grid-template-columns: 100px 1fr;
  gap: 12px;
  font-size: 13px;
}
.extension-card dt {
  color: #73867c;
}
.extension-card dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.extension-hash {
  font-family: monospace;
  font-size: 11px;
}
@media (max-width: 600px) {
  .extension-card {
    padding: 14px;
  }
  .extension-card dl {
    grid-template-columns: 80px 1fr;
  }
  .extension-heading strong {
    font-size: 20px;
  }
}
</style>
