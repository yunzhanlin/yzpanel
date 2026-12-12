<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { hostBytes, hostInteger } from "./hostDisk";
import { formatPanelDateTime } from "./panelTime";

interface Snapshot {
  server_id: string;
  release_id: string;
  data_directory: string;
  filesystem: string;
  mount_point: string;
  physical_mount_point?: string;
  read_only: boolean;
  total_bytes: string;
  available_bytes: string;
  sampled_at: string;
}

interface MigrationTarget {
  mount_point: string;
  mount_id: string;
  mount_binding_sha256: string;
  filesystem: "ext4" | "xfs";
  available_bytes: string;
  persistent: boolean;
}
interface MigrationPreview {
  server_id: string;
  release_id: string;
  source: string;
  source_mount_id: string;
  source_mount_binding_sha256: string;
  data_bytes: string;
  required_bytes: string;
  sampled_at: string;
  targets: MigrationTarget[];
}

const props = defineProps<{
  server: { id: string; name: string; release_id: string; port: number; status: string };
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  busy?: boolean;
}>();
const emit = defineEmits<{ "move-job": [id: string] }>();
const snapshot = ref<Snapshot>();
const error = ref("");
const loading = ref(false);
let sequence = 0;

async function refresh() {
  const current = ++sequence;
  const { id, release_id: release } = props.server;
  snapshot.value = undefined;
  loading.value = true;
  error.value = "";
  try {
    const next = await props.api<Snapshot>(`/databases/instances/${id}/storage`);
    if (current !== sequence) return;
    if (next.server_id !== id || next.release_id !== release || next.data_directory !== `/srv/panel/mysql/${id}/data` ||
        next.physical_mount_point !== undefined && !mountPoint.test(next.physical_mount_point) ||
        typeof next.read_only !== "boolean" || !hostInteger(next.total_bytes) || !hostInteger(next.available_bytes) ||
        next.total_bytes === "0" || BigInt(next.available_bytes) > BigInt(next.total_bytes)) {
      throw new Error("存储信息与所选实例不一致，请刷新后重试");
    }
    snapshot.value = next;
  } catch (cause) {
    if (current === sequence) error.value = cause instanceof Error ? cause.message : "暂时无法读取 MySQL 存储信息";
  } finally {
    if (current === sequence) loading.value = false;
  }
}

const migration = ref<MigrationPreview>();
const migrationError = ref("");
const migrationLoading = ref(false);
const moving = ref("");
const mountPoint = /^\/(?:mnt|srv\/panel-storage)\/[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/;
const mountDigest = /^[a-f0-9]{64}$/;
let migrationSequence = 0;

async function previewMigration() {
  if (props.server.status !== "stopped" || migrationLoading.value || moving.value || props.busy) return;
  const { id, release_id: release } = props.server;
  const request = ++migrationSequence;
  migration.value = undefined;
  migrationError.value = "";
  migrationLoading.value = true;
  try {
    const next = await props.api<MigrationPreview>(`/databases/instances/${id}/storage/migration`);
    if (request !== migrationSequence) return;
    if (next.server_id !== id || next.release_id !== release || next.source !== `/srv/panel/mysql/${id}/data` ||
        !hostInteger(next.source_mount_id) || next.source_mount_id === "0" || !mountDigest.test(next.source_mount_binding_sha256) ||
        !hostInteger(next.data_bytes) || next.data_bytes === "0" || !hostInteger(next.required_bytes) ||
        BigInt(next.required_bytes) <= BigInt(next.data_bytes) || !Number.isFinite(Date.parse(next.sampled_at)) ||
        !Array.isArray(next.targets) || next.targets.length > 16 ||
        next.targets.some((target, index) => !mountPoint.test(target.mount_point) ||
          !hostInteger(target.mount_id) || target.mount_id === "0" || target.mount_id === next.source_mount_id ||
          !mountDigest.test(target.mount_binding_sha256) || !["ext4", "xfs"].includes(target.filesystem) ||
          typeof target.persistent !== "boolean" || !hostInteger(target.available_bytes) || index > 0 && next.targets[index - 1].mount_point >= target.mount_point) ||
        new Set(next.targets.map(target => target.mount_id)).size !== next.targets.length) {
      throw new Error("迁移预检结果与当前 MySQL 实例或挂载不一致");
    }
    migration.value = next;
  } catch (cause) {
    if (request === migrationSequence) migrationError.value = cause instanceof Error ? cause.message : "暂时无法检查迁移条件";
  } finally {
    if (request === migrationSequence) migrationLoading.value = false;
  }
}

function canMove(preview: MigrationPreview, target: MigrationTarget) {
  return props.server.status === "stopped" && target.persistent && BigInt(target.available_bytes) >= BigInt(preview.required_bytes);
}

async function moveStorage(target: MigrationTarget) {
  const preview = migration.value;
  if (!preview || moving.value || props.busy || !canMove(preview, target)) return;
  const request = migrationSequence, { id, name } = props.server;
  moving.value = target.mount_id;
  migrationError.value = "";
  try {
    await ElMessageBox.confirm(
      `将「${name}」的数据目录迁移到 ${target.mount_point}？迁移期间实例保持停机。原目录会保留，后续启动将使用核对通过的新副本。`,
      "迁移 MySQL 数据目录",
      { type: "warning", confirmButtonText: "迁移数据", cancelButtonText: "取消" },
    );
    if (request !== migrationSequence || props.busy || !canMove(preview, target)) return;
    const { job_id } = await props.api<{ job_id: string }>(`/databases/instances/${id}/storage/migration`, "POST", {
      release_id: preview.release_id,
      source_mount_binding_sha256: preview.source_mount_binding_sha256,
      target_mount_binding_sha256: target.mount_binding_sha256,
      target: target.mount_point,
    });
    if (request !== migrationSequence) return;
    if (!/^[a-f0-9]{32}$/.test(job_id)) throw new Error("请在任务中心核对迁移请求");
    emit("move-job", job_id);
  } catch (cause) {
    if (request === migrationSequence && cause instanceof Error) migrationError.value = cause.message;
  } finally {
    if (request === migrationSequence) moving.value = "";
  }
}

watch(() => [props.server.id, props.server.release_id, props.server.port], refresh, {immediate: true});
watch(() => [props.server.id, props.server.release_id, props.server.port, props.server.status], () => {
  migrationSequence++;
  migration.value = undefined;
  migrationError.value = "";
  migrationLoading.value = false;
  moving.value = "";
});
onBeforeUnmount(() => { sequence++; migrationSequence++; });
</script>

<template>
  <section v-loading="loading" aria-label="MySQL 数据目录与文件系统容量" class="mysql-storage">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <dl v-if="snapshot">
      <dt>数据目录</dt><dd>{{ snapshot.data_directory }}</dd>
      <dt>挂载点</dt><dd>{{ snapshot.mount_point }}</dd>
      <dt v-if="snapshot.physical_mount_point">当前数据盘</dt><dd v-if="snapshot.physical_mount_point">{{ snapshot.physical_mount_point }}</dd>
      <dt>文件系统</dt><dd>{{ snapshot.filesystem }} · {{ snapshot.read_only ? '只读' : '可写' }}</dd>
      <dt>文件系统总容量</dt><dd>{{ hostBytes(snapshot.total_bytes) }}</dd>
      <dt>普通账户可用容量</dt><dd>{{ hostBytes(snapshot.available_bytes) }}</dd>
      <dt>核对时间</dt><dd>{{ formatPanelDateTime(snapshot.sampled_at) }}</dd>
    </dl>
    <el-button :loading="loading" @click="refresh">刷新存储信息</el-button>
  </section>
  <section class="mysql-storage mysql-migration" aria-label="数据目录迁移预检">
    <div class="mysql-migration-heading">
      <h4>数据目录迁移</h4>
      <el-button :loading="migrationLoading" :disabled="server.status !== 'stopped' || busy || !!moving" @click="previewMigration">检查迁移条件</el-button>
    </div>
    <p v-if="server.status !== 'stopped'">停止所选 MySQL 实例后可检查迁移条件。</p>
    <el-alert v-if="migrationError" :title="migrationError" type="error" :closable="false" />
    <template v-if="migration">
      <dl>
        <dt>原目录数据量</dt><dd>{{ hostBytes(migration.data_bytes) }}</dd>
        <dt>含预留的所需空间</dt><dd>{{ hostBytes(migration.required_bytes) }}</dd>
        <dt>核对时间</dt><dd>{{ formatPanelDateTime(migration.sampled_at) }}</dd>
      </dl>
      <el-table v-if="migration.targets.length" :data="migration.targets" row-key="mount_id" max-height="320">
        <el-table-column prop="mount_point" label="目标挂载点" min-width="170" />
        <el-table-column prop="filesystem" label="文件系统" width="94" />
        <el-table-column label="可用空间" min-width="110">
          <template #default="{ row }">{{ hostBytes(row.available_bytes) }}</template>
        </el-table-column>
        <el-table-column label="空间核对" min-width="100">
          <template #default="{ row }">
            <el-tag v-if="BigInt(row.available_bytes) >= BigInt(migration.required_bytes)" type="success">充足</el-tag>
            <el-tag v-else type="warning">不足</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="开机可挂载" min-width="108">
          <template #default="{ row }">{{ row.persistent ? "已配置" : "未配置" }}</template>
        </el-table-column>
        <el-table-column label="操作" width="90">
          <template #default="{ row }">
            <el-button link type="primary" :loading="moving === row.mount_id"
              :disabled="busy || !!moving || !canMove(migration!, row)" @click="moveStorage(row)">迁移</el-button>
          </template>
        </el-table-column>
      </el-table>
      <p v-if="migration.targets.some(target => !target.persistent)">通过 /etc/fstab 或持久 systemd 挂载单元配置目标盘后，可提交迁移。</p>
      <el-empty v-if="!migration.targets.length" description="暂无符合条件的独立 ext4 或 XFS 挂载。支持 /mnt 和 /srv/panel-storage 下的受管挂载点。" :image-size="44" />
    </template>
  </section>
</template>

<style scoped>
.mysql-storage dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 14px; }
.mysql-storage dt { color: var(--el-text-color-secondary); }
.mysql-storage dd { margin: 0; overflow-wrap: anywhere; }
.mysql-storage .el-alert { margin-bottom: 12px; }
.mysql-migration { margin-top: 18px; padding-top: 12px; border-top: 1px solid var(--el-border-color-lighter); }
.mysql-migration-heading { display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center; }
.mysql-migration-heading h4 { margin: 0; }
.mysql-migration p { color: var(--el-text-color-secondary); }
</style>
