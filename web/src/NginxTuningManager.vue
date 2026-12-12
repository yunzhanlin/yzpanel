<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessageBox } from "element-plus";

import { nginxCapacity,parseWorkerDraft } from './serviceMetrics'
interface Settings {
  processes: string;
  connections: number;
}
interface TuningStatus {
  revision?: string;
  settings: Settings;
  listening_workers: number;
  recovery_pending: boolean;
}
interface TuningResult {
  previous_revision: string;
  backup_id: string;
  status: TuningStatus;
}
const props = defineProps<{ api: <T>(path: string, method?: string, body?: unknown) => Promise<T> }>();
const emit = defineEmits<{ busy: [value: boolean];saved:[] }>();
const endpoint = "/runtimes/nginx/tuning";
const current = ref<TuningStatus>();
const mode = ref<"auto" | "fixed">("auto"), processes = ref<number>(), connections = ref<number>();
const error = ref(""), notice = ref(""), operation = ref<"read" | "save" | "recover">();
let sequence = 0;

function revisionValid(value: unknown) {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
const draft = computed<Settings | undefined>(() => {
  const fixed = processes.value, available = connections.value;
  if (available === undefined || !Number.isInteger(available) || available < 16 || available > 65536) return;
  if (mode.value === "auto") return { processes: "auto", connections: available };
  if (fixed === undefined || !Number.isInteger(fixed) || fixed < 1 || fixed > 32) return;
  return { processes: String(fixed), connections: available };
});
const editing=ref(false),textDraft=ref('')
const parsed=computed(()=>parseWorkerDraft(textDraft.value))
function toggleEditor(){
 if(!editing.value){
  const settings=draft.value||current.value?.settings
  if(!settings)return
  textDraft.value='worker_processes '+settings.processes+';\nworker_connections '+settings.connections+';'
  editing.value=true
 }else editing.value=false
}
function useDraft(){
 if(!parsed.value||operation.value)return
 const v=parsed.value
 mode.value=v.processes==='auto'?'auto':'fixed'
 processes.value=mode.value==='fixed'?Number(v.processes):1
 connections.value=v.connections
 editing.value=false
}
const dirty = computed(() => current.value && draft.value &&
  (current.value.settings.connections !== draft.value.connections || current.value.settings.processes !== draft.value.processes));

function accept(status: TuningStatus) {
  if (status.recovery_pending) { current.value = status; return; }
  if (!revisionValid(status.revision) || !Number.isInteger(status.listening_workers) || status.listening_workers < 1) {
    throw new Error("Nginx 当前配置和工作进程无法核对");
  }
  current.value = status;
  editing.value=false
  mode.value = status.settings.processes === "auto" ? "auto" : "fixed";
  processes.value = mode.value === "fixed" ? Number(status.settings.processes) : 1;
  connections.value = status.settings.connections;
}

async function refresh() {
  const generation = ++sequence;
  operation.value = "read";
  current.value = undefined;
  error.value = "";
  try {
    const out = await props.api<TuningStatus>(endpoint);
    if (generation === sequence) accept(out);
  } catch (cause) {
    if (generation === sequence) error.value = cause instanceof Error ? cause.message : "读取 Nginx 性能配置失败";
  } finally {
    if (generation === sequence) operation.value = undefined;
  }
}

async function apply(recover = false) {
  const status = current.value, settings = draft.value;
  if (operation.value || !status || (recover ? !status.recovery_pending : !dirty.value || !settings || !status.revision)) return;
  const generation = ++sequence;
  const title = recover ? "处理原恢复记录" : "应用 Nginx 性能参数";
  operation.value = recover ? "recover" : "save";
  emit("busy", true);
  notice.value = error.value = "";
  try {
    const request = recover
      ? "核对待处理记录，保留备份，并确认恢复后的 Nginx 配置。"
      : `工作进程 ${settings!.processes === "auto" ? "自动" : settings!.processes}，每个进程最多 ${settings!.connections} 个连接。保存会备份主配置并平滑重载。`;
    const confirmed = await ElMessageBox.confirm(request, title, {
      confirmButtonText: recover ? "核对并恢复" : "备份并应用", cancelButtonText: "取消", type: "warning",
    }).then(() => true, () => false);
    if (!confirmed || generation !== sequence) return;
    if (recover) {
      const out = await props.api<{ recovered: boolean }>(`${endpoint}/recover`, "POST", { confirm: true });
      if (generation !== sequence) return;
      if (!out.recovered) throw new Error("Nginx 恢复回执无法核对，请刷新");
      notice.value = "已核对原配置恢复结果。";
      await refresh();
    } else {
      const out = await props.api<TuningResult>(endpoint, "POST", { expected_revision: status.revision, settings });
      if (generation !== sequence) return;
      if (out.previous_revision !== status.revision || out.status.revision === status.revision ||
        !/^[a-f0-9]{32}$/.test(out.backup_id) || out.status.recovery_pending ||
        out.status.settings.processes !== settings!.processes || out.status.settings.connections !== settings!.connections) {
        throw new Error("性能配置回执无法核对，请刷新");
      }
      accept(out.status);
      emit("saved");
      notice.value = `新工作进程已接管监听。备份编号 ${out.backup_id}`;
    }
  } catch (cause) {
    if (generation === sequence) {
      await refresh();
      if (sequence === generation + 1) error.value = cause instanceof Error ? cause.message : "操作结果待核对，请刷新";
    }
  } finally {
    if (generation === sequence || generation + 1 === sequence) {
      emit("busy", false);
      if (generation === sequence) operation.value = undefined;
    }
  }
}

onBeforeUnmount(() => { sequence++; emit("busy", false); });
void refresh();
</script>

<template>
  <section v-loading="operation === 'read'" aria-label="Nginx 性能调整" class="nginx-performance">
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <el-alert v-if="notice" :title="notice" type="success" :closable="false" />
    <template v-if="current?.recovery_pending">
      <el-alert title="发现待处理的配置记录。应用新设置前请先核对恢复。" type="warning" :closable="false" />
      <el-button type="warning" plain :disabled="!!operation" @click="apply(true)">核对并恢复</el-button>
    </template>
    <template v-else-if="current">
      <p class="nginx-performance-count">当前监听工作进程 <strong>{{ current.listening_workers }}</strong></p>
      <div class="svc-actions"><el-button :disabled="!!operation" @click="toggleEditor">{{editing?'取消编辑':'编辑配置指令'}}</el-button></div>
      <section v-if="editing">
       <p>第一行对应主配置中的 worker_processes，第二行对应 events 中的 worker_connections。其余内容保持不变。</p>
       <el-input type="textarea" aria-label="Nginx 工作进程指令" v-model="textDraft" :rows="4" maxlength="180"/>
       <p v-if="!parsed" role="alert">工作进程可用 auto 或 1–32，连接数可用 16–65536。请按上面的顺序保留两条指令及分号。</p>
       <el-button :disabled="!parsed||!!operation" @click="useDraft">校验并预览</el-button>
      </section>
      <template v-else>
      <div class="svc-tools"><span>每进程连接数</span><el-button v-for="n in [1024,4096,8192,16384]" :key="n" :disabled="!!operation" :plain="connections!==n" type="primary" @click="connections=n">{{n}}</el-button>
      <el-button :disabled="!!operation || !dirty" @click="accept(current)">还原当前值</el-button></div>
      <el-form label-position="top"  :disabled="!!operation">
        <div class="nginx-performance-fields">
          <el-form-item label="工作进程">
            <el-radio-group v-model="mode" aria-label="工作进程模式">
              <el-radio-button value="auto">自动</el-radio-button>
              <el-radio-button value="fixed">固定数量</el-radio-button>
            </el-radio-group>
            <el-input-number v-if="mode === 'fixed'" v-model="processes" :min="1" :max="32" :precision="0" aria-label="工作进程数量" />
          </el-form-item>
          <el-form-item label="每进程最大连接数">
            <el-input-number v-model="connections" :min="16" :max="65536" :precision="0" aria-label="每进程最大连接数" />
          </el-form-item>
        </div>
      </el-form>
      <div v-if="draft" class="svc-kpis">
        <div>当前连接槽位<strong>{{nginxCapacity(current.listening_workers,current.settings.connections)?.toLocaleString()||'—'}}</strong></div>
        <div>调整后估算<strong>{{nginxCapacity(draft.processes==='auto'?current.listening_workers:Number(draft.processes),draft.connections)?.toLocaleString()||'—'}}</strong></div>
      </div>
      <p class="svc-tip">工作进程数 × 每进程连接数。自动模式沿用实测进程数，反向代理连接和文件描述符限制都会影响实际并发量。</p>
      <pre v-if="dirty && draft" class="svc-diff">worker_processes　{{current.settings.processes}} → {{draft.processes}}
worker_connections　{{current.settings.connections}} → {{draft.connections}}</pre>
      </template>
    </template>
    <div class="nginx-performance-actions">
      <el-button :disabled="!!operation" @click="refresh">刷新配置</el-button>
      <el-button v-if="current && !current.recovery_pending" type="primary" :disabled="!!operation || editing || !dirty || !draft" @click="apply()">保存并重载</el-button>
    </div>
  </section>
</template>

<style scoped>
.nginx-performance { min-height: 100px; display: grid; gap: 12px; }
.nginx-performance-count { margin: 0; }
.nginx-performance-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr)); gap: 12px; }
.nginx-performance-fields :deep(.el-form-item__content), .nginx-performance-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.nginx-performance-actions :deep(.el-button) { margin-left: 0; }
</style>
