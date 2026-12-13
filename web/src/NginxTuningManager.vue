<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessageBox } from "element-plus";

import { nginxCapacity } from './serviceMetrics'
import { httpFields, httpProblem, parseTuningText } from "./nginxDirectives"
type Http=Record<string,string>
const http=ref<Http>({})
interface Settings {
  http?:Http;
  status_socket?: boolean;
  processes: string;
  connections: number;
}
interface TuningStatus {
 locked?:string[];removable?:string[];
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
const statusSocket = ref(false);
const statusChanged = computed(() => statusSocket.value !== !!current.value?.settings.status_socket);
const mode = ref<"auto" | "fixed">("auto"), processes = ref<number>(), connections = ref<number>();
const error = ref(""), notice = ref(""), operation = ref<"read" | "save" | "recover">();
let sequence = 0;

function revisionValid(value: unknown) {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
const httpChanges=computed(()=>httpFields.filter(([key])=>current.value?.settings.http?.[key]!==http.value[key]))
const httpError = computed(() => {
  for (const field of httpChanges.value) {
    const key = field[0], value = http.value[key];
    if (value === "" && current.value?.removable?.includes(key)) continue;
    const reason = httpProblem(field, value);
    if (reason) return reason;
  }
  return "";
});
const draft = computed<Settings | undefined>(() => {
  const fixed = processes.value, available = connections.value;
  if (available === undefined || !Number.isInteger(available) || available < 16 || available > 65536) return;
  if(httpError.value)return
  const extra = { status_socket: statusSocket.value, ...(current.value?.settings.http ? {http:{...http.value}} : {}) };
  if (mode.value === "auto") return { ...extra,processes: "auto", connections: available };
  if (fixed === undefined || !Number.isInteger(fixed) || fixed < 1 || fixed > 32) return;
  return { ...extra,processes: String(fixed), connections: available };
});
const editing=ref(false),textDraft=ref('')
const parsed = computed(() => parseTuningText(textDraft.value, current.value?.settings.http ? http.value : undefined, current.value?.locked || []))
function toggleEditor(){
 if(!editing.value){
  const settings=draft.value||current.value?.settings
  if(!settings)return
  textDraft.value = [
    "worker_processes " + settings.processes + ";",
    "worker_connections " + settings.connections + ";",
    ...httpFields.filter(([key]) => http.value[key] && !current.value?.locked?.includes(key))
      .map(([key]) => key + " " + http.value[key] + ";"),
  ].join("\n")
  editing.value=true
 }else editing.value=false
}
function useDraft(){
 const v = parsed.value.settings
 if (!v || operation.value) return
 http.value = v.http
 mode.value=v.processes==='auto'?'auto':'fixed'
 processes.value=mode.value==='fixed'?Number(v.processes):1
 connections.value=v.connections
 editing.value=false
}
const dirty = computed(() => current.value && draft.value &&
  (statusChanged.value || httpChanges.value.length>0 || current.value.settings.connections !== draft.value.connections || current.value.settings.processes !== draft.value.processes));

function accept(status: TuningStatus) {
  if (status.recovery_pending) { current.value = status; return; }
  if (!revisionValid(status.revision) || !Number.isInteger(status.listening_workers) || status.listening_workers < 1) {
    throw new Error("Nginx 当前配置和工作进程无法核对");
  }
  current.value = status;
  http.value={...status.settings.http}
  editing.value=false
  mode.value = status.settings.processes === "auto" ? "auto" : "fixed";
  processes.value = mode.value === "fixed" ? Number(status.settings.processes) : 1;
  connections.value = status.settings.connections;
  statusSocket.value = !!status.settings.status_socket;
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
      : `工作进程 ${settings!.processes === "auto" ? "自动" : settings!.processes}，每个进程最多 ${settings!.connections} 个连接。改动 ${httpChanges.value.length} 项 HTTP 参数。${statusChanged.value ? (statusSocket.value ? "开启" : "关闭") + "本机连接采集。" : ""}保存会备份主配置并平滑重载。`;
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
      const out = await props.api<TuningResult>(endpoint, "POST", { expected_revision: status.revision, settings, edit_status: true, edit_http:!!settings?.http });
      if (generation !== sequence) return;
      if (out.previous_revision !== status.revision || out.status.revision === status.revision ||
        !/^[a-f0-9]{32}$/.test(out.backup_id) || out.status.recovery_pending ||
        httpFields.some(([k])=>out.status.settings.http?.[k]!==settings!.http?.[k]) || !!out.status.settings.status_socket !== !!settings!.status_socket || out.status.settings.processes !== settings!.processes || out.status.settings.connections !== settings!.connections) {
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

      <div class="svc-actions"><span>实测 {{current.listening_workers}} 个工作进程</span><el-button :disabled="!!operation" @click="toggleEditor">{{editing?'取消编辑':'编辑配置指令'}}</el-button></div>
      <section v-if="editing">
       <p class="svc-tip">保留两条工作进程指令。每行可增加一条下方支持的 HTTP 指令，省略的参数保留表单值。恢复继承请在表单操作。</p>
       <div class="svc-actions" v-if="current.settings.http">
         <el-button v-for="[key,,hint] in httpFields" :key="key" size="small"
           :disabled="current.locked?.includes(key) || textDraft.split('\n').some(line=>line.trim().startsWith(key+' '))"
           :title="hint" @click="textDraft += '\n'+key+' ;'">{{ key }}</el-button>
       </div>
       <el-input type="textarea" aria-label="Nginx 工作进程指令" v-model="textDraft" :rows="11" maxlength="1200" spellcheck="false"/>
       <p v-if="parsed.error" role="alert">{{ parsed.error }}</p>
       <el-button :disabled="!parsed.settings||!!operation" @click="useDraft">校验并预览</el-button>
      </section>
      <template v-else>
      <div class="svc-tools nginx-presets"><span>每进程连接数</span><el-button v-for="n in [1024,4096,8192,16384]" :key="n" :disabled="!!operation" :plain="connections!==n" type="primary" @click="connections=n">{{n}}</el-button>
      <el-button :disabled="!!operation" @click="accept(current)">还原当前值</el-button></div>
      <el-form label-position="left" class="svc-fields" label-width="252px" :disabled="!!operation">
        <div class="worker-options">
          <el-form-item label="worker_processes">
            <el-radio-group v-model="mode" aria-label="工作进程模式">
              <el-radio-button value="auto">自动</el-radio-button>
              <el-radio-button value="fixed">固定数量</el-radio-button>
            </el-radio-group>
            <el-input-number v-if="mode === 'fixed'" v-model="processes" :min="1" :max="32" :precision="0" aria-label="工作进程数量" />
          </el-form-item>
          <el-form-item label="worker_connections">
            <el-input-number v-model="connections" :min="16" :max="65536" :precision="0" aria-label="worker_connections" />
          </el-form-item>
        </div>
        <el-form-item label="本机连接采集">
          <el-switch v-model="statusSocket" aria-label="本机连接采集"/>
          <span>使用专用 Unix 套接字读取 stub_status，不开放 TCP 端口</span>
        </el-form-item>
      </el-form>
      <el-form v-if="current.settings.http" class="svc-fields" label-width="252px" label-position="left" :disabled="!!operation">
        <el-form-item v-for="[key,label,hint] in httpFields" :key="key" :label="key" :class="{'tune-edited':http[key]!==current.settings.http[key]}">
          <el-select v-if="key==='gzip'" :disabled="current.locked?.includes(key)" :aria-label="key" v-model="http[key]" placeholder="未显式设置">
            <el-option label="开启" value="on"/><el-option label="关闭" value="off"/>
          </el-select>
          <el-input v-else :aria-label="key" v-model="http[key]" :disabled="current.locked?.includes(key)" maxlength="12" :placeholder="hint"/>
          <span>{{label}} {{current.locked?.includes(key)?'· 自定义格式，只读':''}}</span>
          <el-button v-if="http[key]!==current.settings.http[key]" link :aria-label="'撤销 '+key" @click="http[key]=current.settings.http[key]">撤销</el-button>
          <el-button v-else-if="current.removable?.includes(key)" link @click="http[key]=''">恢复继承</el-button>
        </el-form-item>
      </el-form>
      <el-alert v-if="httpError" type="warning" :closable="false" :title="httpError"/>
      <div v-if="httpChanges.length" class="svc-review" aria-label="HTTP 参数变化"><div v-for="[key] in httpChanges" :key="key"><code>{{key}}</code><span>{{current.settings.http?.[key]||'继承'}}</span><span>→ {{http[key]||'继承'}}</span></div></div>
      <p class="svc-tip">HTTP 全局参数影响未单独覆盖该值的站点。未填写时保留原配置，带 k 和 m 的尺寸分别按 KiB 和 MiB 解析。</p>
      <div v-if="draft" class="svc-kpis">
        <div>当前连接槽位<strong>{{nginxCapacity(current.listening_workers,current.settings.connections)?.toLocaleString()||'—'}}</strong></div>
        <div>调整后估算<strong>{{nginxCapacity(draft.processes==='auto'?current.listening_workers:Number(draft.processes),draft.connections)?.toLocaleString()||'—'}}</strong></div>
      </div>
      <p class="svc-tip">工作进程数 × 每进程连接数。自动模式沿用实测进程数，反向代理连接和文件描述符限制都会影响实际并发量。</p>
      <pre v-if="draft && (current.settings.processes!==draft.processes || current.settings.connections!==draft.connections)" class="svc-diff">worker_processes　{{current.settings.processes}} → {{draft.processes}}
worker_connections　{{current.settings.connections}} → {{draft.connections}}</pre>
      </template>
    </template>
    <div class="nginx-performance-actions">
      <span v-if="!editing && draft && dirty">待应用 {{ Number(statusChanged) + httpChanges.length + Number(current?.settings.processes !== draft.processes) + Number(current?.settings.connections !== draft.connections) }} 项</span>
      <el-button :disabled="!!operation" @click="refresh">刷新配置</el-button>
      <el-button v-if="current && !current.recovery_pending" type="primary" :disabled="!!operation || editing || !dirty || !draft" @click="apply()">保存并重载</el-button>
    </div>
  </section>
</template>

<style scoped>
.nginx-performance { min-height: 100px; display: grid; grid-template-columns:minmax(0,1fr); gap: 6px; }
.nginx-performance-count { margin: 0; }
.nginx-presets{margin:0;}
.nginx-performance :deep(.el-textarea__inner) {font:13px/1.7 ui-monospace,monospace;margin-block:10px}
.nginx-performance p[role="alert"] {color:var(--el-color-danger)}
.nginx-performance-actions > span {margin-right:auto;font-variant-numeric:tabular-nums}
.worker-options :deep(.el-form-item__content), .nginx-performance-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.nginx-performance-actions{position:sticky;bottom:0;background:var(--el-bg-color);padding:10px 0;border-top:1px solid var(--line);z-index:2}
.nginx-performance-actions :deep(.el-button) { margin-left: 0; }
</style>
