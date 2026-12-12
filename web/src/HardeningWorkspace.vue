<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from "vue";
import { ElMessageBox } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import { authenticationLabel, rootLoginLabel } from "./serverSummary";
import SSHAuthJournal from "./SSHAuthJournal.vue";
import TaskHostInventory from "./TaskHostInventory.vue";
import HardeningOperations from "./HardeningOperations.vue";
import HardeningProcesses from "./HardeningProcesses.vue";
import { buildHardeningAuditExport, type HardeningInspection as Inspection, type HardeningTransaction as Transaction } from "./hardeningAuditExport";

type API = <T>(path: string, method?: string, body?: unknown, key?: string, signal?: AbortSignal) => Promise<T>;
const props=defineProps<{api:API;onInstall:(id:string,settings:Record<string,unknown>)=>Promise<string>;onJob:(id:string)=>Promise<void>;canReadHostAudit?:boolean}>();
const emit=defineEmits<{refreshed:[]}>();
const view=ref<Inspection>(), error=ref(""), busy=ref(false), loading=ref(false), profile=ref("baseline"), filter=ref("all"), tab=ref("parameters");
const inventoryView = ref("services");
const inventoryViews = [
  { label: "进程", value: "processes" },
  { label: "系统服务", value: "services" },
  { label: "开机启动", value: "startup" },
  { label: "本机账户", value: "accounts" },
  { label: "系统计划任务", value: "cron" },
  { label: "当前 SSH 会话", value: "ssh" },
  { label: "关键文件", value: "critical-files" },
];
interface SSHInspection {
  available: boolean;
  active: boolean;
  enabled: boolean;
  ports: number[] | null;
  password_authentication: string;
  permit_root_login: string;
  pubkey_authentication: string;
  x11_forwarding: string;
  max_auth_tries: number;
  warnings: string[] | null;
  checked_at: string;
}
const sshInspection = ref<SSHInspection>();
const sshLoading = ref(false);
const sshError = ref("");

async function readSSHInspection() {
  if (sshLoading.value || disposed) return;
  sshLoading.value = true;
  sshError.value = "";
  sshInspection.value = undefined;
  try {
    const result = await props.api<SSHInspection>("/security/ssh");
    if (disposed) return;
    if (typeof result.available !== "boolean" || typeof result.active !== "boolean" || typeof result.enabled !== "boolean" ||
        !Number.isFinite(Date.parse(result.checked_at)) || !Number.isSafeInteger(result.max_auth_tries) || result.max_auth_tries < 0 ||
        result.ports !== null && (!Array.isArray(result.ports) ||
          result.ports.some(port => !Number.isInteger(port) || port < 1 || port > 65535)) ||
        result.warnings !== null && (!Array.isArray(result.warnings) || result.warnings.some(warning => typeof warning !== "string"))) {
      throw new Error("SSH 当前策略无法核对");
    }
    sshInspection.value = result;
  } catch (cause) {
    if (!disposed) sshError.value = cause instanceof Error ? cause.message : "SSH 当前策略读取失败";
  } finally {
    if (!disposed) sshLoading.value = false;
  }
}
interface SSHJail {
  name: string;
  currently_banned: number;
  total_banned: number;
  banned_ips: string[];
}
interface Fail2banStatus {
  installed: boolean;
  active: boolean;
  jails: SSHJail[];
  detail?: string;
}
const banStatus = ref<Fail2banStatus>();
const banLoading = ref(false);
const banError = ref("");
const banNotice = ref("");
const unbanAddress = ref("");
const sshJail = computed(() => banStatus.value?.jails.find(jail => jail.name === "sshd"));

async function readSSHBans() {
  if (banLoading.value || disposed) return;
  banNotice.value = "";
  banLoading.value = true;
  banStatus.value = undefined;
  banError.value = "";
  try {
    const result = await props.api<Fail2banStatus>("/security/fail2ban");
    if (disposed) return;
    if (typeof result?.installed !== "boolean" || typeof result.active !== "boolean" ||
        !Array.isArray(result.jails) || result.jails.some(jail => !jail || typeof jail.name !== "string") ||
        result.detail !== undefined && typeof result.detail !== "string") {
      throw new Error("SSH 封禁状态无法核对");
    }
    if (result.active && result.detail) throw new Error(result.detail);
    const jails = result.jails.filter(jail => jail.name === "sshd");
    if (jails.length > 1 || jails.some(jail => !Array.isArray(jail.banned_ips) || jail.banned_ips.length > 500 ||
        jail.currently_banned !== jail.banned_ips.length || !Number.isSafeInteger(jail.total_banned) ||
        jail.total_banned < 0 || new Set(jail.banned_ips).size !== jail.banned_ips.length ||
        jail.banned_ips.some(address => typeof address !== "string" || !/^[\da-f:.]{2,45}$/i.test(address)))) {
      throw new Error("SSH 封禁清单无法核对");
    }
    banStatus.value = result;
  } catch (cause) {
    if (!disposed) banError.value = cause instanceof Error ? cause.message : "SSH 封禁状态读取失败";
  } finally {
    if (!disposed) banLoading.value = false;
  }
}
async function unbanSSHAddress(address: string) {
  if (!props.canReadHostAudit || disposed || banLoading.value || unbanAddress.value ||
      !sshJail.value?.banned_ips.includes(address)) return;
  unbanAddress.value = address;
  banNotice.value = "";
  try {
    try {
      await ElMessageBox.confirm(`确认从 SSH 的 sshd Jail 解除 ${address} 的封禁？`, "解除 SSH 封禁", {
        type: "warning", confirmButtonText: "解除封禁", cancelButtonText: "取消",
      });
    } catch {
      return;
    }
    if (disposed || !props.canReadHostAudit || !sshJail.value?.banned_ips.includes(address)) return;
    try {
      const receipt = await props.api<{ jail: string; ip: string; unbanned: boolean }>(
        "/security/fail2ban/unban", "POST", { jail: "sshd", ip: address });
      if (receipt?.jail !== "sshd" || receipt.ip !== address || receipt.unbanned !== true) {
        throw new Error("SSH 解封回执无法核对");
      }
      await readSSHBans();
      if (disposed || banError.value) return;
      if (!banStatus.value?.active || !sshJail.value) {
        banError.value = "无法回读运行中的 sshd Jail";
      } else if (sshJail.value.banned_ips.includes(address)) {
        banError.value = `${address} 仍在当前 SSH 封禁清单中`;
      } else {
        banNotice.value = `${address} 已解除 SSH 封禁`;
      }
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : "SSH 解封未确认";
      await readSSHBans();
      if (!disposed) banError.value ||= message;
    }
  } finally {
    if (!disposed) unbanAddress.value = "";
  }
}

watch(tab, value => {
  if (value === "ssh") void readSSHInspection();
  if (value === "ssh-bans" && !unbanAddress.value) void readSSHBans();
});
type HardeningAction = "install" | "configure" | "uninstall" | "recover";
interface Ticket { action: HardeningAction; key: string; job?: string; recoveryID?: string }
interface OriginalJob { id: string; kind: string; state: string; error: string }
const ticket = shallowRef<Ticket>();
const reviewed = shallowRef<{ action: HardeningAction; job: OriginalJob }>();
let disposed=false, generation=0;
let jobReadbackTimer: ReturnType<typeof setTimeout> | undefined;
const id=/^[a-f0-9]{32}$/, hash=/^[a-f0-9]{64}$/;
const knownKeys=new Set(["fs.protected_fifos","fs.protected_hardlinks","fs.protected_regular","fs.protected_symlinks","kernel.dmesg_restrict","kernel.kptr_restrict","kernel.unprivileged_bpf_disabled","kernel.yama.ptrace_scope","net.ipv4.conf.all.accept_redirects","net.ipv4.conf.all.log_martians","net.ipv4.conf.all.send_redirects","net.ipv4.conf.default.accept_redirects","net.ipv4.conf.default.send_redirects","net.ipv6.conf.all.accept_redirects","net.ipv6.conf.default.accept_redirects"]);
function transaction(v:Transaction){
  return v && id.test(v.id) && hash.test(v.sha256) && typeof v.recovery_permitted==="boolean"
    && [v.state,v.action,v.from_profile,v.to_profile,v.detail].every(x=>typeof x==="string")
    && Number.isFinite(Date.parse(v.started_at)) && (!v.finished_at || Number.isFinite(Date.parse(v.finished_at)));
}
function validate(v:Inspection):boolean {
  return v?.format===1 && typeof v.installed==="boolean" && typeof v.healthy==="boolean" && typeof v.originals_complete==="boolean" && typeof v.config_matches==="boolean" && typeof v.detail==="string" && typeof v.checked_at==="string" && Number.isFinite(Date.parse(v.checked_at))
    && typeof v.version==="string" && typeof v.profile==="string" && Number.isSafeInteger(v.retained_temporaries) && v.retained_temporaries>=0
    && Array.isArray(v.parameters) && v.parameters.length===knownKeys.size && new Set(v.parameters.map(p=>p.key)).size===knownKeys.size
    && v.parameters.every(p=>knownKeys.has(p.key) && [p.actual,p.target,p.original,p.detail].every(x=>typeof x==="string") && [p.managed,p.original_known,p.reversible,p.drift].every(x=>typeof x==="boolean"))
    && Array.isArray(v.history) && v.history.length<=128 && v.history.every(transaction) && (v.pending===null || transaction(v.pending));
}
async function refresh() {
  if (disposed || loading.value || busy.value) return;
  if (jobReadbackTimer) clearTimeout(jobReadbackTimer);
  const epoch = ++generation;
  const original = ticket.value;
  loading.value = true;
  error.value = "";
  try {
    const job = original?.job ? await props.api<OriginalJob>(`/software/system-hardening/jobs/${original.job}`) : undefined;
    if (disposed || epoch !== generation) return;
    if (original?.job && (!job || job.id !== original.job || job.kind !== `software_${original.action}` ||
        typeof job.error !== "string" || !["queued", "running", "succeeded", "failed", "needs_attention", "cancelled"].includes(job.state))) {
      throw Error("系统加固原任务身份或状态无法核对，原请求已保留");
    }
    if (job?.state === "queued" || job?.state === "running") {
      reviewed.value = { action: original!.action, job };
      jobReadbackTimer = setTimeout(() => void refresh(), 1250);
      return;
    }
    view.value = undefined;
    const out = await props.api<Inspection>("/software/system-hardening/inspection");
    if (disposed || epoch !== generation) return;
    if (!validate(out)) throw Error("系统加固完整状态无法核对");
    view.value = out;
    profile.value = out.profile || "baseline";
    if (original && job && ticket.value === original) {
      reviewed.value = { action: original.action, job };
      const finished = ["succeeded", "failed", "cancelled"].includes(job.state);
      const canRecover = job.state === "needs_attention" && out.pending?.recovery_permitted === true &&
        out.pending.id === (original.recoveryID ?? job.id);
      if (finished || canRecover) ticket.value = undefined;
    }
  } catch (e) {
    if (!disposed && epoch === generation) error.value = (e as Error).message;
  } finally {
    if (!disposed && epoch === generation) { loading.value = false; emit("refreshed"); }
  }
}
const drift=computed(()=>view.value?.parameters.filter(p=>p.drift).length || 0);
const rows=computed(()=>view.value?.parameters.filter(p=>filter.value==="all" || filter.value==="managed"&&p.managed || filter.value==="drift"&&p.drift || filter.value==="locked"&&!p.reversible) || []);
const exportDisabled=computed(()=>!view.value || loading.value || busy.value || !!ticket.value || !!error.value);
function exportInspection(){
  const source=view.value;if(!source || exportDisabled.value)return;
  const {filename,text}=buildHardeningAuditExport(source);
  const url=URL.createObjectURL(new Blob([text],{type:"application/json;charset=utf-8"}));
  const link=document.createElement("a");link.href=url;link.download=filename;
  document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
const disabled=computed(()=>!view.value || loading.value || busy.value || !!ticket.value || !!view.value.pending);
const profileName=(p:string)=>p==="strict"?"严格基线":p==="baseline"?"基础基线":"未安装";
const actionName=(a:string)=>({install:"安装",configure:"配置",uninstall:"卸载",update:"更新",recover:"显式恢复"}[a] || a);
function newKey(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,"0")).join("");}
async function submit(action: HardeningAction){
  const captured=view.value;if(!captured || busy.value || ticket.value || loading.value || disposed)return;
  if(action!=="recover" && captured.pending)return;
  const pending=captured.pending;
  if(action==="recover" && (!pending || !pending.recovery_permitted))return;
  try{
    await ElMessageBox.confirm(action==="recover" ? `仅按原事务 ${pending!.id} 和完整 SHA-256 ${pending!.sha256} 核对恢复。若已持久提交，仅收尾记录，不回滚已提交基线；若存在外部修改则拒绝覆盖。` : action==="uninstall" ? "仅恢复完整原值记录，移除云栈受管配置；不重启系统，不猜测系统默认值。" : `应用${profileName(profile.value)}。先记录本次实际值和完整文件，再逐项验证；不可即时撤销的内核锁定值会被拒绝。`,actionName(action)+"系统基线加固",{type:"warning",confirmButtonText:action==="recover"?"按原事务恢复":"确认"});
    if(disposed || captured!==view.value)return;
    busy.value=true;error.value="";
    const original: Ticket = { action, key: newKey(), recoveryID: action === "recover" ? pending?.id : undefined };
    ticket.value = original;
    reviewed.value = undefined;
    const job=action==="install" ? await props.onInstall("system-hardening",{profile:profile.value}) : (await props.api<{job_id:string}>(`/software/system-hardening/${action}`,"POST",{settings:action==="recover"?{transaction_id:pending!.id,sha256:pending!.sha256,confirm:pending!.id}:action==="uninstall"?{}:{profile:profile.value}},original.key)).job_id;
    if(!id.test(job))throw Error("回复缺少有效原任务身份；未自动重发");
    if(disposed || ticket.value !== original)return;
    ticket.value = { ...original, job };
  }catch(e){if(!disposed && (e as Error)?.message!=="cancel" && (e as Error)?.message!=="close")error.value=(e as Error)?.message || "请求结果未确认；请核对原任务，未自动重发";}
  finally {
    if (!disposed) {
      busy.value = false;
      if (ticket.value?.job) await refresh();
    }
  }
}
async function showOriginal(){const job=ticket.value?.job ?? reviewed.value?.job.id;if(job&&!ticket.value&&!busy.value)await props.onJob(job);}
onMounted(refresh);onUnmounted(()=>{disposed=true;++generation;if(jobReadbackTimer)clearTimeout(jobReadbackTimer);});
</script>

<template>
  <section class="hardening-workspace" aria-label="系统基线加固工作台">
    <header><div><h3>系统基线加固</h3><p>内核参数 · 真实原值 · 偏差核对 · 原事务恢复</p></div><div class="hardening-inspection-actions"><el-button :loading="loading" :disabled="busy" @click="refresh">只读刷新</el-button><el-button :disabled="exportDisabled" @click="exportInspection">下载核对快照</el-button></div></header>
    <el-alert v-if="error" type="error" :title="error" :closable="false"/>
    <el-alert v-if="ticket" type="warning" :closable="false" :title="`原${actionName(ticket.action)}请求${ticket.job?'已入队 · '+ticket.job:'结果尚未确认 · '+ticket.key}。未自动重发；请保留原身份并核对任务。关闭本工作区不会取消后台任务，也不代表请求未提交。`"/>
    <el-alert v-if="reviewed && !ticket" :type="reviewed.job.state==='succeeded'?'info':'warning'" :closable="false"
      :title="`原${actionName(reviewed.action)}任务 ${reviewed.job.id}`"
      :description="reviewed.job.error || (reviewed.job.state==='succeeded'?'已完成，当前状态以本次内核核对为准。':reviewed.job.state==='cancelled'?'已取消。':'执行失败。')"/>
    <el-button v-if="ticket?.job || reviewed" :disabled="busy || !!ticket" @click="showOriginal">查看原任务</el-button>
    <el-empty v-if="!view && !loading" description="安装状态尚未核对；未开放变更"/>
    <template v-if="view">
      <div class="hardening-summary"><div><small>安装与当前基线</small><strong>{{ view.installed ? profileName(view.profile) : '未安装' }}</strong><span>{{ view.version ? 'v'+view.version : '—' }}</span></div><div><small>实际参数偏差</small><strong>{{ drift }}</strong><span>共 {{ view.parameters.length }} 项固定核对</span></div><div><small>原值与文件</small><strong>{{ view.originals_complete ? '原值完整' : view.installed ? '待核对' : '尚未记录' }}</strong><span>{{ view.config_matches ? '完整配置一致' : '配置需核对' }}</span></div><div><small>当前结果</small><strong>{{ view.pending ? '事务未闭合' : view.healthy ? '核对通过' : view.installed ? '需要处理' : '未启用' }}</strong><span>{{ formatPanelDateTime(view.checked_at) }}</span></div></div>
      <p class="hardening-export-note">快照包含本次核对的全部 {{ view.parameters.length }} 项参数和原事务回执，可用于审计。文件不会应用配置。</p>
      <el-alert :type="view.healthy?'success':'warning'" :title="view.detail" :closable="false"/>
      <section v-if="view.pending" class="hardening-pending"><h4>原事务恢复</h4><dl><dt>原任务</dt><dd>{{ view.pending.id }}</dd><dt>完整摘要</dt><dd>{{ view.pending.sha256 }}</dd><dt>操作与状态</dt><dd>{{ actionName(view.pending.action) }} · {{ view.pending.state }} · {{ profileName(view.pending.from_profile) }} → {{ profileName(view.pending.to_profile) }}</dd></dl><p>{{ view.pending.detail }}</p><el-button type="warning" :disabled="busy || !!ticket || !view.pending.recovery_permitted" @click="submit('recover')">按原事务显式恢复</el-button><small>不是重试安装；提交时重新核对，外部变更不会被覆盖。</small></section>
      <el-tabs v-model="tab">
        <el-tab-pane label="内核参数" name="parameters"><el-radio-group v-model="filter"><el-radio-button value="all">全部</el-radio-button><el-radio-button value="managed">受管</el-radio-button><el-radio-button value="drift">有偏差</el-radio-button><el-radio-button value="locked">不可即时撤销</el-radio-button></el-radio-group><el-table :data="rows" max-height="390" empty-text="当前筛选无项目"><el-table-column prop="key" label="内核参数" min-width="285"/><el-table-column label="实际值" width="90"><template #default="{row}">{{ row.actual || '未知' }}</template></el-table-column><el-table-column label="基线值" width="90"><template #default="{row}">{{ row.managed ? row.target : '未受管' }}</template></el-table-column><el-table-column label="真实原值" width="100"><template #default="{row}">{{ row.original_known ? row.original : '未记录' }}</template></el-table-column><el-table-column label="核对" min-width="200"><template #default="{row}"><el-tag :type="row.drift || row.detail ? 'warning' : 'info'">{{ row.detail || (row.drift ? '存在偏差' : row.managed ? '一致' : '只读观察') }}</el-tag></template></el-table-column></el-table></el-tab-pane>
        <el-tab-pane label="基线设置" name="settings"><el-form label-position="top" :disabled="disabled"><el-form-item label="选择固定基线"><el-select v-model="profile"><el-option value="baseline" label="基础基线 · 链接保护、ptrace、重定向限制"/><el-option value="strict" label="严格基线 · 另加可逆 BPF 禁用与异常包日志"/></el-select></el-form-item></el-form><el-alert type="info" :closable="false" title="严格模式使用 BPF=2，不写入本次启动不可撤销的 BPF=1。切换回基础基线会释放新增参数并恢复实际原值。"/><div class="hardening-actions"><el-button type="primary" :disabled="disabled" @click="submit(view.installed?'configure':'install')">{{ view.installed ? '保存并核对实际基线' : '从签名应用仓库安装' }}</el-button><el-button v-if="view.installed" type="danger" plain :disabled="disabled || !view.originals_complete" @click="submit('uninstall')">恢复原值并卸载</el-button></div></el-tab-pane>
        <el-tab-pane label="SSH 核查" name="ssh" lazy>
          <section aria-label="SSH 生效策略" :aria-busy="sshLoading">
            <el-button :loading="sshLoading" @click="readSSHInspection">刷新 SSH 策略</el-button>
            <el-alert v-if="sshError" class="hardening-ssh-status" role="alert" type="error" :title="sshError" :closable="false" />
            <el-alert v-else-if="sshInspection && !sshInspection.available" class="hardening-ssh-status" type="warning"
              :title="sshInspection.warnings?.[0] || '无法读取 SSH 生效策略'" :closable="false" />
            <template v-else-if="sshInspection">
              <el-descriptions class="hardening-ssh-status" border :column="2">
                <el-descriptions-item label="服务">{{ sshInspection.active ? '运行中' : '未运行' }}</el-descriptions-item>
                <el-descriptions-item label="开机启动">{{ sshInspection.enabled ? '启用' : '停用' }}</el-descriptions-item>
                <el-descriptions-item label="SSH 配置端口">{{ sshInspection.ports?.join('、') || '待核对' }}</el-descriptions-item>
                <el-descriptions-item label="root 登录">{{ rootLoginLabel(sshInspection.permit_root_login) }}</el-descriptions-item>
                <el-descriptions-item label="密码认证">{{ authenticationLabel(sshInspection.password_authentication) }}</el-descriptions-item>
                <el-descriptions-item label="公钥认证">{{ authenticationLabel(sshInspection.pubkey_authentication) }}</el-descriptions-item>
                <el-descriptions-item label="X11 转发">{{ authenticationLabel(sshInspection.x11_forwarding) }}</el-descriptions-item>
                <el-descriptions-item label="每连接认证次数">{{ sshInspection.max_auth_tries || '待核对' }}</el-descriptions-item>
              </el-descriptions>
              <p>核查时间 {{ formatPanelDateTime(sshInspection.checked_at) }}</p>
              <ul v-if="sshInspection.warnings?.length" class="hardening-ssh-warnings">
                <li v-for="warning in sshInspection.warnings" :key="warning">{{ warning }}</li>
              </ul>
            </template>
          </section>
        </el-tab-pane>
        <el-tab-pane label="SSH 封禁" name="ssh-bans" lazy>
          <section aria-label="SSH 封禁清单" :aria-busy="banLoading || !!unbanAddress">
            <header><h4>Fail2ban · sshd</h4><el-button :loading="banLoading" :disabled="!!unbanAddress" @click="readSSHBans">刷新封禁清单</el-button></header>
            <p v-if="banNotice" role="status">{{ banNotice }}</p>
            <el-alert v-if="banError" role="alert" type="error" :title="banError" :closable="false" />
            <template v-if="banStatus">
              <p v-if="!banStatus.installed" role="status">Fail2ban 未安装。</p>
              <p v-else-if="!banStatus.active" role="status">Fail2ban 服务未运行。</p>
              <p v-else-if="!sshJail" role="status">Fail2ban 未启用 sshd Jail。</p>
              <template v-else>
                <p role="status">当前封禁 {{ sshJail.currently_banned }} 个地址 · 累计封禁 {{ sshJail.total_banned }} 次</p>
                <el-table :data="sshJail.banned_ips.map(address => ({ address }))" row-key="address"
                  max-height="330" empty-text="当前没有 SSH 封禁地址">
                  <el-table-column prop="address" label="IP 地址" min-width="200" />
                  <el-table-column v-if="canReadHostAudit" label="操作" align="right" width="130">
                    <template #default="{ row }">
                      <el-button link type="primary" :disabled="!!unbanAddress || banLoading"
                        :aria-label="`解除 ${row.address} 的 SSH 封禁`" @click="unbanSSHAddress(row.address)">解除封禁</el-button>
                    </template>
                  </el-table-column>
                </el-table>
              </template>
            </template>
          </section>
        </el-tab-pane>
        <el-tab-pane v-if="canReadHostAudit" label="主机清单" name="host-inventory" lazy>
          <section class="hardening-host-inventory" aria-label="主机清单">
            <el-segmented v-model="inventoryView" :options="inventoryViews" aria-label="主机清单类型" />
            <HardeningProcesses v-if="tab === 'host-inventory' && inventoryView === 'processes'" :api="api" />
            <TaskHostInventory v-else-if="inventoryView !== 'processes'" :api="api" :view="inventoryView" enabled :active="tab === 'host-inventory'"
              :can-read-service-detail="canReadHostAudit" :can-repair-files="canReadHostAudit && view?.installed === true"
              sysv-startup ssh-sources source="system-hardening" />
          </section>
        </el-tab-pane>
        <el-tab-pane v-if="canReadHostAudit" label="系统审计" name="kernel-audit" lazy>
          <TaskHostInventory :api="api" view="kernel-audit" enabled :active="tab === 'kernel-audit'"
            :sysv-startup="false" :ssh-sources="false" source="system-hardening" />
        </el-tab-pane>
        <el-tab-pane v-if="canReadHostAudit" label="SSH 登录日志" name="ssh-journal" lazy>
          <SSHAuthJournal v-if="tab === 'ssh-journal'" :api="api" />
        </el-tab-pane>
        <el-tab-pane v-if="canReadHostAudit" label="操作日志" name="operations" lazy>
          <HardeningOperations v-if="tab === 'operations'" :api="api" />
        </el-tab-pane>
        <el-tab-pane label="事务回执" name="history"><p>终态回执证明对应原任务已闭合，不等于当前内核持续健康。原证据不自动清理；残留原子临时记录 {{ view.retained_temporaries }} 份。</p><el-table :data="view.history" max-height="360" empty-text="尚无完整持久回执"><el-table-column label="时间" min-width="165"><template #default="{row}">{{ formatPanelDateTime(row.finished_at || row.started_at) }}</template></el-table-column><el-table-column label="操作" width="90"><template #default="{row}">{{ actionName(row.action) }}</template></el-table-column><el-table-column prop="state" label="终态" width="130"/><el-table-column prop="id" label="原任务 ID" min-width="270"/><el-table-column prop="sha256" label="原计划 SHA-256" min-width="460"/></el-table></el-tab-pane>
      </el-tabs>
    </template>
  </section>
</template>

<style scoped>
.hardening-host-inventory { display: grid; justify-items: start; gap: 12px; }
.hardening-host-inventory :deep(.el-segmented) { max-width: 100%; overflow-x: auto; white-space: nowrap; }
.hardening-host-inventory > :deep(.task-host-inventory) { width: 100%; min-width: 0; }
.hardening-workspace{display:grid;grid-template-columns:minmax(0,1fr);gap:16px;min-width:0;color:var(--panel-text,#304960)}
.hardening-workspace>*{min-width:0;max-width:100%}
.hardening-workspace header{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.hardening-workspace h3,.hardening-workspace h4{margin:0 0 8px}
.hardening-workspace p{line-height:1.6;margin:4px 0;color:var(--panel-muted,#61768a);overflow-wrap:anywhere}
.hardening-summary{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.hardening-summary>div{min-width:0;background:var(--panel-bg,#f5f8fa);border:1px solid var(--panel-border,#e2e9ee);border-radius:6px;padding:16px;display:grid;gap:8px;overflow-wrap:anywhere}
.hardening-summary strong{font-size:20px;color:var(--panel-text,#18362f)}
.hardening-summary small,.hardening-summary span{color:var(--panel-muted,#61768a);font-size:12px}
.hardening-pending{min-width:0;background:var(--el-color-warning-light-9,#fffbef);border:1px solid var(--el-color-warning-light-5,#f2db9e);border-radius:6px;padding:18px}
.hardening-pending dl{display:grid;grid-template-columns:100px minmax(0,1fr);gap:10px}
.hardening-pending dd{margin:0;overflow-wrap:anywhere;font-family:monospace}
.hardening-pending small{display:block;margin-top:10px;overflow-wrap:anywhere}
.hardening-actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:20px}
.hardening-actions .el-button{margin-left:0;max-width:100%;height:auto;min-height:32px;white-space:normal}
.el-radio-group{display:flex;flex-wrap:wrap;margin-bottom:14px}
.el-select{width:min(600px,100%)}
.hardening-workspace :deep(.el-tabs__content){min-width:0}
@media(max-width:760px){.hardening-summary{grid-template-columns:repeat(2,minmax(0,1fr))}.hardening-summary>div{padding:12px}.hardening-workspace header{align-items:flex-start}.hardening-pending dl{grid-template-columns:minmax(0,1fr)}}

.hardening-ssh-status{margin-top:12px}.hardening-ssh-warnings{padding-left:20px;line-height:1.6}
.hardening-inspection-actions{display:flex;gap:8px;flex-wrap:wrap}.hardening-inspection-actions .el-button{margin-left:0}
</style>
