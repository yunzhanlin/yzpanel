<script setup lang="ts">
import { softwareInstallState } from "./softwareState";

import IntrusionWorkspace from "./IntrusionWorkspace.vue";

import { computed, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import { isSecuritySoftware } from "./softwareRouting";
import SoftwareLogo from "./SoftwareLogo.vue";
import { intrusionPolicyFromStatus, sameIntrusionPolicy, type IntrusionPolicySettings } from "./securityPolicyEditor";
import type { BanStatus } from "./serverSummary";
import WafWorkspace from "./WafWorkspace.vue";
import HardeningWorkspace from "./HardeningWorkspace.vue";
import SecurityRecoveryInfo, { type SecurityRecoveryPage, type SecurityRecoveryRecord } from "./SecurityRecoveryInfo.vue";
import IntrusionRecovery from "./IntrusionRecovery.vue";
import { presentHardeningCheck, type HardeningChecks } from "./hardeningChecks";
import { validIntrusionRequirements, type IntrusionRequirements } from "./intrusionRequirements";

type API = <T>(path: string, method?: string, body?: unknown, idempotencyKey?: string) => Promise<T>;
export interface SecurityAppCatalogItem {
  id: string;
  family: string;
  name: string;
  category: string;
  version: string;
  description: string;
  source: string;
  capabilities: string[];
  defaults: Record<string, string | number>;
}
export interface SecurityAppStatus {
  id: string;
  state_unknown?: boolean;
  installed: boolean;
  enabled: boolean;
  healthy: boolean;
  version?: string;
  detail: string;
  settings?: Record<string, string | number>;
  recovery?: { state: string; blocked: boolean; detail: string; record?: SecurityRecoveryRecord };
  hardening_checks?: HardeningChecks;
}
interface WAFEvent { time: string; site: string; ip: string; status: number; method: string; bad_method: string; bad_args: string; bad_uri: string; bad_agent: string; rate: string }

const props = defineProps<{ api: API; onJob: (id: string) => Promise<void>; onInstall: (id: string, settings: Record<string, unknown>) => Promise<string> 
actor?: string;
canReadHostAudit?: boolean;
}>();
const emit = defineEmits<{ wafSiteSettings: [id: string] }>();
const open = ref(false), busy = ref(false);
function openWafSiteSettings(id: string) {
  open.value = false;
  emit("wafSiteSettings", id);
}
const selected = ref<SecurityAppCatalogItem | null>(null);
const hasDedicatedWorkspace = computed(() => selected.value?.id === "nginx-waf" || selected.value?.id === "system-hardening" || selected.value?.id === "intrusion-prevention");

const initialNginxTarget=ref("");
const status = ref<SecurityAppStatus | null>(null);
const recoveryBlocked = ref(false);
const hardeningRecoveryInfo = ref<InstanceType<typeof SecurityRecoveryInfo> | null>(null);
const intrusionRecoveryInfo = ref<InstanceType<typeof SecurityRecoveryInfo> | null>(null);
let recoveryProbe = 0;
const hasRecovery = computed(() => selected.value?.id === "system-hardening" || selected.value?.id === "intrusion-prevention");
const hardeningBusy = ref(false), hardeningReadError = ref("");
const hardeningChecks = computed(() => status.value?.hardening_checks);
const hardeningRows = computed(() => Array.isArray(hardeningChecks.value?.items) ? hardeningChecks.value.items.map(row => ({ ...row, presentation: presentHardeningCheck(row) })) : []);
const hardeningProfile = computed(() => ({ baseline: "基线", strict: "严格" }[hardeningChecks.value?.profile || ""] || "等级未知"));
async function refreshSoftwareStatus() {
  const probe = ++recoveryProbe;
  if (!selected.value) return;
  const id = selected.value.id;
  hardeningBusy.value = id === "system-hardening";
  hardeningReadError.value = "";
  try {
    const fresh = await props.api<{ status: SecurityAppStatus[] }>("/software");
    if (probe !== recoveryProbe || !open.value || selected.value?.id !== id) return;
    const current = fresh.status.find(row => row.id === id);
    if (!current?.recovery) throw new Error("软件状态尚未通过核对");
    status.value = current;
    recoveryBlocked.value = current.recovery.blocked;
  } catch {
    if (probe === recoveryProbe && open.value && selected.value?.id === id) {
      recoveryBlocked.value = true;
      hardeningReadError.value = "实际参数读取失败，未把上次明细当作本轮核对结果";
      ElMessage.warning("软件状态读取失败，请刷新恢复状态后重试");
    }
  } finally {
    if (probe === recoveryProbe) hardeningBusy.value = false;
  }
}
async function recoveryState(page: SecurityRecoveryPage | null) {
  recoveryBlocked.value = !page || page.blocked;
  if (!page) {
    ++recoveryProbe;
    hardeningBusy.value = false;
    hardeningReadError.value = "恢复状态未能核对，请刷新恢复状态后重新读取实际参数";
    return;
  }
  await refreshSoftwareStatus();
}
const form = ref<Record<string, string | number>>({});
const stateKnown = computed(() => softwareInstallState(status.value) !== "unknown");

const entrySSHPolicy = ref<IntrusionPolicySettings>();
const banTimeControl = ref<{ $el?: HTMLElement }>();
let editorGeneration = 0;
const intrusionRequirements = ref<IntrusionRequirements | null>(null);
const requirementsBusy = ref(false), requirementsError = ref("");
let requirementsFlight: Promise<IntrusionRequirements | null> | null = null;
function refreshIntrusionRequirements(): Promise<IntrusionRequirements | null> {
  if (requirementsFlight) return requirementsFlight;
  if (!open.value || selected.value?.id !== "intrusion-prevention") return Promise.resolve(null);
  const gen = editorGeneration;
  const current = () => gen === editorGeneration && open.value && selected.value?.id === "intrusion-prevention";
  requirementsBusy.value = true;
  requirementsError.value = "";
  intrusionRequirements.value = null;
  const request = (async () => {
    try {
      const result = await props.api<IntrusionRequirements>("/software/intrusion-prevention/requirements");
      if (!current()) return null;
      if (!validIntrusionRequirements(result)) throw new Error("安装条件响应不完整，请重新检查");
      intrusionRequirements.value = result;
      return result;
    } catch {
      if (current()) requirementsError.value = "安装条件读取失败，请重新检查；上次结果不作为本次依据";
      return null;
    } finally {
      if (current()) { requirementsBusy.value = false; requirementsFlight = null; }
    }
  })();
  requirementsFlight = request;
  return request;
}
function editorClosed() { ++editorGeneration; ++recoveryProbe; busy.value = false; requirementsFlight = null; requirementsBusy.value = false; intrusionRequirements.value = null; }
function editorOpened() {
  if (open.value && entrySSHPolicy.value && selected.value?.id === "intrusion-prevention")
    banTimeControl.value?.$el?.querySelector<HTMLInputElement>("input")?.focus();
}
const installed = computed(() => softwareInstallState(status.value) === "installed");
const events = ref<WAFEvent[]>([]), eventsBusy = ref(false), eventsError = ref(""), eventsMore = ref(false);
const eventRule = (event: WAFEvent) => event.rate === "REJECTED" ? "请求限速" : event.bad_method === "1" ? "请求方法" : event.bad_args === "1" ? "查询参数" : event.bad_uri === "1" ? "请求地址" : event.bad_agent === "1" ? "User-Agent" : "其他规则";

async function loadEvents() {
  if (selected.value?.id !== "nginx-waf" || !installed.value || eventsBusy.value) return;
  eventsBusy.value = true;
  eventsError.value = "";
  try {
    const page = await props.api<{ events: WAFEvent[]; has_more: boolean }>("/software/nginx-waf/events");
    events.value = page.events;
    eventsMore.value = page.has_more;
  } catch (error) {
    eventsError.value = error instanceof Error ? error.message : "防护事件读取失败";
  } finally { eventsBusy.value = false; }
}

function show(app: SecurityAppCatalogItem, current?: SecurityAppStatus,nginxTarget="", sshPolicy?: IntrusionPolicySettings) {
  if (!isSecuritySoftware(app.id)) {
    open.value = false;
    selected.value = null;
    status.value = null;
    ElMessage.error("该应用不是安全插件，请从对应的应用管理页打开");
    return;
  }
  if (sshPolicy && app.id !== "intrusion-prevention") return;
  ++editorGeneration;
  requirementsFlight = null;
  intrusionRequirements.value = null;
  requirementsBusy.value = false;
  requirementsError.value = "";
  busy.value = false;
  entrySSHPolicy.value = sshPolicy ? { ...sshPolicy } : undefined;
  selected.value = app;
  initialNginxTarget.value=nginxTarget;
	++recoveryProbe;
  status.value = current || null;
  hardeningBusy.value = false;
  hardeningReadError.value = "";
  recoveryBlocked.value = (app.id === "system-hardening" || app.id === "intrusion-prevention") && (!current?.recovery || current.recovery.blocked);
  form.value = { ...app.defaults, ...(current?.settings || {}), ...sshPolicy };
  open.value = true;
  events.value = [];
  eventsMore.value = false;
  eventsError.value = "";
  if (app.id === "intrusion-prevention") void refreshIntrusionRequirements();
}
async function queue(action: "install" | "configure" | "uninstall") {
  if (!stateKnown.value || hasDedicatedWorkspace.value) return;
  if (!selected.value || !isSecuritySoftware(selected.value.id) || busy.value) return;
  const app = selected.value;
  const gen = editorGeneration;
  const currentEditor = () => gen === editorGeneration && open.value && selected.value?.id === app.id;
  busy.value = true;
  try {
    if (entrySSHPolicy.value && action !== "uninstall") {
      const actual = intrusionPolicyFromStatus(await props.api<BanStatus>("/security/fail2ban"));
      if (!currentEditor()) return;
      if (!sameIntrusionPolicy(actual, entrySSHPolicy.value)) throw new Error("当前 sshd 封禁策略已变化，请关闭后从安全页重新打开，未提交修改");
    }
    if (hasRecovery.value) {
      const state = await props.api<SecurityRecoveryPage>("/software/security-recovery");
      if (!currentEditor()) return;
      if (state.blocked !== false || state.state !== "ready") { recoveryBlocked.value = true; ElMessage.warning(state.detail || "恢复状态尚未核对，暂时不能修改"); return; }
      recoveryBlocked.value = false;
    }
    if (action === "uninstall") {
      await ElMessageBox.confirm(
        app.id === "system-hardening"
          ? "将移除面板管理的 sysctl 文件，并逐项恢复安装前记录的内核参数值。"
          : app.id === "intrusion-prevention"
            ? "将移除面板管理的 SSHD Jail；Debian Fail2ban 软件包和其他 Jail 会保留。"
            : "将移除 WAF 规则并在 nginx -t 通过后重载；站点和 Nginx 本身不会删除。",
        `卸载 ${app.name}`,
        { type: "warning", confirmButtonText: "确认卸载", cancelButtonText: "取消" },
      );
    }
    if (!currentEditor()) return;
    if (action === "install" && app.id === "intrusion-prevention") {
      const check = await refreshIntrusionRequirements();
      if (!currentEditor()) return;
      if (check?.state !== "passed") throw new Error(check?.detail || "本机安装条件尚未完整核对，请重新检查");
    }
    const jobID = action === "install"
      ? await props.onInstall(app.id, form.value)
      : (await props.api<{ job_id: string }>(`/software/${app.id}/${action}`, "POST", { settings: action === "uninstall" ? {} : form.value })).job_id;
    if (currentEditor()) open.value = false;
    await props.onJob(jobID);
  } catch (error) {
    if (currentEditor() && error instanceof Error && error.message !== "cancel") ElMessage.error(error.message);
  } finally { if (gen === editorGeneration) busy.value = false; }
}
async function install(app: SecurityAppCatalogItem, current?: SecurityAppStatus) {
  if (!isSecuritySoftware(app.id)) { show(app, current); return; }
  show(app, current);
  if (!stateKnown.value || hasDedicatedWorkspace.value || current?.recovery?.blocked) return;
  if (app.id === "nginx-waf" || app.id === "system-hardening") return;
  if (app.id === "intrusion-prevention") {
    const gen = editorGeneration;
    const check = await refreshIntrusionRequirements();
    if (gen !== editorGeneration || !open.value || check?.state !== "passed") return;
  }
  try {
    await ElMessageBox.confirm(
      `${app.name} 将通过受限 root 执行器安装固定配置，完成实际状态核对并写入审计。来源：${app.source}。`,
      `安装 ${app.name}`,
      { confirmButtonText: "开始安装", cancelButtonText: "先看设置" },
    );
    await queue("install");
  } catch { /* “先看设置”会保留配置弹窗。 */ }
}
defineExpose({ show, install });
</script>

<template>
  <el-dialog v-model="open" :title="selected?.id === 'nginx-waf' ? 'Nginx 防火墙' : selected?.id === 'system-hardening' ? '系统基线加固工作台' : `${selected?.name || '安全软件'} · 设置`" :width="selected?.id === 'nginx-waf' || selected?.id === 'system-hardening' || selected?.id === 'intrusion-prevention' ? 'min(1160px, 96vw)' : '560px'" class="security-app-dialog app-management-surface" :class="{ 'hardening-app-dialog': selected?.id === 'system-hardening' }" destroy-on-close @opened="editorOpened" @close="editorClosed">
    <WafWorkspace v-if="selected?.id === 'nginx-waf'" :api="api" :actor="actor" :initial-nginx-target="initialNginxTarget" :on-install="onInstall" :on-job="onJob" :on-site-settings="openWafSiteSettings"/>
    <template v-else-if="selected?.id === 'system-hardening'">
      <HardeningWorkspace :api="api" :on-install="onInstall" :on-job="onJob" :can-read-host-audit="canReadHostAudit" @refreshed="hardeningRecoveryInfo?.refresh()" />
      <SecurityRecoveryInfo ref="hardeningRecoveryInfo" :api="api" app-id="system-hardening" @state="recoveryState" />
    </template>
    <IntrusionWorkspace v-else-if="selected?.id === 'intrusion-prevention'" :api="api" :on-install="onInstall" :on-job="onJob"/>
    <template v-else>
    <template v-if="selected">
      <el-alert v-if="!stateKnown" type="warning" :closable="false" title="安装状态待核对，请刷新状态后再操作" description="不能据此认定未安装；核对前不能安装、保存或卸载。"/>
      <div class="security-app-summary">
        <SoftwareLogo :family="selected.id" />
        <div><strong>{{ selected.name }}</strong><small>{{ selected.source }} · v{{ selected.version }}</small></div>
        <el-tag :type="!stateKnown ? 'warning' : recoveryBlocked ? 'warning' : installed ? (status?.healthy ? 'success' : 'warning') : 'info'">{{ !stateKnown ? '状态待核对' : recoveryBlocked ? '恢复待核对' : installed ? (status?.healthy ? '运行正常' : '需要核对') : '未安装' }}</el-tag>
      </div>
      <p class="security-app-detail">{{ status?.detail || selected.description }}</p>
      <el-alert v-if="entrySSHPolicy" :closable="false" type="info" :title="installed ? '已读取当前 sshd 实际策略；保存前会再次核对，其他防护参数也会按下方表单一起应用。' : '当前基础 SSH 防护已运行。下方预填实际策略，接管并应用后由防入侵组件统一管理。'" />
      <el-form label-position="top">
        <template v-if="selected.id === 'nginx-waf'">
          <el-form-item label="防护级别"><el-select v-model="form.profile"><el-option value="balanced" label="平衡 · 常用攻击特征"/><el-option value="strict" label="严格 · 扩展扫描器与 SQL 特征"/></el-select></el-form-item>
          <el-form-item label="单 IP 请求速率"><el-input-number v-model="form.rate_per_second" :min="5" :max="200"/><span class="field-suffix">次 / 秒</span></el-form-item>
          <el-alert :closable="false" type="info" title="首版检查 URI、查询参数、请求方法和 User-Agent，并执行限速；不宣称具备完整请求体解析或商业规则库。"/>
        </template>
        <template v-else-if="selected.id === 'system-hardening'">
          <el-form-item label="基线"><el-select v-model="form.profile"><el-option value="baseline" label="基线 · 低兼容性风险"/><el-option value="strict" label="严格 · 同时限制非特权 BPF 并记录异常包"/></el-select></el-form-item>
          <el-alert :closable="false" type="warning" title="安装时记录每个受管 sysctl 的实际原值；卸载会逐项恢复，而不是套用猜测的系统默认值。"/>
        </template>
        <template v-else-if="selected.id === 'intrusion-prevention'">
          <section class="intrusion-requirements" aria-label="防入侵安装条件" :aria-busy="requirementsBusy">
            <div class="hardening-checks-heading"><strong>本机安装条件</strong><el-button size="small" :loading="requirementsBusy" :disabled="busy" @click="refreshIntrusionRequirements">重新检查</el-button></div>
            <p v-if="requirementsBusy" role="status" class="hardening-checks-note">正在读取 SSH 和封禁动作…</p>
            <el-alert v-else-if="requirementsError" type="error" :closable="false" :title="requirementsError" />
            <template v-else-if="intrusionRequirements">
              <el-alert :type="intrusionRequirements.state === 'passed' ? 'info' : 'warning'" :closable="false" :title="intrusionRequirements.detail" />
              <section v-if="intrusionRequirements.migration" aria-label="旧防护迁移检查">
                <p class="hardening-checks-note">旧配置与目标配置 · {{ intrusionRequirements.migration.configuration_checked ? '已核对' : '待核对' }}　封禁与内核规则 · {{ intrusionRequirements.migration.kernel_checked ? '已核对' : '待核对' }}　服务启动定义 · {{ intrusionRequirements.migration.startup_checked === undefined ? '未检查' : intrusionRequirements.migration.startup_checked ? '已核对' : '待核对' }}</p>
                <p role="status" class="hardening-checks-note">{{ intrusionRequirements.migration.detail }}</p>
              </section>
              <p class="hardening-checks-note">检查时间：{{ formatPanelDateTime(intrusionRequirements.checked_at) }}</p>
            </template>
          </section>
          <div class="security-app-triple"><el-form-item label="失败次数"><el-input-number v-model="form.max_retry" aria-label="防入侵失败次数" :min="2" :max="20"/></el-form-item><el-form-item label="统计窗口（分钟）"><el-input-number v-model="form.find_time_minutes" aria-label="统计窗口（分钟）" :min="1" :max="1440"/></el-form-item><el-form-item label="封禁时长（分钟）"><el-input-number ref="banTimeControl" v-model="form.ban_time_minutes" aria-label="封禁时长（分钟）" :min="10" :max="10080"/></el-form-item></div>
          <el-alert :closable="false" type="info" title="安装或保存时核对 SSH 有效配置、实际监听与封禁动作；修改端口后请先重载 SSH，再重新保存。封禁列表和解封在安全中心查看。"/>
        </template>
      </el-form>
      <section v-if="selected.id === 'system-hardening'" class="hardening-checks" aria-label="系统加固实际参数核对" :aria-busy="hardeningBusy">
        <div class="hardening-checks-heading"><strong>实际参数核对</strong><el-button size="small" :loading="hardeningBusy" @click="refreshSoftwareStatus">重新读取</el-button></div>
        <p class="hardening-checks-note">这里只读取当前实际值，不会应用上方草稿或修改内核。</p>
        <el-alert v-if="hardeningReadError" type="error" :closable="false" :title="hardeningReadError" />
        <p v-else-if="hardeningBusy" role="status" class="hardening-checks-note">正在读取当前内核参数…</p>
        <p v-else-if="!installed" class="hardening-checks-note">尚未安装，没有已保存的加固基线可核对。</p>
        <el-alert v-else-if="!hardeningChecks || !hardeningRows.length" type="warning" :closable="false" :title="hardeningChecks?.detail || '当前服务未提供逐项实际值，不能据此确认每项匹配'" />
        <template v-else>
          <p class="hardening-checks-note">已保存等级：{{ hardeningProfile }}；读取完成：{{ formatPanelDateTime(hardeningChecks.checked_at) }}。参数逐项读取，未知或读取失败均不算匹配。</p>
          <div class="hardening-checks-scroll" tabindex="0" role="region" aria-label="加固参数表，可在表内滚动">
            <table><thead><tr><th scope="col">内核参数</th><th scope="col">实际值</th><th scope="col">目标值</th><th scope="col">核对结果</th></tr></thead>
              <tbody><tr v-for="row in hardeningRows" :key="row.key"><th scope="row"><code>{{ row.key }}</code></th><td>{{ row.presentation.actual }}</td><td>{{ row.presentation.expected }}</td><td><el-tag size="small" :type="row.presentation.type">{{ row.presentation.label }}</el-tag><small v-if="row.detail">{{ row.detail }}</small></td></tr></tbody>
            </table>
          </div>
          <p v-if="recoveryBlocked" class="hardening-checks-note">恢复状态仍待核对；逐项读数不会解除修改保护或证明整项加固健康。</p>
        </template>
      </section>
      <div class="security-app-capabilities"><span v-for="item in selected.capabilities" :key="item">{{ item }}</span></div>
      <SecurityRecoveryInfo v-if="hasRecovery" :key="selected.id" ref="intrusionRecoveryInfo" :api="api" :app-id="selected.id" @state="recoveryState" />
      <IntrusionRecovery v-if="open && selected.id === 'intrusion-prevention'" :api="api" :on-job="onJob" @refreshed="intrusionRecoveryInfo?.refresh()" />
      <section v-if="selected.id === 'nginx-waf' && installed" class="security-app-events">
        <div class="security-app-events-head"><strong>最近防护事件</strong><el-button size="small" :loading="eventsBusy" @click="loadEvents">刷新</el-button></div>
        <el-alert v-if="eventsError" type="error" :closable="false" :title="eventsError"/>
        <p v-else-if="!eventsBusy && events.length === 0" class="security-app-events-empty">暂无已记录的拦截事件</p>
        <div v-else class="security-app-events-scroll"><table><thead><tr><th>时间</th><th>站点</th><th>来源 IP</th><th>规则</th><th>状态</th></tr></thead><tbody><tr v-for="(event, index) in events" :key="`${event.time}-${event.ip}-${index}`"><td>{{ formatPanelDateTime(event.time) }}</td><td>{{ event.site }}</td><td>{{ event.ip }}</td><td>{{ eventRule(event) }}</td><td>{{ event.status }}</td></tr></tbody></table></div>
        <small v-if="eventsMore" class="security-app-events-note">仅显示最近 100 条；更早事件仍保留在服务器日志中。</small>
      </section>
    </template>
    </template>
    <template #footer><template v-if="!hasDedicatedWorkspace && stateKnown"><el-button v-if="installed" type="danger" plain :disabled="recoveryBlocked" :loading="busy" @click="queue('uninstall')">卸载</el-button><span class="dialog-spacer"></span></template><el-button @click="open = false">关闭</el-button><el-button v-if="!hasDedicatedWorkspace && stateKnown" type="primary" :disabled="recoveryBlocked || (!installed && selected?.id === 'intrusion-prevention' && (requirementsBusy || intrusionRequirements?.state !== 'passed'))" :loading="busy" @click="queue(installed ? 'configure' : 'install')">{{ recoveryBlocked ? '等待恢复核对' : installed ? '保存并应用' : entrySSHPolicy ? '接管并应用' : '安装并验证' }}</el-button></template>
  </el-dialog>
</template>

<style scoped>
.intrusion-requirements { margin-bottom: 16px; }
.intrusion-requirements .el-alert { margin-top: 10px; }
.hardening-checks { margin-top: 18px; border-top: 1px solid var(--panel-border, #e8edf3); padding-top: 14px; }
.hardening-checks-heading { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.hardening-checks-note { color: var(--panel-muted, #64748b); font-size: 12px; line-height: 1.6; }
.hardening-checks-scroll { max-width: 100%; max-height: 360px; overflow: auto; border: 1px solid var(--panel-border, #e8edf3); border-radius: 5px; }
.hardening-checks table { border-collapse: collapse; width: 100%; min-width: 460px; font-size: 12px; }
.hardening-checks th, .hardening-checks td { padding: 8px; text-align: left; border-bottom: 1px solid var(--panel-border, #e8edf3); vertical-align: top; }
.hardening-checks thead { position: sticky; top: 0; background: var(--panel-surface, #fff); z-index: 1; }
.hardening-checks tbody th { font-weight: 400; }
.hardening-checks code { overflow-wrap: anywhere; }
.hardening-checks td:last-child { min-width: 88px; }
.hardening-checks td small { display: block; margin-top: 5px; max-width: 150px; color: var(--panel-muted, #64748b); line-height: 1.4; }
</style>
