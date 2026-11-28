<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import { randomId } from "./randomId";
import { isSSHConfigField, type SSHConfigField } from "./securityPolicyEditor";
import {
  normalizeSSHSettings,
  parseSSHIntent,
  checkedSSHChange,
  sshSettingsEqual,
  canConfirmSSH,
  canRollbackSSH,
  type SSHSettings,
  type SSHIntent,
  type SSHChange,
} from "./sshChangeFlow";
type API = <T>(
  path: string,
  method?: string,
  body?: unknown,
  key?: string,
) => Promise<T>;
interface SSHStatus extends Omit<SSHSettings, "permit_root_login"> {
  permit_root_login: string;
  available: boolean;
  active: boolean;
  warnings: string[];
}
interface Preview {
  status: string;
  settings: SSHSettings;
  source_revision: string;
  files: string[];
  warnings: string[];
  checked_at: string;
}
const props = defineProps<{ api: API }>();
const emit = defineEmits<{ changed: [] }>();
const visible = ref(false),
  loading = ref(false),
  busy = ref(false),
  error = ref(""),
  message = ref(""),
  known = ref(false),
  initialKnown = ref(false);
const draft = ref<SSHSettings>(),
  ports = ref(""),
  preview = ref<Preview>(),
  intent = ref<SSHIntent>(),
  change = ref<SSHChange>(),
  globalChange = ref<SSHChange>();
const authOpen = ref(false),
  password = ref(""),
  code = ref(""),
  action = ref<"apply" | "commit" | "rollback">("apply");
const now = ref(Math.floor(Date.now() / 1000));
let tick: ReturnType<typeof setTimeout> | undefined,
  poll: ReturnType<typeof setTimeout> | undefined;
let generation = 0,
  readRevision = 0;
const focusControls: Partial<Record<SSHConfigField, { focus?: () => void; $el?: HTMLElement }>> = {};
let requestedFocus: SSHConfigField | undefined;
let dialogOpened = false;
function rememberFocusControl(field: SSHConfigField, control: unknown) {
  if (control && typeof control === "object") focusControls[field] = control;
  else delete focusControls[field];
}
function focusRequestedField() {
  if (!visible.value || !dialogOpened || !editing.value || !requestedFocus) return;
  const control = focusControls[requestedFocus];
  if (!control) return;
  requestedFocus = undefined;
  if (typeof control.focus === "function") control.focus();
  else control.$el?.querySelector<HTMLInputElement>("input:not([type=hidden])")?.focus();
}
function opened() { dialogOpened = true; focusRequestedField(); }
const storageKey = `panel-ssh-change:${location.origin}${location.pathname}`;
const labels: Record<string, string> = {
  none: "没有待处理变更",
  reserved: "请求已登记，执行状态待核对",
  prepared: "已准备，尚未切换",
  applying: "正在应用",
  pending_login: "等待新的 SSH 登录确认",
  committing: "正在确认并收回旧端口",
  committed: "已确认并完成",
  rolling_back: "正在恢复原配置",
  rolled_back: "已恢复原配置",
  needs_attention: "需要核对恢复状态",
};
const foreignPending = computed(
  () => globalChange.value?.pending && !globalChange.value.owned,
);
const editing = computed(
  () =>
    initialKnown.value &&
    !intent.value &&
    !globalChange.value?.pending &&
    !busy.value &&
    !loading.value,
);
const applyReady = computed(() => {
  try {
    return (
      editing.value &&
      !!preview.value &&
      !!draft.value &&
      sshSettingsEqual(readDraft(), preview.value.settings)
    );
  } catch {
    return false;
  }
});
const remaining = computed(() =>
  Math.max(0, (change.value?.deadline || 0) - now.value),
);
const phaseText = computed(() =>
  known.value && change.value
    ? labels[change.value.phase] || "状态待核对"
    : "状态待核对",
);
function keepIntent(v: SSHIntent | undefined) {
  intent.value = v;
  try {
    if (v) sessionStorage.setItem(storageKey, JSON.stringify(v));
    else sessionStorage.removeItem(storageKey);
  } catch {
    /* In-memory identity remains, never store credentials. */
  }
}
function readDraft() {
  if (!draft.value) throw new Error("请先读取当前 SSH 设置");
  const raw = ports.value.trim().split(/[\s,，]+/);
  if (raw.some((x) => !/^\d+$/.test(x)))
    throw new Error("端口请用逗号或空格分隔");
  return normalizeSSHSettings({ ...draft.value, ports: raw.map(Number) });
}
function stopTimers() {
  if (poll) clearTimeout(poll);
  if (tick) clearTimeout(tick);
  poll = undefined;
  tick = undefined;
}
function clock() {
  if (!visible.value) return;
  now.value = Math.floor(Date.now() / 1000);
  tick = setTimeout(clock, 1000);
}
function scheduleRead() {
  if (poll) clearTimeout(poll);
  if (visible.value && intent.value && change.value?.pending)
    poll = setTimeout(() => inspect(), 5000);
}
async function inspect() {
  const current = intent.value;
  if (!current || !visible.value) return;
  const run = ++readRevision,
    gen = generation;
  known.value = false;
  try {
    const out = checkedSSHChange(
      await props.api(`/security/ssh/change/${current.id}`),
      current,
    );
    if (
      gen !== generation ||
      run !== readRevision ||
      intent.value?.id !== current.id
    )
      return;
    change.value = out;
    known.value = true;
    error.value = "";
    if (!out.pending) emit("changed");
  } catch (e) {
    if (gen !== generation || run !== readRevision) return;
    known.value = false;
    error.value = `原 SSH 请求暂不可核对：${(e as Error).message}。没有自动重发。`;
  } finally {
    if (gen === generation && run === readRevision) scheduleRead();
  }
}
async function load() {
  const gen = generation;
  loading.value = true;
  initialKnown.value = false;
  error.value = "";
  preview.value = undefined;
  const results = await Promise.allSettled([
    props.api<SSHStatus>("/security/ssh"),
    props.api<SSHChange>("/security/ssh/change"),
  ]);
  if (gen !== generation) return;
  try {
    const [status, current] = results;
    if (status.status !== "fulfilled" || current.status !== "fulfilled")
      throw new Error("当前 SSH 设置或未决变更读取失败，请重试");
    const global = checkedSSHChange(current.value);
    globalChange.value = global;
    if (!status.value.available)
      throw new Error("服务器当前不能核实有效 SSH 配置");
    const settings = normalizeSSHSettings({
      ports: status.value.ports,
      password_authentication: status.value.password_authentication,
      pubkey_authentication: status.value.pubkey_authentication,
      permit_root_login:
        status.value.permit_root_login === "without-password"
          ? "prohibit-password"
          : status.value.permit_root_login,
      max_auth_tries: status.value.max_auth_tries,
    });
    if (!intent.value && global.pending && global.owned && global.settings) {
      const restored = parseSSHIntent(
        JSON.stringify({
          id: global.id,
          settings: global.settings,
          source_revision: global.source_revision,
        }),
      );
      if (restored) keepIntent(restored);
    }
    if (!draft.value) {
      draft.value = intent.value
        ? normalizeSSHSettings(intent.value.settings)
        : settings;
      ports.value = draft.value.ports.join(", ");
    }
    initialKnown.value = true;
    if (intent.value) await inspect();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    if (gen === generation) {
      loading.value = false;
      await nextTick();
      if (gen === generation) focusRequestedField();
    }
  }
}
async function show(field?: SSHConfigField) {
  generation++;
  readRevision++;
  stopTimers();
  if (!visible.value) dialogOpened = false;
  requestedFocus = isSSHConfigField(field) ? field : undefined;
  visible.value = true;
  preview.value = undefined;
  draft.value = undefined;
  change.value = undefined;
  globalChange.value = undefined;
  known.value = false;
  message.value = "";
  password.value = "";
  code.value = "";
  authOpen.value = false;
  intent.value = undefined;
  try {
    intent.value = parseSSHIntent(sessionStorage.getItem(storageKey));
  } catch {
    /* No credential recovery. */
  }
  clock();
  await load();
}
function dialogClosed() {
  if (!visible.value) close();
}
function close() {
  generation++;
  readRevision++;
  stopTimers();
  password.value = "";
  code.value = "";
  authOpen.value = false;
  busy.value = false;
  loading.value = false;
  requestedFocus = undefined;
  dialogOpened = false;
}
async function makePreview() {
  if (!editing.value) return;
  busy.value = true;
  error.value = "";
  const gen = generation;
  try {
    const settings = readDraft();
    const out = await props.api<Preview>("/security/ssh/preview", "POST", {
      settings,
    });
    if (gen !== generation) return;
    if (
      out.status !== "validated_preview" ||
      !/^[a-f0-9]{64}$/.test(out.source_revision) ||
      !sshSettingsEqual(out.settings, settings) ||
      !Array.isArray(out.files) ||
      !Array.isArray(out.warnings)
    )
      throw new Error("SSH 预览响应与当前草稿不一致");
    preview.value = out;
    message.value = "配置预览已通过；尚未修改服务器。";
  } catch (e) {
    if (gen === generation) {
      preview.value = undefined;
      error.value = (e as Error).message;
    }
  } finally {
    if (gen === generation) busy.value = false;
  }
}
function authorize(op: "apply" | "commit" | "rollback") {
  if (busy.value) return;
  if (op === "apply" && !intent.value && !applyReady.value) return;
  if (op === "commit" && !canConfirmSSH(change.value, known.value, now.value))
    return;
  if (op === "rollback" && !canRollbackSSH(change.value, known.value)) return;
  action.value = op;
  password.value = "";
  code.value = "";
  authOpen.value = true;
}
async function submit() {
  if (busy.value || !password.value) return;
  const gen = generation,
    op = action.value;
  let current = intent.value;
  try {
    if (op === "commit" && !canConfirmSSH(change.value, known.value, now.value))
      throw new Error("请先核对新的 SSH 登录证明");
    if (op === "rollback" && !canRollbackSSH(change.value, known.value))
      throw new Error("请先核对原变更状态");
    if (op === "apply" && !current) {
      if (!applyReady.value || !preview.value)
        throw new Error("请重新预览当前草稿");
      current = {
        id: randomId().replaceAll("-", ""),
        settings: normalizeSSHSettings(preview.value.settings),
        source_revision: preview.value.source_revision,
      };
      keepIntent(current);
    }
    if (!current) throw new Error("原请求标识缺失");
    busy.value = true;
    known.value = false;
    error.value = "";
    message.value = "";
    const proof = { password: password.value, code: code.value };
    password.value = "";
    code.value = "";
    authOpen.value = false;
    const raw =
      op === "apply"
        ? await props.api(
            "/security/ssh/apply",
            "POST",
            {
              ...proof,
              settings: current.settings,
              source_revision: current.source_revision,
            },
            current.id,
          )
        : await props.api(
            `/security/ssh/change/${current.id}/${op}`,
            "POST",
            proof,
            current.id,
          );
    if (gen !== generation || intent.value?.id !== current.id) return;
    change.value = checkedSSHChange(raw, current);
    known.value = true;
    message.value =
      op === "apply"
        ? "原请求已读取。请按下方实际阶段继续。"
        : op === "commit"
          ? "已读取确认结果。"
          : "已读取恢复结果。";
    if (!change.value.pending) emit("changed");
    scheduleRead();
  } catch (e) {
    if (gen !== generation) return;
    const detail = `上次操作返回：${(e as Error).message}`;
    error.value = detail;
    if (current) await inspect();
    if (known.value) {
      message.value = "已核对原请求的实际状态；没有自动重发。";
      error.value = detail;
    } else error.value = detail + "；" + error.value;
  } finally {
    if (gen === generation) {
      password.value = "";
      code.value = "";
      busy.value = false;
    }
  }
}
async function reset() {
  if (busy.value) return;
  generation++;
  readRevision++;
  stopTimers();
  clock();
  keepIntent(undefined);
  draft.value = undefined;
  preview.value = undefined;
  change.value = undefined;
  known.value = false;
  message.value = "";
  await load();
}
async function copyCommand() {
  try {
    if (change.value?.confirmation_command && navigator.clipboard)
      await navigator.clipboard.writeText(change.value.confirmation_command);
    else throw new Error();
    ElMessage.success("确认命令已复制");
  } catch {
    ElMessage.info("请选中下方命令手动复制");
  }
}
onUnmounted(close);
defineExpose({ show });
</script>
<template>
  <el-dialog
    v-model="visible"
    class="ssh-configuration-dialog"
    title="SSH 安全设置"
    width="min(780px, calc(100vw - 24px))"
    :close-on-click-modal="false"
    destroy-on-close
    @opened="opened"
    @closed="dialogClosed"
  >
    <p class="ssh-intro">
      预览配置后再应用。修改端口时暂时保留新旧端口；请在 5 分钟内重新登录 SSH
      并确认，超时将恢复原配置。
    </p>
    <el-alert
      v-if="error"
      :title="error"
      type="warning"
      :closable="false"
    /><el-alert v-if="message" :title="message" type="info" :closable="false" />
    <el-alert
      v-if="foreignPending"
      title="另一位管理员有尚未完成的 SSH 变更。先等待确认或恢复，当前页面不能改写。"
      type="warning"
      :closable="false"
    />
    <div v-if="loading" class="ssh-loading">正在核对服务器设置…</div>
    <el-form
      v-if="draft"
      label-position="top"
      class="ssh-settings-grid"
      :disabled="!editing"
    >
      <el-form-item label="SSH 端口"
        ><el-input
          :ref="(control: unknown) => rememberFocusControl('ports', control)"
          v-model="ports"
          aria-label="SSH 端口"
          placeholder="例如：22, 2222"
        /><small>1–8 个端口，用逗号分隔。</small></el-form-item
      >
      <el-form-item label="允许 root 登录"
        ><el-select
          :ref="(control: unknown) => rememberFocusControl('permit_root_login', control)"
          v-model="draft.permit_root_login"
          aria-label="允许 root 登录"
          ><el-option value="yes" label="允许" /><el-option
            value="no"
            label="禁止" /><el-option
            value="prohibit-password"
            label="仅允许密钥等非密码认证" /><el-option
            value="forced-commands-only"
            label="仅强制命令" /></el-select
      ></el-form-item>
      <el-form-item label="密码认证"
        ><el-select
          :ref="(control: unknown) => rememberFocusControl('password_authentication', control)"
          v-model="draft.password_authentication"
          aria-label="密码认证"
          ><el-option value="yes" label="允许" /><el-option
            value="no"
            label="禁止" /></el-select
      ></el-form-item>
      <el-form-item label="公钥认证"
        ><el-select :ref="(control: unknown) => rememberFocusControl('pubkey_authentication', control)" v-model="draft.pubkey_authentication" aria-label="公钥认证"
          ><el-option value="yes" label="允许" /><el-option
            value="no"
            label="禁止" /></el-select
      ></el-form-item>
      <el-form-item label="每次连接最大认证次数"
        ><el-input-number
          :ref="(control: unknown) => rememberFocusControl('max_auth_tries', control)"
          v-model="draft.max_auth_tries"
          aria-label="每次连接最大认证次数"
          :min="1"
          :max="20"
      /></el-form-item>
    </el-form>
    <div class="ssh-actions" v-if="!intent">
      <el-button :loading="busy" :disabled="!editing" @click="makePreview"
        >预览配置</el-button
      ><el-button
        type="primary"
        :disabled="!applyReady"
        @click="authorize('apply')"
        >验证身份并应用</el-button
      ><el-button :disabled="loading || busy" @click="load">重试读取</el-button>
    </div>
    <section v-if="preview && !intent" class="ssh-preview">
      <h3>配置预览已通过</h3>
      <p>
        将核对 {{ preview.files.length }} 份 SSH
        配置。应用前会再次检查来源版本和实际防护状态。
      </p>
      <p v-for="warning in preview.warnings" :key="warning" class="ssh-note">
        {{ warning }}
      </p>
    </section>
    <section v-if="intent" class="ssh-change-state" role="status">
      <div class="ssh-state-heading">
        <h3>{{ phaseText }}</h3>
        <el-button :loading="loading" :disabled="busy" @click="inspect"
          >核对原请求</el-button
        >
      </div>
      <small>请求 {{ intent.id }}</small>
      <p v-if="change?.deadline && change.pending">
        确认截止：{{ formatPanelDateTime(change.deadline * 1000) }}
        <span v-if="remaining">（剩余 {{ remaining }} 秒）</span
        >。以服务器实际恢复状态为准。
      </p>
      <template v-if="change?.phase === 'pending_login' && known"
        ><p>在新的 SSH 连接中登录目标端口，再以 root 权限执行：</p>
        <div class="ssh-command">
          <code>{{
            change.confirmation_command || "确认期限已过，请核对恢复状态"
          }}</code
          ><el-button v-if="change.confirmation_command" @click="copyCommand"
            >复制命令</el-button
          >
        </div>
        <p>
          新登录证明：<b>{{
            change.proof_ready ? "已由服务器核对" : "尚未取得"
          }}</b
          >。执行命令后点“核对原请求”，再确认完成。
        </p></template
      >
      <el-alert
        v-if="change?.phase === 'reserved'"
        title="尚未查到执行记录。重试会保留同一请求、配置版本和设置，不会自动重发。"
        type="info"
        :closable="false"
      />
      <div class="ssh-actions">
        <el-button
          v-if="
            change?.phase === 'reserved' ||
            change?.phase === 'prepared' ||
            !known
          "
          :disabled="busy || !initialKnown"
          @click="authorize('apply')"
          >重新验证并沿原请求重试</el-button
        ><el-button
          type="primary"
          :disabled="busy || !canConfirmSSH(change, known, now)"
          @click="authorize('commit')"
          >确认新连接并完成</el-button
        ><el-button
          type="warning"
          :disabled="busy || !canRollbackSSH(change, known)"
          @click="authorize('rollback')"
          >恢复原配置</el-button
        ><el-button
          v-if="known && !change?.pending"
          :disabled="busy"
          @click="reset"
          >读取设置并开始新变更</el-button
        >
      </div>
      <el-button
        v-if="!known || change?.phase === 'reserved'"
        :disabled="busy"
        @click="reset"
        >清除本地跟踪并重新读取</el-button
      >
      <p v-if="!known || change?.phase === 'reserved'" class="ssh-note">
        只清除本页请求标识，不停止服务器上的变更；随后重新核对服务器当前状态。
      </p>
      <p class="ssh-note">
        关闭窗口不会停止服务器的恢复计时器；密码和验证码不保存。防火墙和
        Fail2ban 会随受管端口协调，原有封禁继续保留。
      </p>
    </section>
    <template #footer
      ><el-button @click="visible = false">关闭</el-button></template
    >
  </el-dialog>
  <el-dialog
    v-model="authOpen"
    class="ssh-auth-dialog"
    title="SSH 操作身份验证"
    width="min(440px, calc(100vw - 24px))"
    :close-on-click-modal="false"
    @closed="
      password = '';
      code = '';
    "
  >
    <p>
      {{
        action === "apply"
          ? "应用预览的 SSH 设置"
          : action === "commit"
            ? "确认新 SSH 登录并收回旧端口"
            : "恢复本次变更前的 SSH 配置"
      }}。请输入当前面板账户的密码；启用二步验证时，还需未使用的动态码或恢复码。
    </p>
    <el-form label-position="top" @submit.prevent="submit"
      ><el-form-item label="当前面板密码"
        ><el-input
          v-model="password"
          type="password"
          show-password
          autocomplete="off"
          aria-label="SSH 操作当前面板密码" /></el-form-item
      ><el-form-item label="动态验证码或恢复码"
        ><el-input
          v-model="code"
          autocomplete="off"
          aria-label="SSH 操作验证码" /></el-form-item
    ></el-form>
    <template #footer
      ><el-button
        @click="
          authOpen = false;
          password = '';
          code = '';
        "
        >取消</el-button
      ><el-button
        type="primary"
        :disabled="!password || busy"
        :loading="busy"
        @click="submit"
        >验证并{{
          action === "apply" ? "应用" : action === "commit" ? "确认" : "恢复"
        }}</el-button
      ></template
    >
  </el-dialog>
</template>
<style scoped>
.ssh-intro,
.ssh-note {
  color: var(--panel-muted, #718099);
  line-height: 1.7;
}
.ssh-settings-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 20px;
  margin-top: 16px;
}
.ssh-settings-grid small {
  display: block;
  color: var(--panel-muted, #718099);
}
.ssh-settings-grid :deep(.el-select) {
  width: 100%;
}
.ssh-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin: 14px 0;
}
.ssh-actions .el-button {
  margin: 0;
  max-width: 100%;
}
.ssh-change-state,
.ssh-preview {
  border: 1px solid var(--panel-border, #e3e9ef);
  border-radius: 6px;
  padding: 14px;
  margin-top: 16px;
  color: var(--panel-text, #24334b);
  overflow-wrap: anywhere;
}
.ssh-state-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.ssh-state-heading h3,
.ssh-preview h3 {
  font-size: 16px;
  margin: 0;
}
.ssh-change-state > small {
  display: block;
  color: var(--panel-muted, #718099);
  margin-top: 8px;
}
.ssh-change-state p {
  line-height: 1.7;
}
.ssh-command {
  display: flex;
  gap: 8px;
  align-items: flex-start;
  flex-wrap: wrap;
  background: var(--panel-bg, #f4f6f9);
  border-radius: 5px;
  padding: 12px;
}
.ssh-command code {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
  font-size: 12px;
}
.ssh-loading {
  margin: 14px 0;
  color: var(--panel-muted, #718099);
}
@media (max-width: 520px) {
  .ssh-settings-grid {
    grid-template-columns: 1fr;
  }
  .ssh-actions > .el-button {
    height: auto;
    min-height: 32px;
    white-space: normal;
    padding: 8px 12px;
  }
  .ssh-command {
    display: block;
  }
  .ssh-command code {
    display: block;
    margin-bottom: 10px;
  }
}
</style>
