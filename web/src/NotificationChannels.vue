<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import type { NotificationSettings } from "./notificationSettings";
interface SMTPSettings { host: string; port: number; mode: "tls" | "starttls"; username: string; from: string; enabled: boolean; has_password: boolean; updated_at: string }
interface Delivery { notification_id: string; state: string; recipient: string; attempted_at: number; finished_at: number; code: string }
interface MailStatus { deliveries: Delivery[]; smtp_ready: boolean; email_paused: boolean; pending: number; hourly_attempt_limit: number }
const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  modelValue: NotificationSettings;
  disabled?: boolean;
  resumeAllowed: boolean;
  compact?: boolean;
}>();
const emit = defineEmits<{ "update:modelValue": [value: NotificationSettings]; resumed: [value: NotificationSettings]; busy: [value: boolean] }>();
const status = ref<MailStatus | null>(null), statusLoading = ref(false), statusError = ref("");
const smtp = ref<SMTPSettings | null>(null), smtpOpen = ref(false), smtpLoading = ref(false), smtpSaving = ref(false), smtpError = ref("");
const deliveriesOpen = ref(false), resuming = ref(false), resumeOpen = ref(false);
const smtpDraft = ref({ host: "", port: 587, mode: "starttls" as "tls" | "starttls", username: "", from: "", password: "", enabled: true });
const busy = computed(() => smtpSaving.value || resuming.value);
watch(busy, value => emit("busy", value));
const mailLabel = computed(() => statusLoading.value && !status.value ? "正在读取邮件状态" : !status.value ? "邮件状态未读取" : status.value.email_paused ? "恢复后已暂停" : !status.value.smtp_ready ? "SMTP 未就绪" : props.modelValue.email_enabled ? "邮件服务已就绪" : "SMTP 已配置");
function update<K extends keyof NotificationSettings>(key: K, value: NotificationSettings[K]) {
  if (!props.disabled && !busy.value) emit("update:modelValue", { ...props.modelValue, [key]: value });
}
async function refreshStatus() {
  if (statusLoading.value) return;
  statusLoading.value = true;
  statusError.value = "";
  try { status.value = await props.api<MailStatus>("/notification-mail"); }
  catch (error) { statusError.value = (error as Error).message; }
  finally { statusLoading.value = false; }
}
async function openSMTP() {
  if (smtpLoading.value || props.disabled || busy.value) return;
  smtpLoading.value = true;
  smtpError.value = "";
  smtpDraft.value.password = "";
  try {
    smtp.value = await props.api<SMTPSettings>("/mail/smtp");
    smtpDraft.value = { host: smtp.value.host, port: smtp.value.port, mode: smtp.value.mode, username: smtp.value.username, from: smtp.value.from, password: "", enabled: smtp.value.enabled || !smtp.value.host };
    smtpOpen.value = true;
  } catch (error) { ElMessage.error((error as Error).message); }
  finally { smtpLoading.value = false; }
}
async function saveSMTP() {
  if (smtpSaving.value || props.disabled) return;
  smtpSaving.value = true;
  smtpError.value = "";
  try {
    smtp.value = await props.api<SMTPSettings>("/mail/smtp", "PUT", smtpDraft.value);
    smtpDraft.value.password = "";
    smtpOpen.value = false;
    await refreshStatus();
    ElMessage.success("SMTP 配置已保存；通知方式请另行保存");
  } catch (error) { smtpError.value = (error as Error).message; }
  finally { smtpSaving.value = false; }
}
async function showDeliveries() { deliveriesOpen.value = true; await refreshStatus(); }
async function resumeMail() {
  if (!props.resumeAllowed || props.disabled || resuming.value) return;
  resuming.value = true;
  try {
    const value = await props.api<NotificationSettings>("/notification-mail/resume", "POST", { revision: props.modelValue.revision });
    emit("resumed", value);
    resumeOpen.value = false;
    await refreshStatus();
    ElMessage.success("邮件通知已恢复，仅发送恢复启用后的新事件");
  } catch (error) { ElMessage.error((error as Error).message); }
  finally { resuming.value = false; }
}
function deliveryLabel(value: string) { return ({ attempting: "发送中", accepted: "SMTP 已接收", failed: "发送失败", uncertain: "结果未确认" } as Record<string, string>)[value] || "未知状态"; }
function deliveryType(value: string) { return value === "accepted" ? "success" : value === "failed" ? "danger" : value === "uncertain" ? "warning" : "info"; }
watch(smtpOpen, open => { if (!open) smtpDraft.value.password = ""; });
watch(() => props.modelValue.revision, refreshStatus);
onMounted(refreshStatus);
onBeforeUnmount(() => { smtpDraft.value.password = ""; emit("busy", false); });
defineExpose({ refreshStatus });
</script>

<template>
  <div :class="['notification-channels', { compact }]" :aria-busy="busy">
    <div class="channel-row"><span class="channel-label">通知方式</span><div class="channel-choices">
      <el-checkbox :model-value="modelValue.in_app" :disabled="disabled || busy" @change="update('in_app', !!$event)">站内消息</el-checkbox>
      <el-checkbox :model-value="modelValue.email_enabled" :disabled="disabled || busy || (!modelValue.email_enabled && !status?.smtp_ready)" @change="update('email_enabled', !!$event)">邮件通知</el-checkbox>
      <el-tooltip content="短信服务暂未接入"><el-checkbox :model-value="false" disabled>短信通知</el-checkbox></el-tooltip>
    </div></div>
    <div class="channel-row recipient-row"><label class="channel-label" for="notification-recipient">告警邮箱</label><div class="recipient-control"><el-input id="notification-recipient" :model-value="modelValue.alert_email" :disabled="disabled || busy" :maxlength="254" placeholder="例如：admin@example.com" type="email" autocomplete="off" aria-label="告警邮箱" @update:model-value="update('alert_email', $event)" /><small>用于接收所选事件的邮件</small></div></div>
    <div class="channel-tools"><span :class="{ warning: status?.email_paused || !status?.smtp_ready }">{{ mailLabel }}</span><el-button link type="primary" :loading="smtpLoading" :disabled="disabled || busy" @click="openSMTP">配置 SMTP</el-button><el-button link type="primary" @click="showDeliveries">发送记录</el-button></div>
    <p v-if="statusError" class="channel-error" role="alert">{{ statusError }} <el-button link type="primary" :loading="statusLoading" @click="refreshStatus">重试</el-button></p>
    <div v-if="modelValue.email_paused" class="recovery-mail-note"><p>从备份恢复后，自动邮件已暂停。核对并保存邮箱与通知方式后，再恢复发送。</p><el-button size="small" type="warning" plain :disabled="disabled || busy || !resumeAllowed || !status?.smtp_ready" @click="resumeOpen = true">恢复邮件通知</el-button><small v-if="!resumeAllowed">请先启用邮件通知并保存修改</small></div>
  </div>
  <el-dialog v-model="smtpOpen" title="SMTP 邮件服务" width="520px" class="notification-mail-dialog" append-to-body :close-on-click-modal="!smtpSaving" :close-on-press-escape="!smtpSaving" :show-close="!smtpSaving">
    <p class="mail-help">此服务同时用于告警与文件分享邮件。配置保存后生效；账号密码加密保存，留空保留原密码。</p>
    <el-alert v-if="smtpError" :title="smtpError" type="error" :closable="false" />
    <el-form label-position="top" class="smtp-form" @submit.prevent="saveSMTP">
      <el-form-item label="SMTP 主机"><el-input v-model="smtpDraft.host" :disabled="smtpSaving" placeholder="smtp.example.com" autocomplete="off" /></el-form-item>
      <div class="smtp-pair"><el-form-item label="端口"><el-input-number v-model="smtpDraft.port" :disabled="smtpSaving" :min="1" :max="65535" /></el-form-item><el-form-item label="加密方式"><el-select v-model="smtpDraft.mode" :disabled="smtpSaving"><el-option label="STARTTLS" value="starttls" /><el-option label="TLS" value="tls" /></el-select></el-form-item></div>
      <el-form-item label="发件邮箱"><el-input v-model="smtpDraft.from" :disabled="smtpSaving" type="email" placeholder="sender@example.com" autocomplete="off" /></el-form-item>
      <el-form-item label="SMTP 账号"><el-input v-model="smtpDraft.username" :disabled="smtpSaving" placeholder="无认证服务可留空" autocomplete="off" /></el-form-item>
      <el-form-item label="SMTP 密码 / 授权码"><el-input v-model="smtpDraft.password" :disabled="smtpSaving" type="password" show-password :placeholder="smtp?.has_password ? '已保存密码；不修改请留空' : '填写服务商提供的密码或授权码'" autocomplete="new-password" :maxlength="4096" /></el-form-item>
      <el-form-item label="启用邮件服务"><el-switch v-model="smtpDraft.enabled" :disabled="smtpSaving" aria-label="启用 SMTP 服务" /></el-form-item>
    </el-form>
    <template #footer><el-button :disabled="smtpSaving" @click="smtpOpen = false">取消</el-button><el-button type="primary" :loading="smtpSaving" @click="saveSMTP">保存 SMTP</el-button></template>
  </el-dialog>
  <el-dialog v-model="deliveriesOpen" title="邮件发送记录" width="760px" class="notification-mail-dialog" append-to-body>
    <p class="mail-help">“SMTP 已接收”表示邮件服务器受理，不代表已进入收件箱。失败或结果未确认的邮件不会自动重发，每小时最多尝试 {{ status?.hourly_attempt_limit || 20 }} 封。</p>
    <div class="delivery-toolbar"><span>最近 20 条<span v-if="status"> · 待发送 {{ status.pending }} 条</span></span><el-button size="small" :loading="statusLoading" @click="refreshStatus">刷新记录</el-button></div>
    <el-alert v-if="statusError" :title="statusError" type="error" :closable="false" />
    <el-table :data="status?.deliveries || []" v-loading="statusLoading" empty-text="暂无邮件发送记录" max-height="380">
      <el-table-column label="状态" width="140"><template #default="scope"><el-tag :type="deliveryType(scope.row.state)">{{ deliveryLabel(scope.row.state) }}</el-tag></template></el-table-column>
      <el-table-column prop="recipient" label="收件邮箱" min-width="180" show-overflow-tooltip />
      <el-table-column label="尝试时间" min-width="170"><template #default="scope">{{ formatPanelDateTime(scope.row.attempted_at * 1000) }}</template></el-table-column>
    </el-table>
    <template #footer><el-button @click="deliveriesOpen = false">关闭</el-button></template>
  </el-dialog>
  <el-dialog v-model="resumeOpen" title="恢复邮件通知" width="440px" class="notification-mail-dialog" append-to-body :close-on-click-modal="!resuming" :close-on-press-escape="!resuming" :show-close="!resuming">
    <p class="mail-help">将向已保存的告警邮箱 <strong class="resume-recipient">{{ modelValue.alert_email }}</strong> 发送后续所选事件。恢复前积压的事件不会补发。</p>
    <template #footer><el-button :disabled="resuming" @click="resumeOpen = false">取消</el-button><el-button type="primary" :loading="resuming" :disabled="!resumeAllowed || disabled" @click="resumeMail">确认恢复</el-button></template>
  </el-dialog>
</template>

<style scoped>
.notification-channels { color: var(--panel-text); font-size: 12px; }
.channel-row { display: flex; align-items: center; gap: 12px; margin-top: 12px; }
.channel-label { flex: none; width: 64px; }
.channel-choices { display: flex; flex-wrap: wrap; gap: 2px 10px; min-width: 0; }
.channel-choices :deep(.el-checkbox) { margin: 0; height: 26px; }
.channel-choices :deep(.el-checkbox__label) { padding-left: 5px; font-size: 12px; }
.recipient-control { flex: 1; min-width: 0; }
.recipient-control small { display: block; margin-top: 3px; color: var(--panel-muted); font-size: 11px; }
.channel-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 3px 10px; margin-top: 8px; color: var(--panel-muted); font-size: 11px; }
.channel-tools .el-button { margin: 0; font-size: 11px; }
.channel-tools .warning { color: var(--el-color-warning); }
.compact { margin: 0 18px; }
.compact .channel-row { gap: 8px; margin-top: 0; }
.compact .recipient-row { margin-top: 2px; }
.compact .recipient-control :deep(.el-input), .compact .recipient-control :deep(.el-input__wrapper) { height: 28px; min-height: 28px; }
.compact .recipient-control small { margin-top: 2px; line-height: 13px; }
.compact .channel-tools { gap: 2px 8px; margin-top: 2px; }
.channel-error { margin-top: 6px; color: var(--el-color-danger); overflow-wrap: anywhere; }
.recovery-mail-note { margin-top: 10px; padding: 9px; background: var(--el-color-warning-light-9); border: 1px solid var(--el-color-warning-light-7); border-radius: 4px; }
.recovery-mail-note p { margin: 0 0 7px; line-height: 1.6; }
.recovery-mail-note small { display: block; color: var(--panel-muted); margin-top: 5px; }
.mail-help { color: var(--panel-muted); font-size: 12px; line-height: 1.8; margin: 0 0 14px; overflow-wrap: anywhere; }
.resume-recipient { color: var(--panel-text); }
.smtp-form { margin-top: 12px; }
.smtp-pair { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.smtp-pair .el-input-number { width: 100%; }
.delivery-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 10px; font-size: 12px; color: var(--panel-muted); }
:global(.notification-mail-dialog) { margin: 16px auto !important; max-width: calc(100vw - 28px); max-height: calc(100dvh - 32px); display: flex; flex-direction: column; }
:global(.notification-mail-dialog .el-dialog__body) { min-height: 0; overflow-y: auto; }
:global(.notification-mail-dialog .el-dialog__footer) { flex: none; display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
:global(.notification-mail-dialog .el-dialog__footer .el-button) { margin: 0; }
@media (max-width: 360px) { .channel-row { gap: 6px; } .channel-label { width: 56px; } .smtp-pair { grid-template-columns: 1fr; gap: 0; } }
</style>
