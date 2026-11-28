import { h, nextTick, ref, watch, type VNode } from "vue";
import { ElCheckbox, ElMessageBox, type MessageBoxState } from "element-plus";

let restorePromptSequence = 0;

// MessageBox's VNode slot replaces its built-in input label. Bind only this
// mounted prompt's native input, keeping the library's validation and focus trap.
async function describeRestoreInput(node: VNode, descriptionID: string) {
  await nextTick();
  const content = node.el as HTMLElement | undefined;
  if (!content?.isConnected) return;
  const box = content.closest(".mysql-restore-prompt");
  const input = box?.querySelector<HTMLInputElement>(".el-message-box__input input");
  if (!input) return;
  input.setAttribute("aria-label", "输入数据库名称确认恢复");
  const error = box?.querySelector<HTMLElement>(".el-message-box__errormsg");
  const descriptions = [descriptionID];
  if (error) {
    error.id = `${descriptionID}-error`;
    error.setAttribute("role", "alert");
    descriptions.push(error.id);
  }
  input.setAttribute("aria-describedby", descriptions.join(" "));
}

export interface MySQLRestoreBackup {
  id: string;
  database_id: string;
  server_id: string;
  version: string;
  bytes: number;
  sha256: string;
  created_at: string;
  provenance?: {
    format: number; engine: string; database_name: string; server_version: string;
    tool: string; tool_version: string; tool_release_id: string; tool_sha256: string;
    character_set: string; collation: string; sql_mode: string;
    snapshot_mode: string; base_tables: number; non_transactional_tables: number;
    requires_no_ddl: boolean; restore_scope: string; overwrites_current_data: boolean;
    started_at: string; completed_at: string; stored_objects_json?: string;
  };
}

export interface MySQLRestoreTarget {
  id: string; server_id: string; name: string; status: string; revision: number;
}

export function backupStoredObjects(b: MySQLRestoreBackup): { views: number; routines: number; triggers: number; events: number; definers: { user: string; host: string }[] } | null {
  const raw = b.provenance?.stored_objects_json;
  if (!raw) return null;
  try {
    const v = JSON.parse(raw);
    if (v.format !== 1 || ![v.views, v.routines, v.triggers, v.events].every(n => Number.isSafeInteger(n) && n >= 0) || !Array.isArray(v.definers) || !v.definers.every((a: { user?: unknown; host?: unknown }) => typeof a.user === "string" && typeof a.host === "string")) return null;
    return v;
  } catch { return null; }
}
export function backupRestoreDescription(b: MySQLRestoreBackup) {
  const p = b.provenance;
  if (!p) return "此旧备份未记录工具、源字符集和一致性条件。请先核对 SQL 内容；系统按明确确认的当前目标条件隔离演练，不补写历史来源。仅可恢复到原实例、原库和相同精确版本，恢复会覆盖当前数据。";
  const snapshot = p.snapshot_mode === "global_read_lock"
    ? "备份期间已持有实例读锁。"
    : `事务快照仅覆盖 InnoDB，期间须无并发 DDL；已记录 ${p.non_transactional_tables} 张非事务表，其一致性不受事务快照保证。`;
  const objects = backupStoredObjects(b);
  const identities = objects?.definers.length ? "恢复前须确认目标实例仍保留原定义者账号及所需授权，恢复不会替换这些账号的密码或授权。" : objects ? "" : "此备份未记录存储对象及定义者信息，请先单独核对。";
  return `来源 MySQL ${p.server_version}，字符集 ${p.character_set} / ${p.collation}。${snapshot}${identities}仅可恢复到原实例、原库和相同精确版本；恢复会覆盖当前数据。`;
}
// Capture one confirmation for every user-facing MySQL restore entry.
export async function confirmMySQLRestore(b: MySQLRestoreBackup, target: MySQLRestoreTarget, api: <T>(path: string) => Promise<T>) {
  if (target.status !== "ready" || !Number.isSafeInteger(target.revision) || target.revision < 1 || target.id !== b.database_id || target.server_id !== b.server_id) {
    throw new Error("请刷新并选择已就绪的目标数据库");
  }
  const capability = await api<{ available: boolean; protocol?: string; message?: string }>("/databases/restore-capabilities");
  if (capability.available !== true || capability.protocol !== "mysql.whole_restore.v1") throw new Error(capability.message || "请完成面板升级后恢复数据库");
  const name = target.name, targetRevision = target.revision, backupID = b.id;
  const needsCurrent = !b.provenance || !backupStoredObjects(b);
  const current = ref(false), pauseEvents = ref(false), disconnect = ref(false), lockAccounts = ref(false);
  let prompt: MessageBoxState | undefined;
  const conditionError = () => needsCurrent && !current.value ? "请确认旧归档的未知条件" : !disconnect.value ? "请确认断开本实例的数据库连接" : !lockAccounts.value ? "请确认临时锁定本实例的数据库账号" : !pauseEvents.value ? "请确认本实例事件调度的临时暂停" : "";
  const validationError = (value: string) => value !== name ? "请输入完全一致的数据库名称" : conditionError();
  // MessageBox revalidates typing, but not checkboxes in its custom message.
  // Use its public beforeClose state to keep submitted errors in sync as well.
  const stopValidation = watch([current, pauseEvents, disconnect, lockAccounts], () => {
    if (!prompt) return;
    prompt.editorErrorMessage = validationError(prompt.inputValue);
    prompt.validateError = !!prompt.editorErrorMessage;
  });
  const descriptionID = `mysql-restore-description-${++restorePromptSequence}`;
  const message = h(() => h("div", {
    id: descriptionID, class: "mysql-restore-confirmation",
    onVnodeMounted: node => describeRestoreInput(node, descriptionID),
  }, [
    h("p", `将用此备份恢复“${name}”。${backupRestoreDescription(b)}恢复将临时影响本实例所有数据库的访问；系统先隔离演练和核验，再备份当前数据并切换。请输入数据库名称确认。`),
    needsCurrent ? h(ElCheckbox, { modelValue: current.value, "onUpdate:modelValue": (v: unknown) => current.value = v === true }, () => "我已核对旧归档，未知部分按当前目标条件演练，不补写历史信息") : null,
    h(ElCheckbox, { modelValue: disconnect.value, "onUpdate:modelValue": (v: unknown) => disconnect.value = v === true }, () => "断开本实例所有数据库的现有客户端连接，恢复后应用需重新连接"),
    h(ElCheckbox, { modelValue: lockAccounts.value, "onUpdate:modelValue": (v: unknown) => lockAccounts.value = v === true }, () => "暂时锁定本实例原有数据库账号，完成或中止后恢复原锁定状态"),
    h(ElCheckbox, { modelValue: pauseEvents.value, "onUpdate:modelValue": (v: unknown) => pauseEvents.value = v === true }, () => "恢复期间暂停本实例所有数据库的事件调度，完成或中止后恢复原状态"),
  ]));
  try {
    const { value } = await ElMessageBox.prompt(message, "恢复数据库", {
      type: "warning", customClass: "mysql-restore-prompt", confirmButtonText: "备份当前数据并恢复", cancelButtonText: "取消",
      inputPlaceholder: "输入数据库名称确认恢复",
      inputValidator: v => v !== name ? "请输入完全一致的数据库名称" : prompt ? conditionError() || true : true,
      beforeClose(action, instance, done) {
        if (action !== "confirm") { done(); return; }
        prompt = instance;
        instance.editorErrorMessage = validationError(instance.inputValue);
        instance.validateError = !!instance.editorErrorMessage;
        if (!instance.validateError) done();
      },
    });
    return {
      backup_id: backupID, confirm_name: value, target_revision: targetRevision,
      confirm_current_target_conditions: needsCurrent && current.value,
      confirm_pause_instance_events: pauseEvents.value,
      confirm_disconnect_instance_clients: disconnect.value,
      confirm_lock_instance_accounts: lockAccounts.value,
    };
  } finally {
    stopValidation();
  }
}
