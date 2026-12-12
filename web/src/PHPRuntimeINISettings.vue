<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { ElMessageBox } from "element-plus";

type PHPDirective = "inherit" | "on" | "off";
interface Settings {
  release_id: string;
  revision: string;
  options: { timezone: string; display_errors: PHPDirective; short_open_tag?: PHPDirective; expose_php?: PHPDirective };
}

const props = defineProps<{
  release: string;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const loaded = ref<Settings>();
const timezone = ref("");
const displayErrors = ref<PHPDirective>("inherit");
const shortOpenTag = ref<PHPDirective>("inherit");
const exposePHP = ref<PHPDirective>("inherit");
const directiveChoices = [
  { value: "inherit", label: "沿用 php.ini" },
  { value: "off", label: "关闭" },
  { value: "on", label: "开启" },
] as const;
const loading = ref(false);
const saving = ref(false);
const notice = ref("");
const error = ref("");
let generation = 0;

const validTimezone = (value: string) =>
  value === "" || value === "UTC" || (value.includes("/") && /^[A-Za-z0-9_+\-/]{1,64}$/.test(value));
const timezoneError = computed(() => validTimezone(timezone.value.trim()) ? "" : "请填写 IANA 时区，例如 Asia/Shanghai。");
const dirty = computed(() => loaded.value &&
  (timezone.value.trim() !== loaded.value.options.timezone || displayErrors.value !== loaded.value.options.display_errors ||
    shortOpenTag.value !== (loaded.value.options.short_open_tag ?? "inherit") ||
    exposePHP.value !== (loaded.value.options.expose_php ?? "inherit")));

function accept(value: Settings, release: string) {
  if (value.release_id !== release || !/^[a-f0-9]{64}$/.test(value.revision) || !value.options ||
      !validTimezone(value.options.timezone) || ![value.options.display_errors, value.options.short_open_tag ?? "inherit", value.options.expose_php ?? "inherit"]
        .every(value => directiveChoices.some(choice => choice.value === value))) {
    throw new Error("PHP 版本配置回执无法核对");
  }
  loaded.value = value;
  timezone.value = value.options.timezone;
  displayErrors.value = value.options.display_errors;
  shortOpenTag.value = value.options.short_open_tag ?? "inherit";
  exposePHP.value = value.options.expose_php ?? "inherit";
}
async function refresh() {
  const ticket = ++generation;
  const { release } = props;
  loading.value = true;
  saving.value = false;
  loaded.value = undefined;
  notice.value = error.value = "";
  try {
    const result = await props.api<Settings>(`/php/runtime/${release}/ini-settings`);
    if (ticket === generation) accept(result, release);
  } catch (cause) {
    if (ticket === generation) error.value = cause instanceof Error ? cause.message : "读取 PHP 版本配置失败";
  } finally {
    if (ticket === generation) loading.value = false;
  }
}
async function save() {
  const ticket = generation;
  const { release } = props;
  const previous = loaded.value;
  if (!previous || !dirty.value || timezoneError.value || saving.value || loading.value) return;
  const options = { timezone: timezone.value.trim(), display_errors: displayErrors.value, short_open_tag: shortOpenTag.value, expose_php: exposePHP.value };
  saving.value = true;
  error.value = notice.value = "";
  try {
    const effects = ["该版本的 PHP-FPM 在下次启动时加载这些设置。"];
    if (options.display_errors === "on") effects.push("PHP 错误及文件路径可能显示给访问者。");
    if (options.short_open_tag === "off" && previous.options.short_open_tag !== "off") {
      effects.push("关闭短标签后，仍使用 <? 的 PHP 代码可能作为文本返回。");
    }
    const message = effects.join("");
    await ElMessageBox.confirm(message, "保存 PHP 版本配置",
      { type: "warning", confirmButtonText: "保存设置", cancelButtonText: "取消" });
    if (ticket !== generation || props.release !== release || loaded.value !== previous) return;
    const result = await props.api<Settings>(`/php/runtime/${release}/ini-settings`, "PUT",
      { expected_revision: previous.revision, options });
    if (ticket !== generation) return;
    accept(result, release);
    notice.value = "已保存。可在「负载状态」中重启对应站点的 PHP-FPM 池。";
  } catch (cause) {
    if (ticket === generation && cause instanceof Error) error.value = cause.message;
  } finally {
    if (ticket === generation) saving.value = false;
  }
}

watch(() => props.release, refresh, { immediate: true });
onBeforeUnmount(() => { generation++; });
</script>

<template>
  <section v-loading="loading" class="php-ini-options" aria-label="PHP 版本配置">
    <header>
      <h4>运行参数</h4>
      <el-button :disabled="loading || saving" @click="refresh">刷新运行参数</el-button>
    </header>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <el-alert v-if="notice" type="success" :title="notice" :closable="false" />
    <el-form v-if="loaded" label-position="top" :disabled="saving" @submit.prevent="save">
      <div class="php-ini-fields">
        <el-form-item label="默认时区" :error="timezoneError">
          <el-input v-model="timezone" maxlength="64" aria-label="PHP 版本默认时区" placeholder="沿用 php.ini" />
        </el-form-item>
        <el-form-item label="向访问者显示错误">
          <select v-model="displayErrors" class="php-ini-select" aria-label="PHP 版本错误显示" :disabled="saving">
            <option v-for="item in directiveChoices" :key="item.value" :value="item.value">{{ item.label }}</option>
          </select>
        </el-form-item>
        <el-form-item label="PHP 短标签">
          <select v-model="shortOpenTag" class="php-ini-select" aria-label="PHP 短标签" :disabled="saving">
            <option v-for="item in directiveChoices" :key="item.value" :value="item.value">{{ item.label }}</option>
          </select>
        </el-form-item>
        <el-form-item label="响应头显示 PHP 版本">
          <select v-model="exposePHP" class="php-ini-select" aria-label="响应头显示 PHP 版本" :disabled="saving">
            <option v-for="item in directiveChoices" :key="item.value" :value="item.value">{{ item.label }}</option>
          </select>
        </el-form-item>
      </div>
      <el-button type="primary" native-type="submit" :disabled="!dirty || !!timezoneError" :loading="saving">保存运行参数</el-button>
    </el-form>
  </section>
</template>

<style scoped>
.php-ini-options { margin-bottom: 16px; padding: 14px 16px; border: 1px solid var(--el-border-color-lighter); border-radius: 8px; }
.php-ini-options header { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 12px; }
.php-ini-options h4 { margin: 0; }
.php-ini-options .el-alert { margin-bottom: 10px; }
.php-ini-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 0 16px; }
.php-ini-select {
  width: 100%; min-height: 32px; padding: 0 8px; border: 1px solid var(--el-border-color);
  background: var(--el-fill-color-blank); color: var(--el-text-color-regular); border-radius: 4px; font: inherit;
}
</style>
