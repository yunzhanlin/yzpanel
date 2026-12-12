<script setup lang="ts">
import { onMounted, ref, computed } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { airy, classic, verifyAppearance } from "./appearance";
import original from "./assets/preview-classic.jpg";
import preview from "./assets/preview-qingya.jpg";
import night from "./assets/preview-night.jpg";
import mobile from "./assets/preview-mobile.jpg";
interface State {
  installed?: string;
  candidate?: string;
  previous?: string;
  error?: string;
  broken?: boolean;
  test?: boolean;
}
const props = defineProps<{
  market?: boolean;
  admin: boolean;
  canStore: boolean;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
}>();
const emit = defineEmits<{ store: [] }>();
const state = ref<State>({}),
  busy = ref(false),
  expanded = ref(false),
  index = ref(0);
const previews = [preview, night, mobile];
const higher = computed(
  () =>
    state.value.installed &&
    state.value.candidate &&
    state.value.candidate.localeCompare(state.value.installed, "en", {
      numeric: true,
    }) > 0,
);
async function load() {
  busy.value = true;
  try {
    state.value = await props.api<State>(
      props.market ? "/themes?market=1" : "/themes",
    );
  } catch (e) {
    state.value = { error: (e as Error).message };
  } finally {
    busy.value = false;
  }
}
async function change(action: "install" | "update" | "uninstall" | "rollback") {
  const op = {
    install: "安装",
    update: "更新",
    uninstall: "卸载",
    rollback: "回退",
  }[action];
  if (action === "uninstall" || action === "rollback") {
    try {
      await ElMessageBox.confirm(
        action === "uninstall"
          ? "将从本实例移除清雅及上一版本。正在使用的浏览器下次加载将恢复经典，浅深色偏好保留。"
          : "将为本实例恢复上一版清雅，当前版本将被替换。",
        op + "云栈·清雅",
        { confirmButtonText: "确认" + op, cancelButtonText: "取消" },
      );
    } catch {
      return;
    }
  }
  busy.value = true;
  try {
    await props.api("/themes/qingya", "POST", {
      action,
      expected: state.value.installed || "",
      version:
        (action === "rollback"
          ? state.value.previous
          : state.value.candidate) || "",
    });
    if (action === "uninstall" && airy.value) classic();
    else if (airy.value) await verifyAppearance();
    ElMessage.success("清雅" + op + "成功");
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    await load();
  }
}
onMounted(load);
</script>
<template>
  <section class="theme-center" :aria-busy="busy">
    <header>
      <h2>{{ market ? "主题市场" : "界面主题" }}</h2>
      <el-button
        v-if="!market && canStore"
        link
        type="primary"
        @click="emit('store')"
        >主题市场 →</el-button
      ><el-button v-if="market" :loading="busy" @click="load"
        >刷新目录</el-button
      >
    </header>
    <el-alert
      v-if="state.error || state.broken"
      :closable="false"
      type="warning"
      :title="state.broken ? '安装记录损坏，请卸载后重新安装' : state.error"
    />
    <div v-if="market" class="market-detail">
      <div>
        <button
          class="preview-frame"
          aria-label="放大预览"
          @click="expanded = true"
        >
          <img :src="previews[index]" alt="清雅界面预览" />
        </button>
        <div class="preview-modes">
          <el-button
            v-for="(label, i) in ['浅色', '深色', '手机']"
            :key="label"
            :type="index === i ? 'primary' : 'default'"
            plain
            @click="index = i"
            >{{ label }}</el-button
          >
        </div>
      </div>
      <div class="market-panel">
        <h2>云栈 · 清雅</h2>
        <div>
          <el-tag :type="state.test ? 'warning' : 'success'">{{
            state.test ? "隔离测试签名" : "YZPanel 官方"
          }}</el-tag>
        </div>
        <dl>
          <dt>目录版本</dt>
          <dd>{{ state.candidate || "未核验" }}</dd>
          <dt>发布者</dt>
          <dd>YZPanel</dd>
          <dt>价格</dt>
          <dd>免费</dd>
          <dt>兼容性</dt>
          <dd>{{ state.candidate ? "适配当前面板 · API 1" : "未确认" }}</dd>
          <dt>已安装</dt>
          <dd>{{ state.installed || "—" }}</dd>
        </dl>
        <template v-if="admin">
          <el-button
            type="primary"
            v-if="!state.installed && !state.broken"
            :disabled="!state.candidate || busy"
            @click="change('install')"
            >安装主题</el-button
          >
          <el-button
            v-if="higher"
            type="primary"
            :disabled="busy"
            @click="change('update')"
            >更新至 {{ state.candidate }}</el-button
          >
          <el-button
            v-if="state.previous"
            :disabled="busy"
            @click="change('rollback')"
            >回退至 {{ state.previous }}</el-button
          >
        </template>
        <p v-else>仅完整主机管理员可管理主题包。</p>
        <el-button
          v-if="state.installed && !airy"
          type="primary"
          :disabled="busy"
          @click="verifyAppearance(true)"
          >立即启用</el-button
        >
        <el-button v-if="airy" @click="classic">切回经典</el-button>
        <el-button plain type="primary" @click="expanded = true"
          >全屏预览</el-button
        >
        <el-button
          v-if="admin && (state.installed || state.broken)"
          type="danger"
          link
          :disabled="busy"
          @click="change('uninstall')"
          >卸载主题</el-button
        >
        <small>安装对整个面板生效，启用仅影响当前浏览器。预览为示例。</small>
      </div>
      <el-dialog
        v-model="expanded"
        title="云栈 · 清雅预览"
        fullscreen
        append-to-body
        ><img class="theme-zoom" :src="previews[index]" alt="清雅主题预览"
      /></el-dialog>
    </div>
    <template v-else>
      <div class="theme-pair">
        <button :aria-pressed="!airy" @click="classic">
          <img :src="original" alt="" /><b>云栈 · 经典</b> 内置
          {{ !airy ? " · 使用中" : "" }}
        </button>
        <button
          :aria-pressed="airy"
          :disabled="busy || (!state.installed && !canStore)"
          @click="state.installed ? verifyAppearance(true) : emit('store')"
        >
          <img :src="preview" alt="" /><b>云栈 · 清雅</b>
          {{ state.installed || "查看主题" }} {{ airy ? " · 使用中" : "" }}
        </button>
      </div>
      <small>主题、色彩模式、侧栏和密度分别保存在当前浏览器。</small>
    </template>
  </section>
</template>
<style scoped>
.theme-center {
  color: var(--el-text-color-primary);
  min-width: 0;
  padding: 16px 0;
}
header,
.preview-modes {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 18px;
}
.theme-pair,
.market-detail {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 20px;
  margin-bottom: 16px;
}
.market-detail {
  grid-template-columns: minmax(0, 2fr) minmax(245px, 1fr);
  gap: 32px;
}
.theme-pair button,
.preview-frame {
  color: inherit;
  padding: 6px;
  text-align: left;
  background: var(--el-bg-color);
  border: 2px solid var(--el-border-color-lighter);
  border-radius: 9px;
  width: 100%;
}
.theme-pair button[aria-pressed="true"] {
  border-color: var(--el-color-primary);
  color: var(--el-color-primary);
}
img {
  width: 100%;
  aspect-ratio: 1.5;
  display: block;
  object-fit: contain;
  margin-bottom: 8px;
}
.preview-frame img {
  aspect-ratio: 1.4;
}
.preview-modes {
  justify-content: center;
  margin: 14px 0;
}
.theme-zoom {
  height: 85vh;
}
.market-panel {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.market-panel .el-button {
  margin: 0;
}
dl {
  display: grid;
  grid-template-columns: 1fr 2fr;
  margin: 0;
}
dt,
dd {
  margin: 0;
  border-bottom: 1px solid var(--el-border-color-lighter);
  padding: 12px 0;
}
small,
dt {
  color: var(--el-text-color-regular);
}
@media (max-width: 760px) {
  .theme-pair,
  .market-detail {
    grid-template-columns: 1fr;
    gap: 12px;
  }
}
</style>
