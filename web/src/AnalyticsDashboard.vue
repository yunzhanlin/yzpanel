<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { formatPanelDateTime, panelTimeZone } from "./panelTime";

type Profile = {
  site_id: string;
  title: string;
  window_hours: number;
  refresh_seconds: number;
  revision: number;
};
type Dimension = { name: string; count: number };
type Snapshot = {
  profile: Profile;
  from: string;
  to: string;
  views: number;
  visitors: number;
  sessions: number;
  active_visitors: number;
  partial: boolean;
  trend: { from: string; views: number }[];
  pages: Dimension[];
  sources: Dimension[];
};

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  siteId: string;
  siteName: string;
  active: boolean;
}>();

const profile = ref<Profile>();
const title = ref("");
const hours = ref(24);
const seconds = ref(120);
const snapshot = ref<Snapshot>();
const pending = ref(false);
const displaying = ref(false);
const paused = ref(false);
const full = ref(false);
const error = ref("");
const notice = ref("");
const dialog = ref<HTMLDialogElement>();
const screen = ref<HTMLElement>();
const route = computed(() => `/analytics/sites/${props.siteId}/dashboard`);
const heading = computed(() => snapshot.value?.profile.title || `${props.siteName}访问大屏`);
const maximum = computed(() => Math.max(1, ...(snapshot.value?.trend ?? []).map(bucket => bucket.views)));
const metrics = [
  { key: "views", label: "页面浏览" },
  { key: "visitors", label: "独立浏览器" },
  { key: "sessions", label: "会话" },
  { key: "active_visitors", label: "近五分钟活跃" },
] as const;
const rankings = [
  { key: "pages", label: "热门页面" },
  { key: "sources", label: "访问来源" },
] as const;

let generation = 0;
let timer: number | undefined;

function useProfile(value: Profile) {
  if (value.site_id !== props.siteId) throw Error("大屏配置的网站不匹配");
  profile.value = value;
  title.value = value.title;
  hours.value = value.window_hours;
  seconds.value = value.refresh_seconds;
}

async function readProfile() {
  if (!props.active || pending.value) return;
  const expected = generation;
  pending.value = true;
  error.value = "";
  notice.value = "";
  try {
    const value = await props.api<Profile>(route.value);
    if (generation === expected) useProfile(value);
  } catch (cause) {
    if (generation === expected) error.value = String((cause as Error).message);
  } finally {
    if (generation === expected) pending.value = false;
  }
}

async function saveProfile() {
  if (!props.active || pending.value || !profile.value) return;
  const expected = generation;
  pending.value = true;
  error.value = "";
  notice.value = "";
  try {
    const value = await props.api<Profile>(route.value, "PUT", {
      title: title.value,
      window_hours: hours.value,
      refresh_seconds: seconds.value,
      revision: profile.value.revision,
    });
    if (generation === expected) {
      useProfile(value);
      notice.value = "大屏配置已保存";
    }
  } catch (cause) {
    if (generation === expected) error.value = String((cause as Error).message);
  } finally {
    if (generation === expected) pending.value = false;
  }
}

function stopTimer() {
  if (timer !== undefined) window.clearTimeout(timer);
  timer = undefined;
}

function schedule() {
  stopTimer();
  if (!displaying.value || paused.value || pending.value || document.hidden || !snapshot.value) return;
  timer = window.setTimeout(() => void refresh(), snapshot.value.profile.refresh_seconds * 1000);
}

async function refresh() {
  if (!props.active || !displaying.value || pending.value) return;
  stopTimer();
  const expected = generation;
  pending.value = true;
  error.value = "";
  try {
    const next = await props.api<Snapshot>(route.value + "/report");
    if (generation !== expected) return;
    if (next.profile.site_id !== props.siteId) throw Error("大屏统计的网站不匹配");
    snapshot.value = next;
    if (next.profile.revision !== profile.value?.revision) useProfile(next.profile);
  } catch (cause) {
    if (generation === expected) {
      snapshot.value = undefined;
      error.value = String((cause as Error).message);
      paused.value = true;
    }
  } finally {
    if (generation === expected) {
      pending.value = false;
      schedule();
    }
  }
}

function openScreen() {
  if (!props.active || pending.value || !dialog.value || !profile.value) return;
  dialog.value.showModal();
  displaying.value = true;
  paused.value = false;
  void refresh();
}

function closeScreen() {
  if (dialog.value?.open) dialog.value.close();
  if (document.fullscreenElement === screen.value) void document.exitFullscreen().catch(() => {});
  if (!displaying.value) return;
  generation++;
  stopTimer();
  displaying.value = false;
  paused.value = false;
  pending.value = false;
  snapshot.value = undefined;
  error.value = "";
}

function screenClosed() {
  if (!dialog.value?.open) closeScreen();
}

async function toggleFullscreen() {
  try {
    if (document.fullscreenElement === screen.value) await document.exitFullscreen();
    else if (document.fullscreenEnabled && screen.value) await screen.value.requestFullscreen();
  } catch {
    error.value = "此浏览器暂时无法切换到系统全屏";
  }
}

function fullscreenChanged() {
  full.value = document.fullscreenElement === screen.value;
}

function toggleRefresh() {
  paused.value = !paused.value;
  if (paused.value) stopTimer();
  else void refresh();
}

watch([() => props.siteId, () => props.active], () => {
  closeScreen();
  generation++;
  profile.value = undefined;
  error.value = "";
  pending.value = false;
  title.value = "";
  hours.value = 24;
  seconds.value = 120;
  if (props.active) void readProfile();
}, { immediate: true });

onMounted(() => {
  document.addEventListener("visibilitychange", schedule);
  document.addEventListener("fullscreenchange", fullscreenChanged);
});
onBeforeUnmount(() => {
  closeScreen();
  generation++;
  document.removeEventListener("visibilitychange", schedule);
  document.removeEventListener("fullscreenchange", fullscreenChanged);
});
</script>

<template>
  <section class="dashboard-settings" aria-label="访问大屏配置">
    <h4>访问大屏</h4>
    <p>按网站显示浏览量、趋势、热门页面和来源。大屏随面板登录会话使用。</p>
    <el-alert v-if="error && !displaying" :title="error" type="error" :closable="false" />
    <p v-if="notice" role="status">{{notice}}</p>
    <form v-if="profile" class="dashboard-form" @submit.prevent="saveProfile">
      <label>大屏标题
        <input v-model="title" autocomplete="off" maxlength="80" :disabled="pending" :placeholder="`${siteName}访问大屏`">
      </label>
      <label>统计范围
        <select v-model.number="hours" :disabled="pending">
          <option :value="1">最近 1 小时</option>
          <option :value="24">最近 24 小时</option>
          <option :value="168">最近 7 天</option>
        </select>
      </label>
      <label>刷新间隔
        <select v-model.number="seconds" :disabled="pending">
          <option :value="60">1 分钟</option>
          <option :value="120">2 分钟</option>
          <option :value="300">5 分钟</option>
        </select>
      </label>
      <div class="dashboard-actions">
        <el-button native-type="submit" type="primary" :disabled="pending">保存配置</el-button>
        <el-button :disabled="pending" @click="readProfile">重新读取</el-button>
        <el-button :disabled="pending" @click="openScreen">打开大屏</el-button>
      </div>
    </form>
    <el-button v-else-if="!pending" @click="readProfile">重新读取</el-button>
    <p v-else role="status">正在读取大屏配置…</p>

    <Teleport to="body">
      <dialog ref="dialog" class="dashboard-dialog" aria-labelledby="analytics-dashboard-heading" @close="screenClosed">
        <section ref="screen" class="dashboard-screen">
          <header class="screen-header">
            <div>
              <p>{{siteName}}</p>
              <h2 id="analytics-dashboard-heading">{{heading}}</h2>
            </div>
            <div class="dashboard-actions">
              <button type="button" :disabled="pending" @click="refresh">立即刷新</button>
              <button type="button" @click="toggleRefresh">{{paused ? "恢复自动刷新" : "暂停自动刷新"}}</button>
              <button type="button" @click="toggleFullscreen">{{full ? "退出全屏" : "全屏"}}</button>
              <button type="button" autofocus @click="closeScreen">关闭大屏</button>
            </div>
          </header>
          <p v-if="error" role="alert" class="screen-alert">{{error}}</p>
          <p v-if="pending" role="status">正在读取访问统计…</p>
          <template v-if="snapshot">
            <p class="screen-period">统计范围 {{formatPanelDateTime(snapshot.from)}} 至 {{formatPanelDateTime(snapshot.to)}}（{{panelTimeZone}}）</p>
            <p v-if="snapshot.partial" class="screen-alert" role="status">已达到采样上限，当前只显示部分访问记录。</p>
            <dl class="screen-metrics" aria-label="访问指标">
              <div v-for="metric in metrics" :key="metric.key">
                <dt>{{metric.label}}</dt>
                <dd :data-metric="metric.key">{{snapshot[metric.key].toLocaleString("zh-CN")}}</dd>
              </div>
            </dl>
            <section class="screen-card" aria-label="浏览趋势">
              <h3>浏览趋势</h3>
              <p v-if="!snapshot.views">当前范围没有浏览记录。</p>
              <ol v-else class="screen-trend">
                <li v-for="bucket in snapshot.trend" :key="bucket.from"
                  :aria-label="`${formatPanelDateTime(bucket.from)}，${bucket.views} 次浏览`"
                  :title="`${formatPanelDateTime(bucket.from)} · ${bucket.views} 次`">
                  <span :style="{ height: `${bucket.views / maximum * 100}%` }"></span>
                  <time :datetime="bucket.from">{{formatPanelDateTime(bucket.from, snapshot.profile.window_hours === 168 ? {month:"numeric",day:"numeric"} : {hour:"2-digit",minute:"2-digit"})}}</time>
                </li>
              </ol>
            </section>
            <div class="screen-rankings">
              <section v-for="ranking in rankings" :key="ranking.key" class="screen-card" :aria-label="ranking.label">
                <h3>{{ranking.label}}</h3>
                <p v-if="!snapshot[ranking.key].length">当前范围暂无数据。</p>
                <ol v-else>
                  <li v-for="row in snapshot[ranking.key]" :key="row.name">
                    <span>{{row.name === "Direct" && ranking.key === "sources" ? "直接访问" : row.name}}</span>
                    <strong>{{row.count.toLocaleString("zh-CN")}}</strong>
                  </li>
                </ol>
              </section>
            </div>
          </template>
        </section>
      </dialog>
    </Teleport>
  </section>
</template>

<style scoped>
.dashboard-settings { min-width: 0; }
.dashboard-settings h4 { margin: 0 0 8px; }
.dashboard-form, .dashboard-actions { display: flex; flex-wrap: wrap; align-items: end; gap: 10px; }
.dashboard-form label { display: grid; gap: 4px; min-width: 110px; }
.dashboard-form input, .dashboard-form select {
  box-sizing: border-box; min-height: 34px; max-width: 100%; border: 1px solid var(--el-border-color); border-radius: 6px;
  padding: 4px 8px; color: var(--el-text-color-primary); background: var(--el-fill-color-blank);
}
.dashboard-actions :deep(.el-button + .el-button) { margin-left: 0; }
.dashboard-dialog {
  box-sizing: border-box; width: 100vw; height: 100dvh; max-width: none; max-height: none;
  margin: 0; border: 0; padding: 0; color: #e8f0f6; background: #121d27;
}
.dashboard-screen { box-sizing: border-box; min-height: 100%; padding: clamp(16px, 3vw, 52px); overflow: auto; }
.dashboard-screen:fullscreen { color: #e8f0f6; background: #121d27; }
.screen-header { display: flex; flex-wrap: wrap; align-items: start; justify-content: space-between; gap: 16px; }
.screen-header h2 { margin: 3px 0 0; font-size: clamp(24px, 3vw, 42px); overflow-wrap: anywhere; }
.screen-header p, .screen-period { margin: 0; color: #bfd0dc; }
.screen-header button {
  min-height: 38px; padding: 0 10px; border: 1px solid #5d7081; border-radius: 6px; color: #f3f9ff; background: #213645;
  cursor: pointer;
}
.screen-header button:disabled { opacity: .65; cursor: default; }
.screen-period { margin-top: 10px; font-size: .9rem; }
.screen-alert { color: #ffdc9b; }
.screen-metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
.screen-metrics > div, .screen-card { padding: 16px; border: 1px solid #385365; border-radius: 8px; background: #1c2d3a; min-width: 0; }
.screen-metrics dt { color: #c8d9e6; }
.screen-metrics dd { margin: 8px 0 0; font-size: clamp(22px, 4vw, 52px); font-weight: 700; overflow-wrap: anywhere; }
.screen-card h3 { margin: 0 0 12px; font-size: 1rem; }
.screen-trend { display: flex; gap: 4px; min-height: 165px; margin: 0; padding: 0; list-style: none; }
.screen-trend li { flex: 1; min-width: 0; display: grid; grid-template-columns: minmax(0, 1fr); grid-template-rows: 135px 26px; align-items: end; }
.screen-trend span { display: block; background: #70dfce; border-radius: 3px 3px 0 0; }
.screen-trend time { min-height: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: .74rem; color: #bfd0dc; }
.screen-rankings { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 12px; }
.screen-rankings ol { margin: 0; padding: 0; list-style: none; }
.screen-rankings li { display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid #385365; }
.screen-rankings span { overflow-wrap: anywhere; }
@media (max-width: 680px) {
  .screen-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .screen-rankings { grid-template-columns: 1fr; }
  .screen-trend time { display: none; }
  .screen-trend li:first-child time, .screen-trend li:last-child time { display: block; overflow: visible; }
  .screen-trend li:last-child time { justify-self: end; }
}
</style>
