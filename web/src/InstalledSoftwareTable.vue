<script setup lang="ts" generic="T extends InstalledSoftwareRow">
import {airy} from './appearance'
import { computed, ref } from "vue";
import { Setting } from "@element-plus/icons-vue";
import SoftwareLogo from "./SoftwareLogo.vue";

import { installedGroups, type InstalledSoftwareRow } from "./installedSoftware";
const props = defineProps<{ rows: readonly T[]; searching?: boolean }>();
const emit = defineEmits<{ settings: [id: string, versions?: boolean]; resetSearch: [] }>();
defineSlots<{ action(props: { row: T }): unknown; more(props: { row: T }): unknown }>();
const active = ref("all");
const tabs = [["all", "全部"], ["running", "运行中"], ["stopped", "已停止"], ["unknown", "待核对"], ["updates", "可更新"]] as const;
const groups = computed(() => installedGroups(props.rows));
const selected = ref("");
const manager = computed(() => groups.value.find(group => group.key === selected.value));
function settings(group: typeof groups.value[number]) {
  if (group.items.length > 1) selected.value = group.key;
  else emit("settings", group.row.id);
}
function manage(row: T) {
  selected.value = "";
  emit("settings", row.id, true);
}
const matches = (group: typeof groups.value[number], tab: string) =>
  tab === "all" || (tab === "updates" ? group.update : group.row.state === tab);
const counts = computed(() => Object.fromEntries(tabs.map(([id]) =>
  [id, groups.value.filter(group => matches(group, id)).length])));
const rows = computed(() => groups.value.filter(group => matches(group, active.value)));
const shortcuts = new Set(['php','mysql','nginx','phpmyadmin','nginx-waf','website-analytics','website-statistics-v2','redis']);
const frequent = computed(() => rows.value.filter(group => shortcuts.has(group.row.family)));
const filtered = computed(() => props.searching || active.value !== "all");
const stateLabels = { running: "运行中", stopped: "已停止", installed: "已安装", unknown: "待核对" };
</script>

<template>
  <section class="software-installed" aria-label="已安装软件">
    <div v-if="airy && frequent.length" class="runtime-list" aria-label="常用应用">
      <button v-for="group in frequent" :key="group.key" :data-runtime="group.row.family" @click="settings(group)">
      <SoftwareLogo :family="group.row.family"/><strong>{{group.row.name}}</strong><span>{{ group.items.length > 1 ? group.items.length + " 个版本" : group.row.version }}</span><small>{{stateLabels[group.row.state]}} {{group.row.listen}}</small>
      </button>
    </div>
    <nav class="software-installed-filters" aria-label="已安装状态筛选">
      <button v-for="[id, label] in tabs" :key="id" type="button" :aria-pressed="active === id" @click="active = id">{{ label }} {{ counts[id] }}</button>
    </nav>
    <div class="software-installed-table-wrap" tabindex="0" aria-label="软件列表">
      <table v-if="rows.length" class="software-data-table">
        <thead><tr><th scope="col">软件</th><th scope="col">版本</th><th scope="col">运行状态</th><th scope="col">端口 / 监听</th><th scope="col">安装路径</th><th scope="col">操作</th></tr></thead>
        <tbody>
          <tr v-for="group in rows" :key="group.key">
            <th scope="row"><button type="button" class="software-installed-name" @click="settings(group)"><SoftwareLogo :family="group.row.family" />{{ group.row.name }}</button></th>
            <td><el-button v-if="group.items.length > 1" link type="primary" @click="settings(group)">{{ group.items.length }} 个版本</el-button>
              <code v-if="group.items.length > 1 && group.running.length" class="software-version">{{ group.running.length > 1 ? group.running.length + ' 版运行中' : '当前 ' + group.row.version }}</code>
              <code v-else-if="group.items.length === 1 && group.row.version" class="software-version">{{ group.row.version }}</code><span v-else-if="group.items.length === 1">—</span><span v-if="group.update" class="software-state is-update">有更新</span></td>
            <td><span class="software-state" :class="`is-${group.row.state}`">{{ stateLabels[group.row.state] }}</span></td>
            <td><code>{{ group.items.length > 1 ? group.items.map(item => item.listen).filter(Boolean).join(', ') || '—' : group.row.listen || '—' }}</code></td>
            <td><span v-if="group.items.length > 1 && group.running.length !== 1">多个安装路径</span><code v-else :title="group.row.path">{{ group.row.path || '—' }}</code></td>
            <td><div class="software-row-actions"><slot name="action" :row="group.row" v-if="group.items.length === 1" /><el-button size="small" :icon="Setting" @click="settings(group)">设置</el-button><slot name="more" :row="group.row" v-if="group.items.length === 1" /></div></td>
          </tr>
        </tbody>
      </table>
      <el-empty v-else :description="filtered ? '没有符合条件的软件' : '暂无已安装软件'" :image-size="56">
        <el-button v-if="filtered" @click="active = 'all'; emit('resetSearch')">重置筛选条件</el-button>
      </el-empty>
    </div>
    <p v-if="rows.length" class="software-table-count" role="status">共 {{ rows.length }} 项</p>
    <el-dialog :model-value="!!manager" append-to-body width="min(960px, 94vw)" :title="manager?.row.name + ' · 版本管理'" @close="selected = ''">
      <template v-if="manager">
        <p v-if="manager.row.family === 'nginx'">全机网站共用一个入口。请在版本切换中检查兼容性并设置入口。</p>
        <p v-else-if="manager.row.family === 'php'">PHP 按站点绑定。切换管理版本不会改变站点配置。</p>
        <p v-else-if="['mysql','redis'].includes(manager.row.family)">版本按实例使用。切换管理版本不会迁移数据。</p>
        <div class="software-installed-table-wrap">
          <table class="software-data-table">
            <thead><tr><th>版本</th><th>运行状态</th><th>端口 / 监听</th><th>安装路径</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="item in manager.items" :key="item.id">
                <th scope="row"><code>{{ item.version || item.id }}</code></th>
                <td><span class="software-state" :class="`is-${item.state}`">{{ item.state === 'running' && manager.running.length === 1 ? '当前运行' : stateLabels[item.state] }}</span></td>
                <td>{{ item.listen || '—' }}</td>
                <td><code :title="item.path">{{ item.path || '—' }}</code></td>
                <td><div class="software-row-actions">
                  <slot name="action" :row="item" />
                  <el-button size="small" @click="manage(item)">{{ item.family === 'nginx' ? '版本切换' : '管理此版本' }}</el-button>
                  <slot name="more" :row="item" />
                </div></td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </el-dialog>
  </section>
</template>
