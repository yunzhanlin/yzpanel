<script setup lang="ts" generic="T extends InstalledSoftwareRow">
import {airy} from './appearance'
import { computed, ref } from "vue";
import { Setting } from "@element-plus/icons-vue";
import SoftwareLogo from "./SoftwareLogo.vue";

import type { InstalledSoftwareRow } from "./installedSoftware";
const props = defineProps<{ rows: readonly T[]; searching?: boolean }>();
const emit = defineEmits<{ settings: [id: string]; resetSearch: [] }>();
defineSlots<{ action(props: { row: T }): unknown; more(props: { row: T }): unknown }>();
const active = ref("all");
const tabs = [["all", "全部"], ["running", "运行中"], ["stopped", "已停止"], ["unknown", "待核对"], ["updates", "可更新"]] as const;
const counts = computed(() => ({
  all: props.rows.length,
  running: props.rows.filter(row => row.state === "running").length,
  stopped: props.rows.filter(row => row.state === "stopped").length,
  unknown: props.rows.filter(row => row.state === "unknown").length,
  updates: props.rows.filter(row => row.update).length,
}));
const rows = computed(() => props.rows.filter(row => active.value === "all" ||
  (active.value === "updates" ? row.update : active.value === row.state)));
const shortcuts = new Set(['php','mysql','nginx','phpmyadmin','nginx-waf','website-analytics','website-statistics-v2','redis']);
const frequent = computed(() => rows.value.filter(row => shortcuts.has(row.family)));
const filtered = computed(() => props.searching || active.value !== "all");
const stateLabels = { running: "运行中", stopped: "已停止", installed: "已安装", unknown: "待核对" };
</script>

<template>
  <section class="software-installed" aria-label="已安装软件">
    <div v-if="airy && frequent.length" class="runtime-list" aria-label="常用应用">
      <button v-for="row in frequent" :key="row.id" :data-runtime="row.family" @click="emit('settings',row.id)">
      <SoftwareLogo :family="row.family"/><strong>{{row.name}}</strong><span>{{row.version}}</span><small>{{stateLabels[row.state]}} {{row.listen}}</small>
      </button>
    </div>
    <nav class="software-installed-filters" aria-label="已安装状态筛选">
      <button v-for="[id, label] in tabs" :key="id" type="button" :aria-pressed="active === id" @click="active = id">{{ label }} {{ counts[id] }}</button>
    </nav>
    <div class="software-installed-table-wrap" tabindex="0" aria-label="软件列表">
      <table v-if="rows.length" class="software-data-table">
        <thead><tr><th scope="col">软件</th><th scope="col">版本</th><th scope="col">运行状态</th><th scope="col">端口 / 监听</th><th scope="col">安装路径</th><th scope="col">操作</th></tr></thead>
        <tbody>
          <tr v-for="row in rows" :key="row.id">
            <th scope="row"><button type="button" class="software-installed-name" @click="emit('settings', row.id)"><SoftwareLogo :family="row.family" />{{ row.name }}</button></th>
            <td><code v-if="row.version" class="software-version">{{ row.version }}</code><span v-else>—</span><span v-if="row.update" class="software-state is-update">有更新</span></td>
            <td><span class="software-state" :class="`is-${row.state}`">{{ stateLabels[row.state] }}</span></td>
            <td><code>{{ row.listen || '—' }}</code></td>
            <td><code :title="row.path">{{ row.path || '—' }}</code></td>
            <td><div class="software-row-actions"><slot name="action" :row="row" /><el-button size="small" :icon="Setting" @click="emit('settings', row.id)">设置</el-button><slot name="more" :row="row" /></div></td>
          </tr>
        </tbody>
      </table>
      <el-empty v-else :description="filtered ? '没有符合条件的软件' : '暂无已安装软件'" :image-size="56">
        <el-button v-if="filtered" @click="active = 'all'; emit('resetSearch')">重置筛选条件</el-button>
      </el-empty>
    </div>
    <p v-if="rows.length" class="software-table-count" role="status">共 {{ rows.length }} 项</p>
  </section>
</template>
