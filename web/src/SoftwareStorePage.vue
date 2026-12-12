<script setup lang="ts">
import { ArrowUp, Box, Coin, Grid, Monitor, Refresh, Search, Setting, Tools } from "@element-plus/icons-vue";
import { computed, ref } from "vue";

type Category = { id: string; label: string; count: number };
const market=defineModel<boolean>("market")
const mode = defineModel<"browse" | "installed">("mode", { required: true });
const search = defineModel<string>("search", { required: true });
const installedSearch = defineModel<string>("installedSearch", { required: true });
const category = defineModel<string>("category", { required: true });
const filter = defineModel<string>("filter", { required: true });
const props = defineProps<{
  categories: readonly Category[];
  refreshing: boolean;
  checkedAt?: string;
  updates: number;
  stale?: boolean;
  canInstallStack: boolean;
}>();
const emit = defineEmits<{ refresh: []; installStack: [] }>();
const icons = { all: Grid, web: Monitor, database: Coin, building: Box, protection: Setting, tools: Tools, system: Box };
const quickFilters = [
  ["all", "全部"], ["installed", "已安装"], ["updates", "可更新"], ["recommended", "推荐"],
];
const mobileCategories = ref(false);
const currentSearch = computed({
  get: () => mode.value === "browse" ? search.value : installedSearch.value,
  set: (value: string) => { if (mode.value === "browse") search.value = value; else installedSearch.value = value; },
});
const categoryTitle = computed(() => props.categories.find(item => item.id === category.value)?.label ?? "分类");
function selectCategory(id: string) {
  category.value = id;
  mobileCategories.value = false;
}
function selectFilter(id: string) {
  if (id === "recommended") {
    filter.value = "all";
    category.value = id;
  } else {
    if (category.value === "recommended" || id === "updates" || id === "all") category.value = "all";
    filter.value = id;
  }
}
</script>

<template>
  <section class="software-store" aria-labelledby="software-store-title">
    <h1 id="software-store-title">{{ market ? "软件商店" : mode === "browse" ? "应用商店" : "已安装管理" }}</h1>
    <div class="software-store-toolbar">
      <nav aria-label="软件视图">
        <button type="button" :aria-pressed="!market && mode === 'browse'" @click="market=false; mode = 'browse'">应用商店</button>
        <button type="button" :aria-pressed="!market && mode === 'installed'" @click="market=false; mode = 'installed'">已安装管理</button>
        <button type="button" :aria-pressed="market" @click="market=true">主题市场</button>
      </nav>
      <nav v-if="!market && mode === 'browse'" class="software-store-filters" aria-label="快捷筛选">
        <button v-for="[id, label] in quickFilters" :key="id" type="button"
          :aria-pressed="category === 'recommended' ? id === 'recommended' : filter === id"
          @click="selectFilter(id)">{{ label }}</button>
      </nav>
      <div v-if="!market" class="software-store-tools">
        <label class="software-store-search">
          <el-icon><Search /></el-icon>
          <input v-model="currentSearch" type="search" aria-label="搜索软件"
            :placeholder="mode === 'browse' ? '搜索软件、关键词或标签' : '搜索已安装软件'" />
        </label>
        <el-button :icon="Refresh" :loading="refreshing" @click="emit('refresh')">刷新</el-button>
        <el-button v-if="mode === 'browse'" :icon="Box" :disabled="!canInstallStack" @click="emit('installStack')">安装 LNMP</el-button>
      </div>
    </div>
    <slot v-if="market" name="themes"/><template v-else><slot name="notices" />
    <div v-if="mode === 'browse'" class="software-store-body">
      <button type="button" class="software-store-mobile-category" :aria-expanded="mobileCategories" aria-controls="software-store-categories"
        @click="mobileCategories = !mobileCategories">{{ categoryTitle }}</button>
      <aside id="software-store-categories" :class="{ 'is-open': mobileCategories }" class="software-store-categories" aria-label="软件分类">
        <h2>分类</h2>
        <button v-for="item in categories" :key="item.id" type="button" :aria-pressed="(category === 'recommended' ? 'all' : category) === item.id"
          @click="selectCategory(item.id)">
          <el-icon><component :is="icons[item.id as keyof typeof icons] || Box" /></el-icon>
          <span>{{ item.label }}</span><small>{{ item.count }}</small>
        </button>
      </aside>
      <div class="software-store-results">
        <div class="software-store-index">
          <span>{{ checkedAt ? `索引更新于 ${checkedAt}` : "索引尚未核对" }}<span v-if="stale"> · 已验签缓存</span></span>
          <div class="software-store-index-actions"><slot name="source" />
          <el-button v-if="updates" :icon="ArrowUp" class="software-store-update" @click="selectFilter('updates')">{{ updates }} 项可更新</el-button></div>
        </div>
        <slot />
      </div>
    </div>
    <slot v-else name="installed" /></template>
  </section>
</template>
