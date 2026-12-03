<script setup lang="ts">
import { computed, ref } from "vue";

export interface CampaignAttribution {
  rows: { name: string; sessions: number; visitors: number; pageviews: number }[];
  tagged_sessions: number;
  untagged_sessions: number;
  unattributed_sessions: number;
  partial: boolean;
}

const props = defineProps<{ report: CampaignAttribution }>();
const search = ref("");
const rows = computed(() => {
  const query = search.value.trim().toLocaleLowerCase();
  return props.report.rows.filter(row => row.name.toLocaleLowerCase().includes(query));
});
</script>

<template>
  <section aria-label="推广归因">
    <p>按当前网站和时间范围统计。每个会话归入第一条浏览记录中的 utm_campaign，后续页面沿用该归因。</p>
    <el-alert v-if="report.partial" title="原始事件或活动明细达到上限。缩短统计范围可查看更完整的数据。" type="warning" :closable="false" />
    <el-descriptions :column="1" border class="campaign-summary">
      <el-descriptions-item label="入口有推广标记的会话">{{ report.tagged_sessions }}</el-descriptions-item>
      <el-descriptions-item label="入口无推广标记的会话">{{ report.untagged_sessions }}</el-descriptions-item>
      <el-descriptions-item label="入口缺失或顺序待核对的会话">{{ report.unattributed_sessions }}</el-descriptions-item>
    </el-descriptions>
    <el-input v-if="report.rows.length" v-model="search" clearable maxlength="128" placeholder="搜索活动名称" aria-label="搜索推广活动" class="campaign-search" />
    <el-table :data="rows" :empty-text="report.rows.length ? '当前活动列表没有匹配结果' : '当前范围没有可归因的推广入口'" aria-label="推广活动明细" max-height="480">
      <el-table-column label="活动" prop="name" min-width="140" show-overflow-tooltip />
      <el-table-column label="会话" prop="sessions" min-width="88" align="right" sortable />
      <el-table-column label="浏览器访客" prop="visitors" min-width="108" align="right" sortable />
      <el-table-column label="去重浏览页次" prop="pageviews" min-width="120" align="right" sortable />
    </el-table>
  </section>
</template>

<style scoped>
.campaign-summary { margin: 12px 0; }
.campaign-search { width: min(100%, 320px); margin: 12px 0; }
</style>
