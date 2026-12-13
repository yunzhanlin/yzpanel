<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import { filterRules, portRange, ruleCSV, type Rule } from "./firewallRules";
const props = defineProps<{ rules: Rule[]; locked: boolean; enabled: boolean; defaultAction: string; active: boolean; available: boolean }>();
const emit = defineEmits<{ edit: [index?: number]; add: []; batch: [indices: number[], enabled: boolean] }>();
const media = window.matchMedia("(max-width: 720px)");
const compact = ref(media.matches);
function resize() { compact.value = media.matches; }
media.addEventListener("change", resize);
onBeforeUnmount(() => media.removeEventListener("change", resize));
const query = ref(""), protocol = ref(""), action = ref(""), state = ref("");
const rows = computed(() => filterRules(props.rules,query.value,protocol.value,action.value,state.value));
const selected = ref<number[]>([]);
watch(rows, () => { selected.value = []; });
function exportRules() {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob(["\uFEFF",ruleCSV(rows.value)], {type:"text/csv;charset=utf-8"}));
  a.download = "防火墙自定义规则.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
</script>
<template>
  <section aria-label="自定义防火墙规则">
    <div class="tools">
      <el-button type="primary" :disabled="locked || rules.length >= 100" @click="emit('add')">添加规则</el-button>
      <el-button :disabled="locked" @click="emit('edit')">编辑策略与顺序</el-button>
      <el-button :disabled="!rows.length" @click="exportRules">导出筛选结果</el-button>
      <span>自定义规则 {{rules.length}} / 100 · 未匹配流量{{ enabled && defaultAction === 'drop' ? '拒绝' : '允许' }}</span>
    </div>
    <p>{{ !available ? '内核状态暂不可用' : !active ? '内核规则表未加载' : !enabled ? '当前为允许模式' : '内核规则表已加载' }}。下表为已保存的自定义配置，按顺序匹配。固定放行项见安全概览。</p>
    <div class="tools">
      <el-input v-model="query" placeholder="端口号、来源网段或名称" aria-label="查找防火墙规则" clearable/>
      <el-select v-model="protocol" placeholder="全部协议" aria-label="筛选协议"><el-option label="全部协议" value=""/><el-option label="TCP" value="tcp"/><el-option label="UDP" value="udp"/></el-select>
      <el-select v-model="action" placeholder="全部策略" aria-label="筛选策略"><el-option label="全部策略" value=""/><el-option label="允许" value="accept"/><el-option label="拒绝" value="drop"/></el-select>
      <el-select v-model="state" placeholder="全部状态" aria-label="筛选规则状态"><el-option label="全部状态" value=""/><el-option label="启用" value="enabled"/><el-option label="停用" value="disabled"/></el-select>
      <el-button @click="query=protocol=action=state=''">重置</el-button>
      <span>匹配 {{ rows.length }} 条</span>
    </div>
    <div class="tools" v-if="selected.length">
      已选 {{selected.length}} 条
      <el-button :disabled="locked" @click="emit('batch',selected,true)">批量启用</el-button>
      <el-button :disabled="locked" @click="emit('batch',selected,false)">批量停用</el-button>
      <span>先生成草稿，再确认应用</span>
    </div>
    <el-table :data="rows" max-height="520" :empty-text="rules.length ? '没有匹配的规则' : '暂无自定义规则'"
      @selection-change="(list: {index:number}[]) => selected=list.map(item=>item.index)">
      <el-table-column type="selection" width="44"/>
      <el-table-column v-if="!compact" label="顺序" width="62"><template #default="{row}">{{row.index+1}}</template></el-table-column>
      <el-table-column :label="compact?'规则与策略':'名称'" min-width="120"><template #default="{row}">
        <span v-if="compact">#{{row.index+1}} </span>{{row.rule.name}}
        <small v-if="compact" class="compact">{{row.rule.protocol.toUpperCase()}} {{portRange(row.rule)}} · {{row.rule.enabled ? (row.rule.action==='accept'?'允许':'拒绝'):'停用'}}<br>{{row.rule.source}}</small>
      </template></el-table-column>
      <el-table-column v-if="!compact" label="协议" width="70"><template #default="{row}">{{row.rule.protocol.toUpperCase()}}</template></el-table-column>
      <el-table-column v-if="!compact" label="端口" min-width="122"><template #default="{row}">{{portRange(row.rule)}}</template></el-table-column>
      <el-table-column v-if="!compact" label="来源网段" prop="rule.source" min-width="173"/>
      <el-table-column v-if="!compact" label="策略" width="75"><template #default="{row}">{{row.rule.action==='accept'?'允许':'拒绝'}}</template></el-table-column>
      <el-table-column v-if="!compact" label="状态" width="85"><template #default="{row}"><el-tag :type="row.rule.enabled?'success':'info'">{{row.rule.enabled?'启用':'停用'}}</el-tag></template></el-table-column>
      <el-table-column label="操作" width="69" fixed="right"><template #default="{row}"><el-button link type="primary" :disabled="locked" @click="emit('edit',row.index)">编辑</el-button></template></el-table-column>
    </el-table>
  </section>
</template>
<style scoped>
.tools{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:12px}
.tools :deep(.el-button){margin:0}
.tools .el-input{width:min(100%,245px)}
.tools .el-select{width:118px}
p,.tools span{font-size:13px;color:var(--panel-muted);line-height:1.6}
.compact{display:none}
@media(max-width:720px){
  .compact{display:block;font-size:12px;color:var(--panel-muted);overflow-wrap:anywhere}
  .tools .el-input{width:100%}
  .tools .el-select{flex:1 1 90px;min-width:0}
  .tools .el-select :deep(.el-select__wrapper){padding:4px 6px;font-size:12px}
}
</style>
