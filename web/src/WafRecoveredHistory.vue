<script setup lang="ts">
import { computed, ref } from "vue";
import { formatPanelDateTime } from "./panelTime";

type API = <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
interface Snapshot { id:string;kind:string;captured_at:string;bytes:number;sha256:string }
interface Group {id:string;captured_at:string;control_sha256:string;revision:number;snapshots:Snapshot[]}
interface Event {time:string;site_id:string;rule_id:number;phase:number;severity:number;disruptive_mark:boolean}
interface Result {group_id:string;control_sha256:string;policy_revision:number;selected_snapshot_digest_verified:boolean;metadata:{events:Event[];partial:boolean;rejected_lines:number;log_bytes:number;metadata_best_effort:boolean};export_contract:string}
const props=defineProps<{api:API}>();
const groups=ref<Group[]>([]),loaded=ref(false),busy=ref(false),error=ref(""),selected=ref<Result>();
const rows=computed(()=>groups.value.flatMap(group=>group.snapshots.map(snapshot=>({group,...snapshot}))));
const size=(n:number)=>n<1024?`${n} B`:n<1048576?`${(n/1024).toFixed(1)} KB`:`${(n/1048576).toFixed(1)} MB`;
async function refresh(){
  if(busy.value)return;busy.value=true;error.value="";
  try{const out=await props.api<{groups:Group[]}>("/software/nginx-waf/body-log/recovered");groups.value=out.groups;loaded.value=true;}
  catch(e){loaded.value=false;error.value=(e as Error).message;}
  finally{busy.value=false;}
}
async function inspect(group:string,snapshot:string){
  if(busy.value)return;busy.value=true;error.value="";selected.value=undefined;
  try{const out=await props.api<Result>(`/software/nginx-waf/body-log/recovered/${group}/${snapshot}`);if(!out.selected_snapshot_digest_verified)throw new Error("历史快照尚未通过完整性核对");selected.value=out;}
  catch(e){error.value=(e as Error).message;}
  finally{busy.value=false;}
}
function download(){
  if(!selected.value?.selected_snapshot_digest_verified)return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(selected.value,null,2)],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download=`yunzhan-recovered-waf-${selected.value.group_id.slice(0,12)}.json`;a.click();URL.revokeObjectURL(url);
}
</script>

<template>
  <section class="recovered-history" data-testid="waf-recovered-history">
    <div class="history-heading"><h3>恢复的日志历史</h3><el-button :loading="busy" @click="refresh">{{loaded?'刷新历史':'查看恢复历史'}}</el-button></div>
    <p class="history-hint">历史快照独立保存，保留期清理不会删除。各快照可能覆盖相同时间段，规则命中数分别查看。</p>
    <el-alert v-if="error" :title="error" type="error" :closable="false"/>
    <el-table v-if="loaded" :data="rows" max-height="260" empty-text="尚未恢复日志历史">
      <el-table-column label="来源备份" min-width="160"><template #default="{row}"><code>{{row.group.control_sha256.slice(0,12)}}</code><small>防护修订 {{row.group.revision}}</small></template></el-table-column>
      <el-table-column label="历史快照" min-width="170"><template #default="{row}">{{row.kind==='source_current_snapshot'?'来源当前日志快照':'来源已完成备份'}}<small>{{row.id==='current'?'独立时间快照':row.id.slice(0,12)}}</small></template></el-table-column>
      <el-table-column label="快照时间" min-width="175"><template #default="{row}">{{formatPanelDateTime(row.captured_at)}}</template></el-table-column>
      <el-table-column label="大小" width="100"><template #default="{row}">{{size(row.bytes)}}</template></el-table-column>
      <el-table-column label="操作" width="125"><template #default="{row}"><el-button text :disabled="busy" @click="inspect(row.group.id,row.id)">查看元数据</el-button></template></el-table-column>
    </el-table>
    <template v-if="selected">
      <div class="history-heading"><span>文件完整性已核对 · {{size(selected.metadata.log_bytes)}}</span><el-button @click="download">导出已查看元数据</el-button></div>
      <p class="history-hint">仅展示最近 4 MiB / 5000 条数值元数据；规则中断标记不等于已确认的 HTTP 封禁。{{selected.metadata.partial?'当前展示不完整。':''}}</p>
      <el-alert v-if="selected.metadata.rejected_lines" :title="`有 ${selected.metadata.rejected_lines} 行不能解析，未计入规则记录`" type="warning" :closable="false"/>
      <el-table :data="selected.metadata.events" max-height="280" empty-text="此快照没有可展示的规则元数据">
        <el-table-column label="时间" min-width="175"><template #default="{row}">{{formatPanelDateTime(row.time)}}</template></el-table-column>
        <el-table-column prop="site_id" label="网站标识" min-width="210" show-overflow-tooltip/>
        <el-table-column prop="rule_id" label="规则号" width="110"/>
        <el-table-column prop="phase" label="阶段" width="80"/>
        <el-table-column prop="severity" label="级别值" width="80"/>
        <el-table-column label="规则中断标记" width="130"><template #default="{row}">{{row.disruptive_mark?'1':'0'}}</template></el-table-column>
      </el-table>
    </template>
  </section>
</template>

<style scoped>
.recovered-history{margin:18px 0;padding-top:16px;border-top:1px solid var(--el-border-color-lighter)}
.history-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:10px 0}.history-heading h3{margin:0;font-size:16px}
.history-hint,small{color:var(--el-text-color-secondary);font-size:12px;line-height:1.6}small{display:block}.history-hint{margin:8px 0 12px}
@media(max-width:600px){.history-heading{align-items:flex-start}.history-hint{font-size:12px}}
</style>
