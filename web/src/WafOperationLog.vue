<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from "vue";
import { formatPanelDateTime } from "./panelTime";

type Entry = { id:string; kind:string; state:string; error:string; created_at:string };
const props=defineProps<{api:<T>(path:string)=>Promise<T>; endpoint:string}>();
const states:Record<string,string>={succeeded:"成功",failed:"失败",running:"运行中",queued:"排队中",needs_attention:"待核对",cancelled:"已取消"};
const actions:Record<string,string>={software_install:"安装",software_configure:"配置",software_update:"更新",software_uninstall:"卸载",waf_engine_build:"构建引擎"};
const state=ref(""),kind=ref(""),range=ref<[Date,Date]|null>(null);
const rows=ref<Entry[]>([]),offset=ref(0),limit=ref(20),more=ref(false);
const loading=ref(false),error=ref("");
let sequence=0;
async function read(start=0) {
  const ticket=++sequence;
  const query=new URLSearchParams({limit:String(limit.value),offset:String(start)});
  if(state.value)query.set("state",state.value);
  if(kind.value)query.set("kind",kind.value);
  if(range.value){
    query.set("from",range.value[0].toISOString());
    query.set("to",range.value[1].toISOString());
  }
  loading.value=true;
  error.value="";
  try{
    const result=await props.api<{entries:Entry[];has_more:boolean;offset:number;limit:number}>(props.endpoint+"?"+query);
    if(ticket!==sequence)return;
    if(!Array.isArray(result.entries)||result.offset!==start||result.limit!==limit.value||result.entries.length>limit.value||typeof result.has_more!=="boolean")throw Error("操作记录分页结果异常");
    rows.value=result.entries;
    more.value=result.has_more;
    offset.value=start;
  }catch(e){
    if(ticket!==sequence)return;
    rows.value=[];more.value=false;offset.value=0;
    error.value=e instanceof Error?e.message:"读取操作记录失败";
  }finally{if(ticket===sequence)loading.value=false;}
}
watch([state,kind,range,limit,()=>props.endpoint],()=>void read(),{immediate:true});
onBeforeUnmount(()=>{sequence++});
</script>
<template>
  <section aria-label="防火墙操作记录">
    <div class="operation-tools">
      <el-select v-model="kind" clearable placeholder="全部操作" aria-label="操作类型">
        <el-option v-for="(label,key) in actions" :key="key" :label="label" :value="key"/>
      </el-select>
      <el-select v-model="state" clearable placeholder="全部状态" aria-label="任务状态">
        <el-option v-for="(label,key) in states" :key="key" :label="label" :value="key"/>
      </el-select>
      <el-date-picker v-model="range" type="datetimerange" start-placeholder="开始时间" end-placeholder="结束时间" range-separator="至" :editable="false"/>
      <el-button :disabled="loading" @click="read()">刷新记录</el-button>
    </div>
    <el-alert v-if="error" type="error" :title="error" :closable="false"/>
    <el-table v-loading="loading" :data="rows" max-height="420" empty-text="暂无记录">
      <el-table-column label="操作时间" width="174"><template #default="{row}">{{formatPanelDateTime(row.created_at)}}</template></el-table-column>
      <el-table-column label="操作" width="106"><template #default="{row}">{{actions[row.kind] || row.kind}}</template></el-table-column>
      <el-table-column label="状态" width="100"><template #default="{row}">{{states[row.state] || row.state}}</template></el-table-column>
      <el-table-column prop="error" label="错误 / 结果" min-width="215" show-overflow-tooltip/>
      <el-table-column prop="id" label="任务标识" min-width="200" show-overflow-tooltip/>
    </el-table>
    <div class="operation-tools">
      <el-select v-model="limit" aria-label="每页记录数">
        <el-option v-for="size in [5,20,50,100]" :key="size" :value="size" :label="'每页 '+size+' 条'"/>
      </el-select>
      <span v-if="rows.length">第 {{offset+1}}–{{offset+rows.length}} 条</span>
      <el-button :disabled="loading || !offset" @click="read(Math.max(0,offset-limit))">上一页</el-button>
      <el-button :disabled="loading || !more" @click="read(offset+limit)">下一页</el-button>
    </div>
  </section>
</template>
<style scoped>
.operation-tools{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:12px 0;font-variant-numeric:tabular-nums}
.operation-tools .el-select{width:132px}
.operation-tools .el-button{margin:0}
.operation-tools :deep(.el-date-editor){max-width:100%;flex:0 1 385px}
</style>
