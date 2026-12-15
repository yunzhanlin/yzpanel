<script setup lang="ts">
import {computed,onMounted,onBeforeUnmount,ref} from 'vue'
import {formatPanelDateTime} from './panelTime'
import {hostBytes} from './hostDisk'
interface Traffic {site:string;requests:number;errors:number;server_errors:number;bytes:number;partial:boolean;available:boolean;last:string}
interface Report {state:string;running:string;sample:string;metrics:Record<string,number>;modules:string[];sites:number;traffic:Traffic[]}
const props=defineProps<{api:<T>(path:string)=>Promise<T>}>()
const report=ref<Report>(),cpu=ref<number>(),loading=ref(false),error=ref(''),auto=ref(false),term=ref(''),onlyErrors=ref(false)
const sites=computed(()=>report.value?.traffic.filter(s=>s.site.includes(term.value.trim().toLowerCase())&&(!onlyErrors.value||s.errors+s.server_errors>0))??[])
const modules=computed(()=>report.value?.modules.filter(name=>name.includes(term.value.trim().toLowerCase()))??[])
const duration=computed(()=>{
 const seconds=report.value?.metrics.uptime
 if(seconds===undefined)return '—'
 return Math.floor(seconds/86400)+' 天 '+Math.floor(seconds/3600)%24+' 时 '+Math.floor(seconds/60)%60+' 分'
})
let alive=true,timer:ReturnType<typeof setInterval>
async function refresh(){
 if(loading.value)return
 loading.value=true
 try{
  const next=await props.api<Report>('/runtimes/apache/monitor')
  if(!alive)return
  if(!next?.metrics||!Array.isArray(next.modules)||!Array.isArray(next.traffic)||!Number.isFinite(Date.parse(next.sample)))throw Error('Apache 采样不完整')
  const old=report.value
  cpu.value=undefined
  if(old&&old.metrics.MainPID&&old.metrics.MainPID===next.metrics.MainPID&&old.metrics.ActiveEnterTimestampMonotonic===next.metrics.ActiveEnterTimestampMonotonic){
    const ms=Date.parse(next.sample)-Date.parse(old.sample)
    const ns=next.metrics.CPUUsageNSec-old.metrics.CPUUsageNSec
    if(ms>0&&ns>=0)cpu.value=ns/ms/10000
  }
  report.value=next
  error.value=''
 }catch(e){if(alive){error.value=(e as Error).message;report.value=undefined}}
 finally{loading.value=false}
}
onMounted(()=>{void refresh();timer=setInterval(()=>{if(auto.value&&!document.hidden)void refresh()},5000)})
onBeforeUnmount(()=>{alive=false;clearInterval(timer)})
</script>
<template>
 <section aria-label="Apache 负载状态">
  <div class="controls"><el-checkbox v-model="auto">每 5 秒刷新</el-checkbox><el-button :loading="loading" @click="refresh">刷新负载</el-button><small v-if="report">{{formatPanelDateTime(report.sample)}}</small></div>
  <el-alert v-if="error" type="error" :closable="false" :title="error"/>
  <template v-if="report">
   <dl>
    <div><dt>主进程 PID</dt><dd>{{report.metrics.MainPID??'—'}}</dd></div>
    <div><dt>运行时长</dt><dd>{{duration}}</dd></div>
    <div><dt>内存占用</dt><dd>{{report.metrics.MemoryCurrent===undefined?'—':hostBytes(String(report.metrics.MemoryCurrent))}}</dd></div>
    <div><dt>CPU 使用率</dt><dd>{{cpu===undefined?'—':cpu.toFixed(1)+'%'}}</dd></div>
    <div><dt>服务任务数</dt><dd>{{report.metrics.TasksCurrent??'—'}}</dd></div>
    <div><dt>已建立连接</dt><dd>{{report.metrics.connections??'—'}}</dd></div>
    <div><dt>受管站点</dt><dd>{{report.sites}}</dd></div>
    <div><dt>配置模块</dt><dd>{{report.modules.length}}</dd></div>
   </dl>
   <p>回环监听 127.0.0.1:19080。CPU 使用率按两次采样计算，单核满载为 100%。</p>
   <div class="controls"><el-input v-model="term" clearable placeholder="搜索域名或模块" aria-label="搜索域名或模块"/><el-checkbox v-model="onlyErrors">仅有错误的站点</el-checkbox></div>
   <h4>访问统计 · 最近 5 分钟</h4>
   <el-table :data="sites" max-height="285" empty-text="暂无匹配站点">
    <el-table-column label="站点" min-width="165"><template #default="{row}">{{row.site}}<small v-if="!row.available"> · 日志不可读</small><small v-else-if="row.partial"> · 部分记录</small></template></el-table-column>
    <el-table-column v-for="col in [['requests','请求'],['errors','4xx'],['server_errors','5xx']]" :key="col[0]" :label="col[1]" :prop="col[0]" sortable width="88"><template #default="{row}">{{row.available?row[col[0]]:'—'}}</template></el-table-column>
    <el-table-column label="响应体" min-width="108"><template #default="{row}">{{row.available?hostBytes(String(row.bytes)):'—'}}</template></el-table-column>
    <el-table-column label="最近访问" min-width="160"><template #default="{row}">{{row.last?formatPanelDateTime(row.last):'—'}}</template></el-table-column>
   </el-table>
   <p>按域名顺序读取前 32 个站点，每个访问日志末尾最多 256 KiB。部分记录仅统计成功解析的样本。</p>
   <h4>配置模块 · {{modules.length}}</h4>
   <div class="controls"><el-tag v-for="name in modules" :key="name" type="info">{{name}}</el-tag><small v-if="!modules.length">暂无匹配模块</small></div>
  </template>
 </section>
</template>
<style scoped>
.controls{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
.controls .el-input{width:min(250px,100%)}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:14px;padding:14px 0;border-block:1px solid var(--el-border-color-light)}
dt,small,p{font-size:13px;color:var(--el-text-color-secondary)}
dd{margin:4px 0 0;font-size:16px;font-weight:600;font-variant-numeric:tabular-nums}
h4{margin:14px 0 8px}
</style>
