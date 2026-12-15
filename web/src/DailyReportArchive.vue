<script setup lang="ts">
import {computed,onBeforeUnmount,ref,watch} from 'vue';
import DailyReportSummary from './DailyReportSummary.vue';
import {dailyRisk,dailyArchivePage,dailyArchiveDetail,dailyArchiveRangeProblem,type DailyArchivePage,type DailyArchiveRow,type DailyArchiveRange} from './dailyReportView';
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown,key?:string,signal?:AbortSignal)=>Promise<T>;active:boolean;enabled:boolean;dateRangeSupported?:boolean}>();
const limit=ref(20),page=ref<DailyArchivePage>(),pending=ref(''),error=ref('');
const assessments = ref<Record<string, ReturnType<typeof dailyRisk>>>({});
const progress = ref("");
const selected=ref<DailyArchiveRow>(),detail=ref<Record<string,unknown>>();
const emptyRange = ():DailyArchiveRange => ({from_day:'',to_day:''});
const dates=ref(emptyRange()), applied=ref(emptyRange());
const dateProblem=computed(()=>dailyArchiveRangeProblem(dates.value));
const dateLabel=computed(()=>{
 const {from_day,to_day}=applied.value;
 if(from_day && to_day)return from_day===to_day?from_day:`${from_day} 至 ${to_day}`;
 if(from_day)return `${from_day} 起`;
 if(to_day)return `截至 ${to_day}`;
 return '';
});
let controller:AbortController|undefined;
function reset(){
 controller?.abort();assessments.value={};progress.value='';
 controller=undefined;
 page.value=undefined;selected.value=undefined;detail.value=undefined;pending.value='';error.value='';
 dates.value=emptyRange();applied.value=emptyRange();
}
async function read<T>(action:'archive'|'report-detail',body:Record<string,unknown>,verify:(value:unknown)=>T|undefined,apply:(value:T)=>void){
 if(!props.active||!props.enabled||pending.value)return;
 const active=new AbortController();controller=active;pending.value=action;error.value='';
 try{
  const value=await props.api('/app-modules/daily-report/'+action,'POST',body,undefined,active.signal);
  if(controller!==active||active.signal.aborted||!props.active||!props.enabled)return;
  const checked=verify(value);
  if(checked===undefined)throw Error('服务器返回的日报身份或分页与本次选择不一致。');
  apply(checked);
 }catch(cause){
  if(controller===active&&!active.signal.aborted)error.value=cause instanceof Error?cause.message:'日报读取失败。';
 }finally{if(controller===active){controller=undefined;pending.value='';}}
}
function load(offset=0){
 if(pending.value||offset<0||offset>100000)return;
 const size=limit.value, range={...applied.value};
 const filter=range.from_day||range.to_day?range:{};
 assessments.value={};page.value=undefined;selected.value=undefined;detail.value=undefined;
 void read('archive',{offset,limit:size,...filter},v=>dailyArchivePage(v,offset,size,range),v=>{page.value=v;});
}
function filterDates(clear=false){
 if(pending.value||!props.dateRangeSupported||!clear&&dateProblem.value)return;
 if(clear)dates.value=emptyRange();
 applied.value={...dates.value};
 load();
}
function open(row:DailyArchiveRow){
 if(pending.value||!row.record_size_valid||!page.value?.reports.includes(row))return;
 selected.value=row;detail.value=undefined;delete assessments.value[row.day];
 void read('report-detail',{resource_id:row.day},v=>dailyArchiveDetail(v,row),v=>{detail.value=v;assessments.value[row.day]=dailyRisk(v);});
}
async function assessPage() {
 if (!page.value || pending.value || !props.active || !props.enabled) return;
 const current = page.value;
 const active = new AbortController();
 controller = active;
 pending.value = "assessment";
 assessments.value = {};
 selected.value = detail.value = undefined;
 error.value = "";
 try {
  let failed = 0;
  for (const [index, row] of current.reports.entries()) {
   progress.value = "核对日报 " + (index + 1) + " / " + current.reports.length;
   if (!row.record_size_valid) { failed++; continue; }
   try {
    const value = await props.api("/app-modules/daily-report/report-detail", "POST", {resource_id:row.day}, undefined, active.signal);
    if (controller !== active || current !== page.value || active.signal.aborted) return;
    const report = dailyArchiveDetail(value, row);
    if (report) assessments.value[row.day] = dailyRisk(report);
    else failed++;
   } catch {
    if (controller !== active || active.signal.aborted) return;
    failed++;
   }
  }
  if (failed) error.value = failed + " 份日报无法核对，未计算评分";
 } finally {
  if (controller === active) {controller=undefined;pending.value="";progress.value="";}
 }
}
function download(){
 if(!selected.value||!detail.value||pending.value||!props.active||!props.enabled)return;
 const url=URL.createObjectURL(new Blob([JSON.stringify(detail.value,null,2)+'\n'],{type:'application/json;charset=utf-8'}));
 const a=document.createElement('a');a.href=url;a.download='daily-report-'+selected.value.day+'.json';a.click();
 window.setTimeout(()=>URL.revokeObjectURL(url),1000);
}
watch(()=>[props.active,props.enabled,props.dateRangeSupported],()=>{
 reset();
 if(props.active&&props.enabled)load(0);
},{flush:'sync',immediate:true});
onBeforeUnmount(reset);
</script>
<template>
 <section aria-label="已保存的日报目录" class="archive">

  <p v-if="!enabled" role="status">应用的安装状态尚未核对，暂不能读取历史日报。</p>
  <template v-else>
   <form v-if="dateRangeSupported" class="controls" @submit.prevent="filterDates()">
    <label>开始日期 <input v-model="dates.from_day" type="date" :max="dates.to_day || undefined" :disabled="!!pending" /></label>
    <label>结束日期 <input v-model="dates.to_day" type="date" :min="dates.from_day || undefined" :disabled="!!pending" /></label>
    <el-button type="primary" native-type="submit" :disabled="!!pending || !!dateProblem">筛选日报</el-button>
    <el-button :disabled="!!pending || !dates.from_day && !dates.to_day && !dateLabel" @click="filterDates(true)">清除日期</el-button>
   </form>
   <p v-if="dateProblem" role="alert">{{dateProblem}}</p>
   <p v-if="dateLabel">日期范围 {{dateLabel}}</p>
   <div class="controls">
    <label>每页条数 <select v-model.number="limit" :disabled="!!pending" @change="load(0)"><option :value="10">10</option><option :value="20">20</option><option :value="50">50</option></select></label>
    <el-button :disabled="!!pending || !page?.reports.length" @click="assessPage">核对本页风险</el-button>
    <el-button v-if="pending==='assessment'" @click="controller?.abort()">停止核对</el-button>
    <el-button :disabled="!!pending" @click="load(page?.offset??0)">刷新历史日报</el-button>
    <el-button :disabled="!page?.offset||!!pending" @click="load(Math.max(0,(page?.offset??0)-limit))">上一页</el-button>
    <el-button :disabled="!page||!!pending||page.offset+limit>=page.total||page.offset+limit>100000" @click="load((page?.offset??0)+limit)">下一页</el-button>
   </div>
   <p v-if="pending" role="status">{{pending==='assessment'?progress:pending==='archive'?'正在读取已保存目录…':'正在核对所选日报正文…'}}</p>
   <p v-if="error" role="alert">{{error}}</p>
   <template v-if="page">
    <p role="status">{{page.total ? `共有 ${page.total} 份日报；当前列出 ${page.reports.length} 份。` : '还没有已保存的日报。'}}</p>
    <details v-if="page.reports.length">
     <summary>风险评分说明</summary>
     <p>按保存时的网站任务失败、运行时任务失败、14 天内到期证书、CPU、内存、磁盘及软件状态共 7 类核对。资源使用率达到 90% 计为异常，同类只计一次。分数为异常类别占比乘以 100，四舍五入。缺少采样时不评分。</p>
    </details>
    <ul v-if="page.reports.length" class="days">
     <li v-for="row in page.reports" :key="row.day">
      <div><strong>{{row.day}}</strong><p>{{row.created_at}} · {{row.bytes}} B</p></div>
      <div v-if="assessments[row.day]" class="risk">
       <strong>风险评分 {{ assessments[row.day].score ?? '—' }}</strong> · {{ assessments[row.day].status }}
       <details v-if="assessments[row.day].findings.length">
        <summary>异常与到期提醒（{{ assessments[row.day].findings.length }} 项）</summary>
        <p v-for="(item,index) in assessments[row.day].findings" :key="index">{{item}}</p>
       </details>
      </div>
      <span v-else>未核对</span>
      <el-button :disabled="!!pending||!row.record_size_valid" :aria-label="'打开 '+row.day+' 的日报'" @click="open(row)">{{row.record_size_valid?'打开日报':'大小异常'}}</el-button>
     </li>
    </ul>
   </template>
   <section v-if="selected && detail" aria-label="已核验的日报正文">
    <h4>{{selected.day}} 日报</h4>
    <DailyReportSummary :report="detail" />
    <el-button @click="download">下载这份日报 JSON</el-button>
   </section>
  </template>
 </section>
</template>
<style scoped>
.archive{display:grid;gap:12px;overflow-wrap:anywhere}
.archive p{margin:0}
.controls,.days li{display:flex;align-items:center;justify-content:flex-start;flex-wrap:wrap;gap:8px}
.controls label{display:flex;align-items:center;gap:6px}
.controls input{min-height:32px;padding:0 8px;border:1px solid var(--panel-border,#dce5ed);border-radius:6px;background:var(--el-fill-color-blank);color:var(--el-text-color-primary);font:inherit}
.controls :deep(.el-button+.el-button){margin-left:0}
.days{list-style:none;padding:0;margin:0}
.days li{justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--panel-border,#dce5ed)}
.risk{font-variant-numeric:tabular-nums;max-width:100%}
.archive summary{cursor:pointer}
.days p{font-size:12px;color:var(--panel-muted,#61738d)}
[aria-label="已核验的日报正文"]{border-top:1px solid var(--panel-border,#dce5ed);padding-top:14px}
[aria-label="已核验的日报正文"]>.el-button{margin-top:12px}
</style>
