<script setup lang="ts">
import {computed,ref,watch,onUnmounted} from 'vue';
import {csvRecords} from './csvRecords';
import {formatPanelDateTime} from './panelTime';
import {kernelFilteredEvents,type KernelFilter,kernelPage,kernelEventLabel,kernelMoves,kernelTimeRange,type KernelBatch,type KernelPage} from './fileMonitorKernel';
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;sites:{id:string;name:string;domain:string}[];active:boolean;enabled:boolean;installed:boolean;snapshots?:boolean}>();
const fromTime=ref(''),toTime=ref('');
const site=ref(''),search=ref(''),page=ref<KernelPage>(),selected=ref<KernelBatch>(),pending=ref(false),error=ref(''),checkedAt=ref('');
const kind=ref<KernelFilter>(""), directories=ref(false);
const filtering=computed(()=>!!kind.value || directories.value);
const filtered=(batch:KernelBatch)=>kernelFilteredEvents(batch,kind.value,directories.value);
const displayed=computed(()=>(page.value?.batches ?? []).filter(batch=>!filtering.value || filtered(batch).length));
watch([kind,directories],()=>{selected.value=undefined;});
const followingLatest=ref(true);
let generation=0;const limit=20;let applied={site:'',search:'',from_time:'',to_time:''};const offsets=ref([0]);
function reset(){kind.value="";directories.value=false;generation++;page.value=undefined;selected.value=undefined;pending.value=false;error.value='';checkedAt.value='';offsets.value=[0];followingLatest.value=true;}
async function load(offset=0,direction:'refresh'|'next'|'previous'='refresh'){
 if(!props.active||!props.enabled||pending.value)return;
 const epoch=++generation;const filters={...applied};pending.value=true;error.value='';
 const snapshot=props.snapshots?(followingLatest.value?'new':page.value?.snapshot):undefined;
 try{
  const query=new URLSearchParams({limit:String(limit),offset:String(offset)});if(filters.site)query.set('site_id',filters.site);if(filters.search)query.set('search',filters.search);if(filters.from_time)query.set('from_time',filters.from_time);if(filters.to_time)query.set('to_time',filters.to_time);if(snapshot)query.set('snapshot',snapshot);
  const value=await props.api('/app-modules/file-monitor/events?'+query);
  if(epoch!==generation||!props.active||!props.enabled)return;
  const checked=kernelPage(value,offset,limit,filters.site,snapshot);if(!checked)throw Error('实时事件的分页或网站身份无法核对，未显示未验证记录。');page.value=checked;checkedAt.value=new Date().toISOString();
  if(direction==='next')offsets.value.push(offset);else if(direction==='previous')offsets.value.pop();else if(offset===0)offsets.value=[0];
 }catch(cause){if(epoch===generation&&props.active)error.value=(cause instanceof Error?cause.message:'事件读取失败。')+(page.value?' 下方保留的是上次成功读取的记录。':'');}
 finally{if(epoch===generation)pending.value=false;}
}
function query(){if(pending.value)return;try{const times=kernelTimeRange(fromTime.value,toTime.value);applied={site:site.value,search:search.value.trim(),...times};reset();void load(0);}catch(cause){error.value=(cause instanceof Error?cause.message:'时间范围无效。')+(page.value?' 下方保留的是上次查询结果。':'');}}
function previous(){if(offsets.value.length>1)void load(offsets.value[offsets.value.length-2],'previous');}
function next(){
 if(pending.value||!page.value?.has_more)return;
 if(props.snapshots)followingLatest.value=false;
 void load(page.value.next_offset,'next');
}
function showLatest(){if(!pending.value){reset();void load(0);}}
const canExportPage = computed(() => props.active && props.enabled && !pending.value && !error.value && !!displayed.value.length);
function downloadPage() {
  const snapshot = page.value;
  if (!snapshot || !canExportPage.value) return;
  const rows = displayed.value.flatMap(batch => {
    const information = [
      batch.observed_at, batch.site_id, batch.id, String(batch.policy_revision),
      String(batch.total), String(batch.events.length),
      batch.limited ? '是' : '否', batch.kernel_overflow ? '是' : '否',
      batch.directory_reconcile ? '是' : '否',
    ];
    if (!batch.events.length) return [[...information, '', '', '', '']];
    return filtered(batch).map(event => [
      ...information, kernelEventLabel(event.kind), event.path,
      event.directory ? '目录' : '文件或目录项', event.cookie?.toString() ?? '',
    ]);
  });
  const csv = csvRecords([
    '观察时间（UTC）', '网站 ID', '批次 ID', '策略修订', '本批次事件总数', '保留事件数',
    '本批次不完整', '内核溢出', '新目录需补查', '事件', '相对路径', '对象类型', '移动关联号',
  ], rows);
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `file-events-page-${offsets.value.length}.csv`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function siteName(id:string){const found=props.sites.find(v=>v.id===id);return found?`${found.name} · ${found.domain}`:id;}
function download(){if(!selected.value)return;const value={source:'linux-inotify',batch:selected.value,scope:'只包含文件事件元数据，不包含文件内容或内容摘要。'};const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)+'\n'],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='file-events-'+selected.value.id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
watch(()=>[props.active,props.enabled,props.snapshots],()=>{reset();if(props.active&&props.enabled)void load(0);},{immediate:true});
const timer=setInterval(()=>{if(props.active&&props.enabled&&!pending.value&&page.value?.offset===0&&followingLatest.value&&document.visibilityState==='visible')void load(0);},5000);
onUnmounted(()=>{clearInterval(timer);reset();});
</script>
<template>
 <section aria-label="实时文件事件记录" class="kernel-events">
  <p>记录新增、删除、写入、属性变化和移动事件。这里只读事件记录，不读取或修改对应文件。</p>
  <p v-if="!enabled">应用安装状态待核对，未读取原事件记录。</p>
  <template v-else>
   <p v-if="!installed" role="status">文件监控尚未安装或已卸载。这里可只读查询保留事件；未启动新的监控。</p>
   <div class="filters"><label>网站<select v-model="site" aria-label="实时文件事件网站"><option value="">所有网站</option><option v-for="s in sites" :key="s.id" :value="s.id">{{s.name}} · {{s.domain}}</option></select></label><label>关键词<input v-model="search" maxlength="128" aria-label="实时文件事件关键词" placeholder="相对路径或移动关联号" @keyup.enter="query" /></label><label>开始时间<input v-model="fromTime" type="datetime-local" step="1" aria-label="实时文件事件开始时间" /></label><label>结束时间<input v-model="toTime" type="datetime-local" step="1" aria-label="实时文件事件结束时间" /></label><el-button :disabled="pending" @click="query">查询事件</el-button><el-button :disabled="pending" @click="load(page?.offset??0)">刷新事件</el-button></div>
   <p v-if="pending" role="status">正在读取实时文件事件…</p><p v-if="error" role="alert">{{error}}</p>
   <p class="muted">筛选时间按浏览器本地时区输入。</p>
   <p v-if="checkedAt" class="muted" role="status">
    最近成功读取：{{formatPanelDateTime(checkedAt)}}。
    {{snapshots && !followingLatest ? '正在浏览同一次查询的事件。' : '第一页每 5 秒读取最新事件。'}}
   </p>
   <el-button v-if="snapshots && !followingLatest" :disabled="pending" @click="showLatest">查看最新事件</el-button>
   <template v-if="page">
    <div v-if="page.batches.length" class="filters">
     <label>本页事件
      <select v-model="kind" aria-label="筛选本页事件类型">
       <option value="">全部事件</option><option value="created">新增</option><option value="deleted">删除</option>
       <option value="modified">写入完成</option><option value="permission">属性变化</option><option value="move">移动（移出与移入）</option>
      </select>
     </label>
     <el-checkbox v-model="directories">仅目录</el-checkbox>
     <span role="status">{{ displayed.length }} / {{ page.batches.length }} 批次</span>
     <span v-if="filtering && page.batches.some(batch=>batch.limited)" role="alert">本页含不完整批次，仅筛选已保留的事件。</span>
    </div>
    <p v-if="!page.available" role="status">尚未保存实时事件。请先为网站启用实时监控；原有基线核查历史仍保留。</p>
    <p v-else-if="!page.total">当前筛选条件下没有实时事件批次。</p>
    <p v-else-if="!displayed.length">本页暂无匹配事件</p>
    <div v-else class="scroll" role="region" aria-label="实时文件事件批次" tabindex="0"><table><thead><tr><th>观察时间</th><th>网站</th><th>{{filtering?"匹配 / 总数":"事件数"}}</th><th>记录情况</th><th>明细</th></tr></thead><tbody><tr v-for="batch in displayed" :key="batch.id"><td>{{formatPanelDateTime(batch.observed_at)}}</td><td>{{siteName(batch.site_id)}}</td><td>{{filtering?filtered(batch).length+" / ":""}}{{batch.total}}</td><td>{{batch.limited?'记录不完整':'本批次已记录'}}<span v-if="batch.directory_reconcile"> · 新目录需补查</span></td><td><el-button :aria-label="'查看实时事件批次 '+batch.id" @click="selected=batch">查看事件</el-button></td></tr></tbody></table></div>
    <div class="pager"><el-button :disabled="pending||offsets.length<2" @click="previous">上一页</el-button><el-button :disabled="pending||!page.has_more" @click="next">下一页</el-button><span>{{page.total}} 个批次 · 第 {{offsets.length}} 页</span><el-button v-if="page.batches.length" :disabled="!canExportPage" @click="downloadPage">{{ filtering ? '导出本页匹配事件 CSV' : '导出当前页 CSV' }}</el-button></div>
   </template>
   <section v-if="selected" aria-label="所选实时文件事件">
    <h4>{{formatPanelDateTime(selected.observed_at)}} · {{siteName(selected.site_id)}}</h4>
    <p v-if="selected.limited" role="alert">本批次记录不完整：{{selected.kernel_overflow?'发生内核事件溢出。':'部分事件超过容量或名称校验限制。'}}请结合基线核查查看当前状态。</p>
    <p v-if="selected.directory_reconcile">本批次涉及新目录；监听建立前的目录内容由基线补查补足。</p>
    <p v-for="move in kernelMoves({...selected,events:filtered(selected)})" :key="move.cookie">移动：{{move.from}} → {{move.to}} · 关联号 {{move.cookie}}</p>
    <div class="scroll" role="region" aria-label="实时文件事件明细" tabindex="0"><table><thead><tr><th>事件</th><th>相对路径</th><th>类型</th><th>移动关联号</th></tr></thead><tbody><tr v-for="(row,index) in filtered(selected)" :key="index"><td>{{kernelEventLabel(row.kind)}}</td><td>{{row.path}}</td><td>{{row.directory?'目录':'文件或目录项'}}</td><td>{{row.cookie??'—'}}</td></tr></tbody></table></div>
    <el-button @click="download">下载整批原始事件</el-button>
   </section>
   <p class="muted">每批次最多保留 200 项、256 KiB 元数据；总容量 32 MiB、最多 8192 批、保留 365 天。时间为事件消费时间，内核可能合并重复事件。暂停或程序退出期间的瞬时操作无法补回，定时核查继续用于确认基线差异。</p>
  </template>
 </section>
</template>
<style scoped>
.kernel-events{min-width:0}.filters,.pager{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin:12px 0}.filters label{display:grid;gap:6px}.filters input,.filters select{max-width:100%;height:34px;border:1px solid var(--line,#dcdfe6);border-radius:4px;padding:0 8px;color:inherit;background:var(--card,#fff)}.filters select{width:260px}.scroll{overflow:auto;max-height:50vh;border:1px solid var(--line,#dcdfe6);border-radius:4px;margin:12px 0}table{border-collapse:collapse;white-space:nowrap;width:100%;font-size:13px}th,td{padding:10px;border-bottom:1px solid var(--line,#dcdfe6);text-align:left}th{position:sticky;top:0;background:var(--card,#fff)}.muted{font-size:12px;color:var(--muted,#737d8b)}
</style>
