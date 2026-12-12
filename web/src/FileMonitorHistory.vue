<script setup lang="ts">
import {computed,onUnmounted,ref,watch} from 'vue';
import {formatPanelDateTime} from './panelTime';
import {monitorHistoryRows,monitorHistoryReply,monitorChangeName,monitorPHPScanText,monitorTriggerName,type MonitorHistoryEvent,type MonitorHistoryReply} from './fileMonitorHistory';
const props=defineProps<{history:Record<string,unknown>;api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;sites:{id:string;name:string;domain:string}[];active:boolean;canRestore?:boolean}>();
const emit=defineEmits<{restore:[siteID:string,path:string]}>();
const rows=computed(()=>monitorHistoryRows(props.history));
const selected=ref<MonitorHistoryEvent>(),detail=ref<MonitorHistoryReply>(),pending=ref(false),error=ref('');let generation=0;
const showPHPScan=computed(()=>detail.value?.detail?.rows.some(row=>row.php_scan!==undefined));
function reset(){generation++;selected.value=undefined;detail.value=undefined;pending.value=false;error.value='';}
watch(()=>[props.history,props.active],reset);onUnmounted(reset);
function siteName(id?:string){const site=props.sites.find(v=>v.id===id);return site?`${site.name} · ${site.domain}`:id||'多网站或全局操作';}
async function open(row:MonitorHistoryEvent){
 if(!props.active||pending.value)return;
 const current=++generation;selected.value=row;detail.value=undefined;error.value='';pending.value=true;
 try{
  const value=await props.api('/app-modules/file-monitor/history/'+row.id);
  if(current!==generation||!props.active)return;
  const checked=monitorHistoryReply(value,row);if(!checked)throw Error('历史明细与所选核查记录不一致，未显示旧数据。');detail.value=checked;
 }catch(cause){if(current===generation&&props.active)error.value=cause instanceof Error?cause.message:'历史明细读取失败。';}
 finally{if(current===generation)pending.value=false;}
}
function download(){if(!detail.value||detail.value.state!=='available')return;const url=URL.createObjectURL(new Blob([JSON.stringify(detail.value,null,2)+'\n'],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='file-monitor-'+detail.value.event.id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
</script>
<template>
 <section aria-label="文件监控执行历史" class="monitor-history">
  <p>记录相对已签名基线的核查结果。实时文件事件触发核查，多个短时间事件可能合并。</p>
  <p v-if="rows===undefined" role="alert">历史列表格式无法核对，请重新查询；未将异常显示为没有变更。</p>
  <p v-else-if="!rows.length">当前筛选条件下没有执行记录。</p>
  <div v-else class="scroll" role="region" aria-label="文件监控历史列表" tabindex="0"><table><thead><tr><th>时间</th><th>网站</th><th>触发方式</th><th>操作</th><th>结果</th><th>基线差异</th><th>明细</th></tr></thead><tbody>
   <tr v-for="row in rows" :key="row.id"><td>{{formatPanelDateTime(row.time)}}</td><td>{{siteName(row.site_id)}}</td><td>{{monitorTriggerName(row.trigger)}}</td><td>{{({check:'文件核查',baseline:'建立基线',pause:'暂停监控',resume:'恢复监控',policies:'读取策略'} as Record<string,string>)[row.action]||row.action}}</td><td :title="row.error">{{({succeeded:'成功',failed:'失败',conflicts:'存在冲突'} as Record<string,string>)[row.outcome]}}</td><td>{{row.action==='check'&&row.outcome==='succeeded'?(row.changes_count??0)+' 项':'—'}}</td><td><el-button v-if="row.action==='check'&&row.outcome==='succeeded'" size="small" :disabled="pending" :aria-label="'查看 '+row.id+' 的文件变更'" @click="open(row)">查看核查明细</el-button><span v-else>执行摘要</span></td></tr>
  </tbody></table></div>
  <section v-if="selected" aria-label="所选文件核查明细">
   <h4>{{formatPanelDateTime(selected.time)}} · {{monitorTriggerName(selected.trigger)}}</h4>
   <p v-if="pending" role="status">正在核对原历史记录…</p><p v-if="error" role="alert">{{error}}</p>
   <p v-if="detail?.state==='legacy'" role="status">这条记录只保留了执行摘要，没有逐文件明细。更新后的新核查会保存明细；原记录未被重写。</p>
   <p v-if="detail?.state==='expired'" role="status">这条记录的逐文件明细已超过保留容量，原执行摘要仍保留。</p>
   <template v-if="detail?.state==='available'&&detail.detail">
    <p>本次核查发现 {{detail.detail.total}} 项基线差异，展示 {{detail.detail.rows.length}} 项。<span v-if="detail.detail.limited">本次明细超过容量，列表不完整。</span></p>
    <p v-if="!detail.detail.total">本次核查未发现基线差异。</p>
    <div v-if="detail.detail.rows.length" class="scroll" role="region" aria-label="历史文件变更明细" tabindex="0"><table><thead><tr><th>网站</th><th>相对路径</th><th>变化类型</th><th>基线 SHA-256</th><th>核查 SHA-256</th><th v-if="showPHPScan">PHP 规则命中</th><th v-if="canRestore">备份</th></tr></thead><tbody><tr v-for="row in detail.detail.rows" :key="row.site_id+'/'+row.path"><td>{{siteName(row.site_id)}}</td><td>{{row.path}}</td><td>{{monitorChangeName(row.kind)}}</td><td><code>{{row.before||'—'}}</code></td><td><code>{{row.after||'—'}}</code></td><td v-if="showPHPScan">{{monitorPHPScanText(row.php_scan)}}</td><td v-if="canRestore"><el-button v-if="row.before" link @click="emit('restore',row.site_id,row.path)">核对当前备份</el-button><span v-else>—</span></td></tr></tbody></table></div>
    <el-button @click="download">下载这次核查明细</el-button>
   </template>
  </section>
  <p class="muted">每次最多保留 200 项、256 KiB 明细；明细总容量为 32 MiB、最多 8192 次。较早明细达到上限后淘汰，执行摘要按原保留策略保存。</p>
 </section>
</template>
<style scoped>
.monitor-history{min-width:0}.scroll{overflow:auto;max-height:55vh;margin:12px 0;border:1px solid var(--line,#e4e7ed);border-radius:4px}table{border-collapse:collapse;width:100%;white-space:nowrap}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line,#e4e7ed);font-size:13px}th{position:sticky;top:0;background:var(--card,#fff);z-index:1}code{font-size:11px}.muted{color:var(--muted,#737d8b);font-size:12px}h4{margin-bottom:8px}
</style>
