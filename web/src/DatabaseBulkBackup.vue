<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref,watch} from "vue";
import {ElMessage,ElMessageBox} from "element-plus";
import {panelBase} from "./panelBase";
import {randomId} from "./randomId";
import {backupBatchUnfinished,dispatchBackupBatch,newBackupBatch,parseBackupBatch,type BackupBatch,type BackupBatchTarget} from "./databaseBackupBatch";

const props=defineProps<{
  api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>;
  csrf:string;
  selection:BackupBatchTarget[];
  eligible:BackupBatchTarget[];
  instances?:readonly {id:string;name:string;release_id:string}[];
}>();
const emit=defineEmits<{prepared:[];submitted:[];job:[id:string]}>();
const batch=ref<BackupBatch>(),busy=ref(false),ready=ref(false),actor=ref(""),error=ref("");
const exportOpen=ref(false),exportJSON=ref(""),exportName=ref("");
const unfinished=computed(()=>!!batch.value && backupBatchUnfinished(batch.value));
const registered=computed(()=>batch.value?.items.filter(item=>item.state==='registered').length??0);
const instanceNames=computed(()=>new Map((props.instances??[]).map(instance=>[instance.id,`${instance.name} · ${instance.release_id}`])));
const instanceName=(id:string)=>instanceNames.value.get(id)??"当前列表未读取到此实例";
let disposed=false,loadSequence=0;
const storageKey=()=>`panel:${panelBase()}:mysql-backup-batch:v1:${actor.value}`;
function save(value:BackupBatch){
  if(value.actor!==actor.value)throw new Error("当前账号与原批次不一致，未继续提交");
  const raw=JSON.stringify(value);parseBackupBatch(raw,actor.value);sessionStorage.setItem(storageKey(),raw);
  if(sessionStorage.getItem(storageKey())!==raw)throw new Error("无法核对本页请求记录，已停止后续提交");
}
async function load(){
  const sequence=++loadSequence;ready.value=false;
  try{
    const me=await props.api<{username:string}>("/me");
    if(disposed || sequence!==loadSequence)return;
    if(typeof me.username!=="string" || !me.username || me.username.length>80)throw new Error("当前账号身份不可核对");
    actor.value=me.username;
    const raw=sessionStorage.getItem(storageKey());batch.value=raw?parseBackupBatch(raw,actor.value):undefined;
    ready.value=true;error.value="";
  }catch(e){if(!disposed && sequence===loadSequence)error.value=e instanceof Error?e.message:"无法读取本页备份请求记录";}
}
async function run(){
  if(!batch.value)return;
  const original=batch.value,sequence=loadSequence;
  const active=()=>!disposed && sequence===loadSequence && batch.value===original && actor.value===original.actor;
  error.value="";
  try{
    await dispatchBackupBatch(original,{save:value=>{if(!active())throw new Error("会话或原批次已变化，请重新核对原请求");save(value);},eligible:()=>props.eligible,request:(target,key)=>props.api(`/databases/items/${target.id}/backup`,"POST",{},key),active,changed:()=>{}});
    if(!active())return;
    if(original.items.every(item=>item.state==='registered')){ElMessage.success(`已登记 ${registered.value} 个原备份任务；完成情况请查看任务`);emit('submitted');}
    else error.value="本批已暂停。已登记项不会重复提交；请核对下列原请求后明确继续。";
  }catch(e){if(active())error.value=e instanceof Error?e.message:"无法保存本页记录，已停止后续提交";}
}
async function begin(){
  if(busy.value || !ready.value || unfinished.value)return;
  const targets=props.selection.map(target=>({...target}));if(!targets.length)return;
  const sequence=loadSequence;
  busy.value=true;
  try{
    await ElMessageBox.confirm(`为选中的 ${targets.length} 个数据库登记事务备份？一致性仅覆盖 InnoDB，期间请避免修改表结构；含 MyISAM 等非事务表时请单独选择实例读锁备份。${batch.value?'本页只保留最近一批；如需保留上批请求记录，请先导出。':''}`,"批量备份",{confirmButtonText:"开始备份",cancelButtonText:"取消"});
    if(disposed || sequence!==loadSequence || !ready.value)return;
    const me=await props.api<{username:string}>("/me");if(disposed || sequence!==loadSequence || !ready.value)return;if(me.username!==actor.value)throw new Error("登录账号已改变，请重新读取本页记录");
    const value=newBackupBatch(actor.value,targets,randomId);save(value);batch.value=value;emit('prepared');await run();
  }catch(e){if(e!=="cancel" && e!=="close" && !disposed)error.value=e instanceof Error?e.message:"批量备份没有开始";}
  finally{busy.value=false;}
}
async function resume(){
  if(busy.value || !ready.value || !batch.value || batch.value.closed)return;
  busy.value=true;
  const sequence=loadSequence;
  try{
    await ElMessageBox.confirm("将跳过已登记项，使用每个库原来的请求编号继续。未确认项若已登记，服务器返回原任务；若原请求从未到达，将首次登记。不会重试任务本身或取消已发出的备份。","继续原批次",{confirmButtonText:"按原请求继续",cancelButtonText:"取消"});
    if(disposed || sequence!==loadSequence || !ready.value)return;
    const me=await props.api<{username:string}>("/me");if(disposed || sequence!==loadSequence || !ready.value)return;if(me.username!==actor.value)throw new Error("登录账号已改变，请重新读取本页记录");
    await run();
  }catch(e){if(e!=="cancel" && e!=="close" && !disposed)error.value=e instanceof Error?e.message:"原批次没有继续";}
  finally{busy.value=false;}
}
async function finish(){
  if(busy.value || !batch.value)return;
  busy.value=true;
  const original=batch.value,sequence=loadSequence;
  try{
    await ElMessageBox.confirm("只结束本页后续提交，不会取消任何已发出的请求或服务器任务。未确认项仍可能已登记，请先保留原请求记录并在任务中心核对。","结束本批",{confirmButtonText:"结束后续提交",cancelButtonText:"返回核对"});
    if(disposed || sequence!==loadSequence || batch.value!==original)return;
    const value={...original,closed:true};save(value);batch.value=value;error.value="";
  }catch(e){if(e!=="cancel" && e!=="close")error.value=e instanceof Error?e.message:"原记录未改变";}
  finally{busy.value=false;}
}
function openExport(){
  if(!batch.value)return;
  exportJSON.value=JSON.stringify(batch.value,null,2);
  exportName.value=`mysql-backup-requests-${batch.value.id}.json`;
  exportOpen.value=true;
}
async function copyExport(){
  try{await navigator.clipboard.writeText(exportJSON.value);ElMessage.success("请求记录已复制");}
  catch{ElMessage.warning("浏览器未允许复制，请在下方记录框中全选并手动复制");}
}
function download(){
  if(!exportJSON.value)return;
  let url="";
  try{
    url=URL.createObjectURL(new Blob([exportJSON.value],{type:'application/json'}));
    const a=document.createElement('a');a.href=url;a.download=exportName.value;document.body.appendChild(a);
    try{a.click();}finally{a.remove();}
    ElMessage.info("已请求下载；请核对浏览器是否保存文件，也可复制下方完整记录");
  }catch{ElMessage.warning("未能请求下载，请复制下方完整记录保存");}
  finally{if(url)setTimeout(()=>URL.revokeObjectURL(url),10000);}
}
const label=(state:string)=>({pending:'尚未提交',submitting:'正在提交',unknown:'回复待核对',blocked:'需核对目标',registered:'已登记'} as Record<string,string>)[state]||'状态待核对';
onMounted(()=>void load());
watch(()=>props.csrf,()=>{++loadSequence;ready.value=false;actor.value="";batch.value=undefined;exportOpen.value=false;exportJSON.value="";exportName.value="";void load();});
onUnmounted(()=>{disposed=true;++loadSequence;});
defineExpose({begin,busy,ready,unfinished});
</script>

<template>
  <div v-if="error || batch" class="database-bulk-report" role="region" aria-label="本页批量备份请求">
    <el-alert v-if="error" :title="error" type="warning" :closable="false" />
    <template v-if="batch">
      <div class="bulk-report-heading"><strong>批量备份请求</strong><span>已登记 {{registered}} / {{batch.items.length}}<template v-if="batch.closed"> · 本批已结束</template></span></div>
      <p>已登记不表示备份完成，请查看原任务。本页记录随当前标签页保留，关闭前可导出；不含密码或会话凭据。</p>
      <ul><li v-for="item in batch.items" :key="item.request_key"><div><strong>{{item.target.name}}</strong><span>{{label(item.state)}}</span><el-button v-if="item.job_id" link type="primary" @click="emit('job',item.job_id)">查看原任务</el-button></div><small class="bulk-instance-name">所属实例：{{instanceName(item.target.server_id)}}</small><small>实例编号：{{item.target.server_id}}</small><small>原请求：{{item.request_key}}</small><small v-if="item.job_id">任务：{{item.job_id}}</small><small v-if="item.error" class="bulk-item-error">{{item.error}}</small></li></ul>
      <div class="bulk-report-actions"><el-button v-if="!batch.closed && unfinished" :loading="busy" :disabled="!ready" @click="resume">继续原批次</el-button><el-button :disabled="busy" @click="openExport">导出请求记录</el-button><el-button v-if="!batch.closed && unfinished" :disabled="busy" @click="finish">结束本批</el-button></div>
    </template>
    <el-button v-if="!ready" :disabled="busy" @click="load">重新读取本页记录</el-button>
  </div>
  <el-dialog v-model="exportOpen" title="导出批量备份请求记录" width="680px" class="database-bulk-export" append-to-body>
    <p>这是原请求记录，不是数据库备份。请保存原编号并在任务中心核对；下载未保存时，可复制完整内容自行保存。</p>
    <p class="bulk-export-name">{{exportName}}</p>
    <el-input :model-value="exportJSON" type="textarea" :rows="12" readonly aria-label="完整批量备份请求 JSON" />
    <template #footer><el-button @click="copyExport">复制完整记录</el-button><el-button type="primary" @click="download">下载 JSON</el-button><el-button @click="exportOpen=false">关闭</el-button></template>
  </el-dialog>
</template>

<style scoped>
.database-bulk-report{margin:0 16px 12px;padding:14px 16px;border:1px solid var(--panel-border);border-radius:6px;background:var(--panel-surface,var(--el-bg-color));font-size:13px;min-width:0;overflow-wrap:anywhere}
.database-bulk-report .el-alert{margin-bottom:12px}.bulk-report-heading,.bulk-report-heading+ p{display:flex;flex-wrap:wrap;gap:12px}.bulk-report-heading strong{font-size:15px}.database-bulk-report p,.database-bulk-report small{color:var(--panel-muted);line-height:1.6}.database-bulk-report ul{list-style:none;margin:12px 0;padding:0}.database-bulk-report li{padding:8px 0;border-top:1px solid var(--panel-border)}.database-bulk-report li>div{display:flex;flex-wrap:wrap;align-items:center;gap:12px}.database-bulk-report small{display:block}.database-bulk-report .bulk-item-error{color:var(--el-color-warning)}.bulk-report-actions{display:flex;flex-wrap:wrap;gap:8px}.bulk-report-actions .el-button{margin:0}
@media(max-width:600px){.database-bulk-report{margin-inline:10px;padding:12px}.bulk-report-actions{align-items:stretch;flex-direction:column}}
</style>

<style>
.database-bulk-export{max-width:calc(100vw - 24px);max-height:calc(100dvh - 48px);display:flex;flex-direction:column;margin-top:24px;margin-bottom:24px}
.database-bulk-export .el-dialog__body{overflow:auto;min-height:0}.database-bulk-export p{font-size:13px;line-height:1.6;color:var(--panel-muted);margin-top:0}.database-bulk-export .bulk-export-name{overflow-wrap:anywhere}.database-bulk-export textarea{font-family:monospace;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}.database-bulk-export .el-dialog__footer{display:flex;flex-wrap:wrap;gap:8px}.database-bulk-export .el-dialog__footer .el-button{margin:0}
</style>
