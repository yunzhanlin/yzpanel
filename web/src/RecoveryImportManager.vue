<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { apiURL, panelBase } from "./panelBase";
import { randomId } from "./randomId";
import { readJSONResponse } from "./readJSONResponse";
import { uploadRecoveryImport, type RecoveryImportReceipt } from "./recoveryImportUpload";
import { formatPanelDateTime } from "./panelTime";
import { precheckFreshness, precheckCanExecute } from "./recoveryPrecheck";
import { bindRecoveryProgressLink, dispatchRecoveryExecution, encodeRecoveryProgressLinks, readRecoveryProgressLinks, recoveryProgressPath, recoveryProgressStoragePrefix, type RecoveryProgressLink } from "./recoveryProgressLinks";

type ImportReceipt = RecoveryImportReceipt;
interface Precheck {server_time?:string;id:string;state:string;error?:string;target_os?:string;source_schema:number;source_architecture?:string;target_architecture?:string;target_checked_at?:string;snapshot_sha256?:string;checks?:{code:string;status:string;detail:string}[];components?:{kind:string;name:string;bytes:number;status:string}[];runtimes?:{id:string;family:string;version:string;architecture:string}[];phases?:string[];limitations?:string[];ready_to_apply:boolean;destination_applied:false}
interface Stage {id:string;state:string;phase:string;error?:string;schema:number;architecture?:string;members:number;native_waf_components:number;staged_files:number}
const props=defineProps<{actor:string;api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>;csrf:string}>();
const dialog=ref(false),busy=ref(false),file=ref<File>(),digest=ref(""),operation=ref(""),receipt=ref<ImportReceipt>(),error=ref("");
const imports=ref<ImportReceipt[]>([]),listLoading=ref(true),listError=ref("");
const resumeReceipt=ref<ImportReceipt>();
const canExecute=ref(false),executeDialog=ref(false),executeID=ref(""),executeConfirm=ref(""),executePassword=ref(""),executeBusy=ref(false),executeError=ref(""),executionLink=ref("");
const progressLinks=ref<RecoveryProgressLink[]>([]),progressReady=ref(false),progressError=ref("");
let sessionEpoch=0;
const progressEntry=panelBase();
const progressStorageKey=()=>`${recoveryProgressStoragePrefix(progressEntry)}${props.actor}`;
const progressLink=(link:RecoveryProgressLink)=>`${progressEntry}${recoveryProgressPath(link)}`;
function currentSession(epoch:number){return !disposed && epoch===sessionEpoch;}
function saveProgressLinks(){
  const raw=encodeRecoveryProgressLinks(progressLinks.value,props.actor);
  try{sessionStorage.setItem(progressStorageKey(),raw);if(sessionStorage.getItem(progressStorageKey())!==raw)throw Error('readback');}
  catch{throw Error("无法保存或读回原进度链接，未继续提交恢复请求");}
}
const absoluteProgressLink=computed(()=>executionLink.value?new URL(executionLink.value,window.location.origin).href:"");
function openExecute(item:ImportReceipt){
  if(!progressReady.value || !precheckUsable(item.id,performance.now()) || executeBusy.value)return;
  const original=progressLinks.value.find(v=>v.id===item.id);
  if(original && original.snapshot_sha256!==prechecks.value[item.id]?.snapshot_sha256){ElMessage.warning("原恢复任务的集合摘要已变化，请保留原进度链接");return;}
  executionLink.value=original?progressLink(original):"";executeID.value=item.id;executeConfirm.value="";executePassword.value="";executeError.value="";executeDialog.value=true;
}
async function execute(){
  const id=executeID.value,p=prechecks.value[id];
  if(executeBusy.value || !progressReady.value || !canExecute.value || !precheckUsable(id,performance.now()) || executeConfirm.value!==id || executePassword.value.length<12 || executePassword.value.length>256)return;
  const epoch=sessionEpoch,actor=props.actor,basis={sha:p.snapshot_sha256!,checked:p.target_checked_at!};
  executeBusy.value=true;executeError.value="";
  try{
    const me=await props.api<{username:string;role:string;menu_ids:string[];menu_catalog:{id:string}[]}>("/me");
    if(!currentSession(epoch))return;
    if(me.username!==actor || !fullExecutionAuthority(me))throw Error("当前完整管理员身份不可核对，未提交恢复");
    if(!precheckUsable(id,performance.now()) || prechecks.value[id]?.snapshot_sha256!==basis.sha || prechecks.value[id]?.target_checked_at!==basis.checked)throw Error("恢复预检依据已变化，请重新打开并核对");
    const bound=bindRecoveryProgressLink(progressLinks.value,actor,id,basis.sha,()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,"0")).join(""));
    progressLinks.value=bound.links;
    executionLink.value=progressLink(bound.link);
    const status=await dispatchRecoveryExecution(bound.link,basis.checked,executePassword.value,{
      active:()=>currentSession(epoch) && props.actor===actor,
      save:saveProgressLinks,
      post:async body=>{const response=await fetch(apiURL(`/backups/recovery-imports/${id}/execute`),{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":props.csrf},body:JSON.stringify(body),signal:AbortSignal.timeout(30000)});return readJSONResponse(response);},
    });
    if(status && currentSession(epoch))window.location.assign(progressLink(bound.link));
  }catch(e){if(currentSession(epoch))executeError.value=e instanceof TypeError || e instanceof DOMException?"执行响应中断或超时，请保留原任务链接并查看进度；不要重复新建任务。":e instanceof Error?e.message:"执行状态尚未确认，请查看原任务进度";}
  finally{if(currentSession(epoch)){executePassword.value="";executeBusy.value=false;}}
}
function fullExecutionAuthority(me:{role:string;menu_ids:string[];menu_catalog:{id:string}[]}){return me.role==='admin' && Array.isArray(me.menu_ids) && Array.isArray(me.menu_catalog) && me.menu_catalog.length>0 && me.menu_catalog.every(m=>!!m && typeof m.id==='string' && me.menu_ids.includes(m.id));}
async function loadExecutionAuthority(epoch=sessionEpoch){try{const me=await props.api<{username:string;role:string;menu_ids:string[];menu_catalog:{id:string}[]}>("/me");if(currentSession(epoch))canExecute.value=me.username===props.actor && fullExecutionAuthority(me);}catch{if(currentSession(epoch))canExecute.value=false;}}
const importState=(s:string)=>({receiving:'接收中',verifying:'正在核对完整摘要',verify_interrupted:'摘要核验需要继续',verify_failed:'完整摘要不一致',uploaded:'文件摘要已核对'} as Record<string,string>)[s]||s;
async function continueVerify(item:ImportReceipt){const epoch=sessionEpoch;try{await props.api(`/backups/recovery-imports/${item.id}/verify`,"POST",{});if(currentSession(epoch))await refresh();}catch(e){if(currentSession(epoch))ElMessage.error(e instanceof Error?e.message:"原摘要核验无法继续");}}
const prechecks=ref<Record<string,Precheck>>({}),stageMode=ref<"stage"|"precheck">("stage");
const precheckObservations=ref<Record<string,number>>({}),clockTick=ref(performance.now());
function rememberPrecheck(id:string,value:Precheck){precheckObservations.value[id]=performance.now();prechecks.value[id]=value;clockTick.value=performance.now();}
function freshness(id:string,now=clockTick.value){return precheckFreshness(prechecks.value[id]?.target_checked_at,prechecks.value[id]?.server_time,now-(precheckObservations.value[id]??now));}
function precheckUsable(id:string,now=clockTick.value){
  return !disposed && !mutating.value[id] && !recoveryReadError(id) && stages.value[id]?.state==='verified' && prechecks.value[id]?.state==='complete' && precheckCanExecute(prechecks.value[id]?.ready_to_apply,freshness(id,now));
}
function precheckTime(id:string){const value=prechecks.value[id]?.target_checked_at;return value && Number.isFinite(Date.parse(value))?formatPanelDateTime(value):"尚未完成";}
function freshnessHint(id:string){const state=freshness(id);return state==='expired'?"预检已超过15分钟，请重新预检。":state==='future'?"预检时间与服务器不一致，请重新预检。":state==='fresh'?"预检在15分钟内有效；执行时仍会重新核对目标。":"有效期将在执行时由服务器重新核对。";}
const stages=ref<Record<string,Stage>>({}),stageDialog=ref(false),stageID=ref(""),stagePassword=ref(""),stageSubmitting=ref(false),stageError=ref("");
function openStage(item:ImportReceipt,mode:"stage"|"precheck"="stage"){
  if(stageSubmitting.value || mutating.value[item.id])return;
  stageMode.value=mode;stageID.value=item.id;stagePassword.value="";stageError.value="";stageDialog.value=true;
}
async function stage(){
  const id=stageID.value,mode=stageMode.value,epoch=sessionEpoch;
  if(stageSubmitting.value || stagePassword.value.length<12 || stagePassword.value.length>256 || !uploadedImport(id) || stages.value[id]?.state==='running' || prechecks.value[id]?.state==='running')return;
  stageSubmitting.value=true;mutating.value[id]=true;stageError.value="";
  invalidateObservation(id,'stage');resetPrecheck(id);
  if(mode==='stage')delete stages.value[id];
  let observeOriginal=false;
  try{
    if(mode==='precheck'){
      const value=await props.api<Precheck>(`/backups/recovery-imports/${id}/precheck`,"POST",{passphrase:stagePassword.value});
      if(!currentSession(epoch) || !uploadedImport(id))return;
      rememberPrecheck(id,checkedPrecheck(id,value));
      delete readErrors.value[observationKey(id,'precheck')];
      if(value.state==='failed' || value.state==='interrupted')ElMessage.warning("原集合预检需要处理，请查看原编号状态");else ElMessage.success("原集合恢复预检已登记");
    }else{
      const value=await props.api<Stage>(`/backups/recovery-imports/${id}/stage`,"POST",{passphrase:stagePassword.value});
      if(!currentSession(epoch) || !uploadedImport(id))return;
      stages.value[id]=checkedStage(id,value);
      delete readErrors.value[observationKey(id,'stage')];
      if(value.state==='failed' || value.state==='interrupted')ElMessage.warning("原集合认证需要处理，请查看原编号状态");else ElMessage.success("原集合认证任务已登记");
    }
    stageDialog.value=false;
  }catch(e){
    if(currentSession(epoch)){stageError.value=e instanceof TypeError || e instanceof DOMException ? "提交回复中断，正在按原编号读取状态；请先核对原任务，不要重复提交。" : e instanceof Error?e.message:"原任务提交状态无法确认，请先读取原编号";observeOriginal=true;}
  }finally{if(currentSession(epoch)){stagePassword.value="";stageSubmitting.value=false;delete mutating.value[id];}}
  // A lost POST reply never schedules another POST. Query the SAME resource
  // once; known running receipts are then followed by the ordinary timer.
  if(observeOriginal && currentSession(epoch)){if(mode==='precheck')await refreshPrecheck(id);else await refreshRecoveryState(id);}
}
async function refreshPrechecks(){const epoch=sessionEpoch;for(const item of imports.value.filter(i=>stages.value[i.id]?.state==='verified')){if(!currentSession(epoch))return;await refreshPrecheck(item.id);}}
async function refreshStages(){const epoch=sessionEpoch;for(const item of imports.value.filter(i=>i.state==='uploaded')){if(!currentSession(epoch))return;await refreshStage(item.id);}}
async function refresh(){
  if(disposed)return;
  const sequence=++listSequence,epoch=sessionEpoch;listLoading.value=true;listError.value="";
  try{
    const value=await props.api<{imports:ImportReceipt[]}>("/backups/recovery-imports");
    if(!currentSession(epoch) || sequence!==listSequence)return;
    if(!Array.isArray(value.imports) || value.imports.some(i=>!i || !/^[a-f0-9]{32}$/.test(i.id)) || new Set(value.imports.map(i=>i.id)).size!==value.imports.length)throw new Error("导入任务列表身份不可核对");
    imports.value=value.imports;
  }catch(e){if(currentSession(epoch) && sequence===listSequence)listError.value=e instanceof Error?e.message:"导入任务暂时无法读取";}
  finally{if(currentSession(epoch) && sequence===listSequence)listLoading.value=false;}
}
// Observation ownership is local to each original import and phase. Reads
// that preceded a mutation cannot publish later, and a held poll cannot cause
// one additional request every timer tick for the same current phase.
type RecoveryObservationKind='stage'|'precheck';
type RecoveryObservation={key:string;version:number;epoch:number};
let disposed=false,listSequence=0;
const readVersions=new Map<string,number>(),activeReads=new Map<string,number>();
const mutating=ref<Record<string,boolean>>({}),readErrors=ref<Record<string,string>>({});
function observationKey(id:string,kind:RecoveryObservationKind){return `${id}:${kind}`;}
function uploadedImport(id:string){return imports.value.some(i=>i.id===id && i.state==='uploaded');}
function recoveryReadError(id:string){return [readErrors.value[observationKey(id,'stage')],readErrors.value[observationKey(id,'precheck')]].filter(Boolean).join('；');}
function recoveryReadErrorType(id:string):'error'|'info'{
  return readErrors.value[observationKey(id,'stage')] && stages.value[id] || readErrors.value[observationKey(id,'precheck')] && prechecks.value[id] ? 'error':'info';
}
function recoveryReadHint(id:string){
  const detail=recoveryReadError(id);
  if(!detail || recoveryReadErrorType(id)==='error')return detail;
  // Legacy APIs use the same rejection for no receipt and an unreadable one.
  // Do not infer absence or success from that rejection.
  return `尚未取得可核对的原任务状态。首次使用请先认证或预检；已提交的任务请刷新原编号。${detail}`;
}
function invalidateObservation(id:string,kind:RecoveryObservationKind){const key=observationKey(id,kind);readVersions.set(key,(readVersions.get(key)??0)+1);activeReads.delete(key);}
function resetPrecheck(id:string){invalidateObservation(id,'precheck');delete prechecks.value[id];delete precheckObservations.value[id];}
function beginObservation(id:string,kind:RecoveryObservationKind):RecoveryObservation|undefined{
  const key=observationKey(id,kind);
  if(disposed || mutating.value[id] || !uploadedImport(id) || activeReads.has(key))return;
  const version=(readVersions.get(key)??0)+1;readVersions.set(key,version);activeReads.set(key,version);return {key,version,epoch:sessionEpoch};
}
function currentObservation(id:string,token:RecoveryObservation){return currentSession(token.epoch) && !mutating.value[id] && uploadedImport(id) && readVersions.get(token.key)===token.version;}
function finishObservation(token:RecoveryObservation){if(currentSession(token.epoch) && activeReads.get(token.key)===token.version)activeReads.delete(token.key);}
function checkedStage(id:string,value:Stage){
  if(!value || value.id!==id || !['running','interrupted','failed','verified'].includes(value.state))throw new Error("原认证回执编号或状态不可核对，未更新原任务");
  return value;
}
function checkedPrecheck(id:string,value:Precheck){
  if(!value || value.id!==id || !['running','interrupted','failed','complete'].includes(value.state) || typeof value.ready_to_apply!=='boolean' || value.destination_applied!==false || value.ready_to_apply && (value.state!=='complete' || !/^[a-f0-9]{64}$/.test(value.snapshot_sha256??'') || !Number.isFinite(Date.parse(value.target_checked_at??''))))throw new Error("原预检回执编号、状态或执行依据不可核对，未更新原任务");
  return value;
}
async function refreshStage(id:string){
  const token=beginObservation(id,'stage');if(!token)return;
  try{
    const value=await props.api<Stage>(`/backups/recovery-imports/${id}/stage`);
    if(!currentObservation(id,token))return;
    stages.value[id]=checkedStage(id,value);delete readErrors.value[token.key];
    if(value.state!=='verified')resetPrecheck(id);
  }catch(e){if(currentObservation(id,token))readErrors.value[token.key]=e instanceof Error?e.message:"原认证状态暂时无法读取";}
  finally{finishObservation(token);}
}
async function refreshPrecheck(id:string){
  if(stages.value[id]?.state!=='verified')return;
  const token=beginObservation(id,'precheck');if(!token)return;
  try{
    const value=await props.api<Precheck>(`/backups/recovery-imports/${id}/precheck`);
    if(!currentObservation(id,token) || stages.value[id]?.state!=='verified')return;
    rememberPrecheck(id,checkedPrecheck(id,value));delete readErrors.value[token.key];
  }catch(e){if(currentObservation(id,token))readErrors.value[token.key]=e instanceof Error?e.message:"原预检状态暂时无法读取";}
  finally{finishObservation(token);}
}
async function refreshRecoveryState(id:string){await refreshStage(id);await refreshPrecheck(id);}
function loadProgressLinks(){
  progressReady.value=false;progressLinks.value=[];progressError.value="";
  try{
    if(!props.actor || props.actor.length>80)throw Error("当前账号身份不可核对，未读取进度链接");
    const raw=sessionStorage.getItem(progressStorageKey());
    progressLinks.value=raw===null?[]:readRecoveryProgressLinks(raw,props.actor);
    progressReady.value=true;
  }catch(e){progressError.value=e instanceof Error?e.message:"原进度记录不可读取，未生成替代链接";}
}
async function refreshAll(){const epoch=sessionEpoch;await refresh();if(!currentSession(epoch))return;await refreshStages();if(currentSession(epoch))await refreshPrechecks();}
function resetSession(){
  ++sessionEpoch;++listSequence;readVersions.clear();activeReads.clear();
  dialog.value=false;busy.value=false;file.value=undefined;digest.value="";operation.value="";receipt.value=undefined;resumeReceipt.value=undefined;error.value="";
  imports.value=[];listLoading.value=true;listError.value="";canExecute.value=false;
  executeDialog.value=false;executeBusy.value=false;executeID.value="";executeConfirm.value="";executePassword.value="";executeError.value="";executionLink.value="";
  stages.value={};prechecks.value={};precheckObservations.value={};mutating.value={};readErrors.value={};
  stageDialog.value=false;stageSubmitting.value=false;stageID.value="";stagePassword.value="";stageError.value="";
  loadProgressLinks();void loadExecutionAuthority();void refreshAll();
}
let stageTimer:ReturnType<typeof setInterval>|undefined;
watch(()=>[props.actor,props.csrf],resetSession,{immediate:true,flush:"sync"});
onMounted(()=>{stageTimer=setInterval(()=>{
  clockTick.value=performance.now();
  if(imports.value.some(i=>i.state==='verifying'))void refresh();
  if(imports.value.some(i=>stages.value[i.id]?.state==='running'))void refreshStages().then(refreshPrechecks);
  if(imports.value.some(i=>prechecks.value[i.id]?.state==='running'))void refreshPrechecks();
},3000);});
onUnmounted(()=>{disposed=true;++sessionEpoch;++listSequence;readVersions.clear();activeReads.clear();if(stageTimer)clearInterval(stageTimer);stagePassword.value="";executePassword.value="";progressLinks.value=[];executionLink.value="";});
function continueImport(item:ImportReceipt){if(busy.value)return;resumeReceipt.value={...item};operation.value=item.id;digest.value=item.sha256;receipt.value={...item};file.value=undefined;dialog.value=true;error.value="";}
function open(){if(busy.value)return;resumeReceipt.value=undefined;dialog.value=true;error.value="";operation.value=randomId().replaceAll("-","");file.value=undefined;digest.value="";receipt.value=undefined;}
function choose(event:Event){if(busy.value)return;file.value=(event.target as HTMLInputElement).files?.[0];receipt.value=undefined;error.value="";}
async function upload(){
  const original=file.value,hash=digest.value.trim().toLowerCase(),id=operation.value,epoch=sessionEpoch;
  if(busy.value || !original || !/^[a-f0-9]{64}$/.test(hash) || !/^[a-f0-9]{32}$/.test(id))return;
  // Resume metadata comes from the original verified list receipt; editing a
  // different file must not allocate or overwrite a continuation's identity.
  const expected=resumeReceipt.value?{id:resumeReceipt.value.id,name:resumeReceipt.value.name,bytes:resumeReceipt.value.bytes,sha256:resumeReceipt.value.sha256}:{id,name:original.name,bytes:original.size,sha256:hash};
  busy.value=true;error.value="";
  try{
    const current=await uploadRecoveryImport({file:original,metadata:expected,
      reserve:metadata=>props.api("/backups/recovery-imports","POST",metadata),
      read:originalID=>props.api(`/backups/recovery-imports/${originalID}`),
      sendChunk:async(originalID,offset,chunkHash,chunk)=>{
        const response=await fetch(apiURL(`/backups/recovery-imports/${originalID}/upload?offset=${offset}&sha256=${chunkHash}`),{method:"POST",credentials:"same-origin",headers:{"X-CSRF-Token":props.csrf,"Content-Type":"application/octet-stream"},body:chunk});
        return readJSONResponse<ImportReceipt>(response);
      },onReceipt:value=>{if(currentSession(epoch))receipt.value=value;},isActive:()=>currentSession(epoch)});
    if(!currentSession(epoch))return;
    if(current.state==='uploaded')ElMessage.success("集合文件已接收并核对摘要");
    else if(current.state==='verifying')ElMessage.success("集合文件已接收，正在后台核对完整摘要");
    else if(current.state==='verify_failed')ElMessage.warning("集合文件已接收，但完整摘要不一致；请核对原集合，不会开始恢复");
    else ElMessage.warning("集合文件已接收，摘要核验尚未完成；请按原编号查看或继续核验");
  }catch(e){if(currentSession(epoch))error.value=e instanceof TypeError || e instanceof DOMException?"传输响应中断，请核对原编号和已确认进度后继续，不要新建任务。":e instanceof Error?e.message:"导入中断，请按原编号读取进度";}
  finally{if(currentSession(epoch)){busy.value=false;await refresh();if(currentSession(epoch))await refreshStages();}}
}
</script>

<template>
  <section class="panel-card recovery-imports" aria-label="导入恢复集合"><div><h2>导入恢复集合</h2><p>选择从原服务器下载的集合文件，按原编号接收并核对摘要。</p><p v-if="listLoading">正在读取导入任务…</p><el-alert v-if="listError" :title="listError" type="error" :closable="false" /><el-button v-if="listError" plain :disabled="listLoading" @click="refreshAll">重新读取任务</el-button><div v-for="item in imports" :key="item.id" class="import-row"><strong>{{item.name}}</strong><small>{{item.id}} · {{item.received}} / {{item.bytes}} 字节 · {{importState(item.state)}}</small><el-button v-if="item.state==='receiving'" plain :disabled="busy" @click="continueImport(item)">继续原编号</el-button><el-button v-else-if="item.state==='verify_interrupted'" plain @click="continueVerify(item)">继续原摘要核验</el-button><template v-else-if="item.state==='uploaded'"><el-alert v-if="recoveryReadError(item.id)" :title="recoveryReadHint(item.id)" :type="recoveryReadErrorType(item.id)" :closable="false" /><el-button plain :disabled="!!mutating[item.id]" @click="refreshRecoveryState(item.id)">刷新恢复状态</el-button><p v-if="stages[item.id]">{{({running:'正在认证与暂存',interrupted:'认证任务需要继续',failed:'认证或暂存失败',verified:'已认证并安全暂存'} as Record<string,string>)[stages[item.id]!.state]}}<span v-if="stages[item.id]?.state==='verified'"> · {{stages[item.id]?.members}} 项业务归档 · {{stages[item.id]?.native_waf_components}} 项 WAF 组件</span></p><p v-if="stages[item.id]?.error">{{stages[item.id]?.error}}</p><el-button :disabled="!!mutating[item.id] || stages[item.id]?.state==='running' || prechecks[item.id]?.state==='running'" plain @click="openStage(item)">{{stages[item.id]?.state==='verified'?'重新核验暂存':'输入原密码认证与暂存'}}</el-button><el-button v-if="stages[item.id]?.state==='verified'" plain :disabled="!!mutating[item.id] || prechecks[item.id]?.state==='running'" @click="openStage(item,'precheck')">{{prechecks[item.id]?.state==='interrupted'?'继续原恢复预检':'恢复预检'}}</el-button>
        <div v-if="prechecks[item.id]" class="precheck-result"><h3>{{({running:'正在恢复预检',interrupted:'预检需要继续',failed:'预检未完成',complete:'恢复预检结果'} as Record<string,string>)[prechecks[item.id]!.state]}}</h3><p v-if="prechecks[item.id]?.error">{{prechecks[item.id]?.error}}</p><template v-if="prechecks[item.id]?.state==='complete'"><p>{{prechecks[item.id]?.target_os}} · 来源 {{prechecks[item.id]?.source_architecture}} / 目标 {{prechecks[item.id]?.target_architecture}} · schema {{prechecks[item.id]?.source_schema}}</p><p>上次预检：{{precheckTime(item.id)}}。</p><el-alert class="precheck-age" :title="freshnessHint(item.id)" :type="freshness(item.id)==='expired' || freshness(item.id)==='future'?'warning':'info'" :closable="false" /><ul class="precheck-checks"><li v-for="check in prechecks[item.id]?.checks" :key="check.code"><span :class="['check-badge',check.status]">{{({pass:'通过',blocked:'待处理',warning:'待验收'} as Record<string,string>)[check.status]}}</span><span>{{check.detail}}</span></li></ul><details><summary>查看归档、运行版本和恢复顺序</summary><p v-for="component in prechecks[item.id]?.components" :key="component.kind+component.name">{{component.name}} · {{component.kind}} · {{component.bytes}} 字节 · 已认证</p><p v-for="run in prechecks[item.id]?.runtimes" :key="run.id">{{run.family}} {{run.version}} · {{run.architecture}}</p><ol><li v-for="phase in prechecks[item.id]?.phases" :key="phase">{{phase}}</li></ol></details><p v-for="note in prechecks[item.id]?.limitations" :key="note">{{note}}</p></template></div></template></div></div><el-button type="primary" plain :disabled="busy" @click="open">导入集合</el-button>
    <div v-for="item in imports.filter(i=>precheckUsable(i.id))" :key="'execute-'+item.id" class="execution-ready"><p>集合 {{item.name}} 的预检已通过。执行时会重新认证原集合并再次核对目标。</p><el-button v-if="canExecute" type="primary" :disabled="executeBusy || !progressReady" @click="openExecute(item)">恢复到此服务器</el-button><p v-else>执行恢复需要完整管理员权限。</p></div>
    <div v-if="progressError || progressLinks.length" class="saved-progress-links" role="region" aria-label="原恢复进度链接">
      <h3>原恢复进度链接</h3>
      <el-alert v-if="progressError" :title="progressError" type="warning" :closable="false" />
      <p>仅在本标签页保留，刷新不会提交恢复。链接只能读取原任务进度，不授予管理员权限；请勿转发，任务是否已启动以进度页为准。</p>
      <article v-for="link in progressLinks" :key="link.id"><code>原任务：{{link.id}}</code><a :href="progressLink(link)" target="_blank" rel="noreferrer">查看原任务进度</a></article>
      <el-button v-if="!progressReady" :disabled="executeBusy" @click="loadProgressLinks">重新读取进度记录</el-button>
    </div>
    <el-dialog v-model="executeDialog" title="恢复到此服务器" width="620px" :close-on-click-modal="!executeBusy" :close-on-press-escape="!executeBusy" :show-close="!executeBusy" @closed="executePassword=''">
      <el-alert v-if="!precheckUsable(executeID)" :title="freshnessHint(executeID)" type="warning" :closable="false" /><p>恢复会停止面板服务，重建集合内的网站和数据库，并接入原服务器的管理员账户与配置。仅可用于预检通过的干净目标。</p>
      <p class="import-help">原任务编号：{{executeID}}。完成后使用原服务器的管理员账户重新登录；请保留原集合和恢复密码。</p>
      <el-form label-position="top" @submit.prevent="execute"><el-form-item label="输入原任务编号确认"><el-input v-model="executeConfirm" aria-label="恢复执行确认编号" maxlength="32" :disabled="executeBusy" /></el-form-item><el-form-item label="原集合恢复密码"><el-input v-model="executePassword" aria-label="恢复执行密码" type="password" autocomplete="off" show-password maxlength="256" :disabled="executeBusy" /></el-form-item></el-form>
      <el-alert v-if="executeError" :title="executeError" type="error" :closable="false" />
      <div v-if="executionLink" class="execution-progress-link"><a :href="executionLink" target="_blank" rel="noreferrer">查看原任务进度</a><p>提交响应中断不会取消恢复，也不会自动重试。请保留此只读链接；它不授予管理员权限。</p><el-input :model-value="absoluteProgressLink" readonly aria-label="原恢复任务进度链接" /></div>
      <template #footer><el-button :disabled="executeBusy" @click="executeDialog=false">关闭</el-button><el-button class="recovery-execute-submit" type="primary" :loading="executeBusy" :disabled="executeConfirm!==executeID || executePassword.length<12 || executePassword.length>256 || !progressReady || !canExecute || !precheckUsable(executeID)" @click="execute">确认并开始恢复</el-button></template>
    </el-dialog>
    <el-dialog v-model="dialog" title="导入恢复集合" width="620px" :close-on-click-modal="!busy" :close-on-press-escape="!busy" :show-close="!busy">
      <el-form label-position="top" @submit.prevent="upload"><el-form-item label="集合文件"><input type="file" accept=".prset.age" :disabled="busy" aria-label="恢复集合文件" @change="choose" /></el-form-item><el-form-item label="原服务器显示的 SHA-256"><el-input v-model="digest" aria-label="恢复集合原摘要" maxlength="64" :disabled="busy || !!resumeReceipt" /></el-form-item><el-form-item label="原任务编号"><el-input v-model="operation" aria-label="恢复集合导入编号" maxlength="32" :disabled="busy || !!resumeReceipt" /></el-form-item></el-form>
      <el-alert v-if="error" :title="error" type="error" :closable="false" />
      <div v-if="receipt"><p>{{ receipt.name }} · {{ importState(receipt.state) }}</p><el-progress :percentage="Math.floor(receipt.received/receipt.bytes*100)" /><small>{{ receipt.received }} / {{ receipt.bytes }} 字节</small></div>
      <p class="import-help">传输中断后使用列表里的“继续原编号”，重新选择同一文件即可继续。摘要核对完成后仍需恢复密码认证；本步骤不会替换现有网站、数据库或面板账户。</p>
      <template #footer><el-button :disabled="busy" @click="dialog=false">关闭</el-button><el-button type="primary" :loading="busy" :disabled="!file || !/^[a-f0-9]{64}$/i.test(digest.trim()) || !/^[a-f0-9]{32}$/.test(operation)" @click="upload">接收并核对文件</el-button></template>
    </el-dialog>
    <el-dialog v-model="stageDialog" :title="stageMode==='precheck'?'恢复预检':'认证与安全暂存'" width="560px" :close-on-click-modal="!stageSubmitting" :close-on-press-escape="!stageSubmitting" :show-close="!stageSubmitting" @closed="stagePassword=''">
      <p>{{stageMode==='precheck'?'重新认证原集合，核对目标系统、已有业务、未决任务和精确运行版本，生成恢复顺序。预检不会停止服务或应用数据。':'验证集合内的控制备份、业务归档和原生 WAF 组件，将认证材料保存到独立私有目录，供恢复预检使用。'}}</p><el-input v-model="stagePassword" aria-label="导入集合恢复密码" type="password" autocomplete="off" show-password minlength="12" maxlength="256" :disabled="stageSubmitting" /><el-alert v-if="stageError" :title="stageError" type="error" :closable="false" /><p class="import-help">密码不会保存。中断后使用原编号继续；此步骤尚未应用到当前网站、数据库或面板账户。</p><template #footer><el-button :disabled="stageSubmitting" @click="stageDialog=false">关闭</el-button><el-button type="primary" :loading="stageSubmitting" :disabled="stagePassword.length<12 || stagePassword.length>256 || stages[stageID]?.state==='running' || prechecks[stageID]?.state==='running'" @click="stage">{{stageMode==='precheck'?'开始恢复预检':'开始认证与暂存'}}</el-button></template>
    </el-dialog>
  </section>
</template>
<style scoped>
.recovery-imports{padding:20px;display:flex;align-items:center;gap:16px;margin-bottom:16px}.recovery-imports>div{flex:1;min-width:0}.recovery-imports h2{margin:0;font-size:18px}.recovery-imports p,.import-help{font-size:13px;line-height:1.6;color:var(--muted)}input[type=file]{max-width:100%}@media(max-width:600px){.recovery-imports{padding:16px;flex-wrap:wrap}.recovery-imports>div:first-child{flex-basis:100%}}
.precheck-result{margin-top:12px;padding:16px;background:var(--bg);border:1px solid var(--border);border-radius:6px;overflow-wrap:anywhere}.precheck-result h3{font-size:15px;margin:0}.precheck-checks{list-style:none;padding:0;font-size:13px}.precheck-checks li{display:flex;gap:10px;align-items:flex-start;margin:10px 0}.check-badge{flex:none;font-size:12px;padding:2px 6px;border-radius:4px}.check-badge.pass{color:#009b51;background:#e4f8ec}.check-badge.blocked{color:#c44735;background:#fff0eb}.check-badge.warning{color:#986b05;background:#fff6d9}.precheck-result details{font-size:13px;line-height:1.8}.precheck-result summary{cursor:pointer;color:var(--primary)}
.import-row{padding:12px 0;border-top:1px solid var(--border);overflow-wrap:anywhere}.import-row small{display:block;color:var(--muted);overflow-wrap:anywhere;margin:6px 0}
.recovery-imports{flex-wrap:wrap}.recovery-imports>.execution-ready{flex:1 1 100%;padding:16px;border:1px solid var(--border);border-radius:6px;background:var(--bg);overflow-wrap:anywhere}.execution-progress-link{margin-top:16px;overflow-wrap:anywhere}.execution-progress-link a{color:var(--primary)}
.recovery-execute-submit.el-button--primary.is-disabled:not(.is-plain){background:var(--el-disabled-bg-color);border-color:var(--el-disabled-border-color);color:var(--el-disabled-text-color);box-shadow:none}
.saved-progress-links{flex:1 1 100%;padding:16px;border:1px solid var(--border);border-radius:6px;overflow-wrap:anywhere}.saved-progress-links h3{font-size:15px;margin:0}.saved-progress-links article{display:flex;gap:12px;flex-wrap:wrap;margin-top:10px}.saved-progress-links code{font-size:12px;overflow-wrap:anywhere}.saved-progress-links a{font-size:13px;color:var(--primary)}
</style>
