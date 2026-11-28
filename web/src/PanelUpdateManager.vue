<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref } from 'vue';
import { ElMessageBox } from 'element-plus';
import { randomId } from './randomId';
import { panelBase } from './panelBase';
import { PanelResponseError } from './readJSONResponse';
import { validUpdateRelease,reminderKey,readReminder,saveReminder,type UpdateRelease as Release } from './panelUpdateReminder';
type Job={id:string;phase:string;release:Release;error?:string};
type Status={current:string;job:Job|null};
type Intent={request_id:string;version:string;current:string};
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;version:string;actor?:string;autoCheck?:boolean;hideControls?:boolean;controlsTarget?:string}>();
const current=ref(props.version),release=ref<Release|null>(null),job=ref<Job|null>(null),busy=ref(false),error=ref(''),checking=ref(false),pending=ref<Intent|null>(null),uncertain=ref(false);
const key=`yzpanel-update:${location.host}${panelBase()}`;
const preferenceKey=reminderKey(props.actor||'');
const noticeOpen=ref(false),progressOpen=ref(false),ignored=ref(''),deferred=ref('');
function noticeModelChange(value:boolean){noticeOpen.value=value}
function beforeNoticeClose(done:(cancel?:boolean)=>void){later();done()}
function later(){if(release.value){deferred.value=release.value.version;try{saveReminder(sessionStorage,preferenceKey+':later',deferred.value)}catch{}}noticeOpen.value=false;}
function ignore(){if(release.value){ignored.value=release.value.version;try{saveReminder(localStorage,preferenceKey+':ignored',ignored.value)}catch{}}noticeOpen.value=false;}

let timer:ReturnType<typeof setTimeout>|undefined,stopped=false,reading=false;
const active=computed(()=>!!pending.value || !!job.value&&['accepted','downloading','verifying','preflight','installing'].includes(job.value.phase));
const labels:Record<string,string>={accepted:'等待更新',downloading:'下载安装包',verifying:'校验签名',preflight:'检查更新条件',installing:'正在更新面板',succeeded:'更新完成',failed:'更新失败'};
const phase=computed(()=>job.value?labels[job.value.phase]||'读取状态':uncertain.value?'正在重新连接':'');
function remember(value:Intent|null){pending.value=value;try{if(value)localStorage.setItem(key,JSON.stringify(value));else localStorage.removeItem(key)}catch{}}
function schedule(){if(!stopped&&active.value)timer=setTimeout(()=>void readStatus(),2500)}
async function readStatus(){
 if(stopped||reading)return false;reading=true;if(timer)clearTimeout(timer);
 try{
  const status=await props.api<Status>(pending.value?`/panel-update/requests/${pending.value.request_id}`:'/panel-update/status');
  if(stopped)return false;current.value=status.current;uncertain.value=false;
  const completing=!!pending.value||active.value;
  if(status.job){job.value=status.job;if(['succeeded','failed'].includes(status.job.phase)){remember(null);if(status.job.phase==='succeeded'){release.value=null;error.value='';if(completing&&status.current!==props.version)timer=setTimeout(()=>location.reload(),1000)}else error.value='更新未完成，请查看更新状态后重试';}}
  else if(pending.value){job.value=null;uncertain.value=true;error.value='原请求尚未确认，可重试原请求';}else job.value=null;
  return true;
 }catch{if(!stopped){uncertain.value=true;error.value=active.value?'正在重新连接并读取原更新任务':'更新状态读取失败';}return false;}
 finally{reading=false;schedule()}
}
async function check(automatic=false){
 if(stopped||checking.value||active.value)return;checking.value=true;error.value='';
 try{const next=await props.api<Release>('/panel-update/check');if(stopped)return;if(!validUpdateRelease(next))throw Error('版本检查回复无效');release.value=next;current.value=next.current;
  if(automatic&&next.update_available&&next.version!==ignored.value&&next.version!==deferred.value)noticeOpen.value=true;
 }catch(e){if(!stopped&&!automatic)error.value=e instanceof Error?e.message:'检查更新失败';}finally{if(!stopped)checking.value=false;}
}
async function dispatch(){if(stopped||busy.value||!pending.value)return;busy.value=true;error.value='';let refused=false;try{const result=await props.api<Status>('/panel-update','POST',pending.value);if(stopped)return;job.value=result.job;uncertain.value=false;}catch(e){if(stopped)return;if(e instanceof PanelResponseError&&[400,401,403,423].includes(e.status)){refused=true;remember(null);uncertain.value=false;error.value=e.message;if(release.value&&e.status===423)release.value.blocked_reason=e.message;}else{uncertain.value=true;error.value='请求回复中断，正在读取原更新任务';}}finally{busy.value=false;if(timer)clearTimeout(timer);if(!refused)void readStatus();}}
async function beginUpdate(selected:Release){
 if(stopped||busy.value||active.value||!selected.update_available||selected.blocked_reason)return;
 if(release.value?.version!==selected.version||release.value.current!==selected.current||current.value!==selected.current){error.value='版本信息已变化，请重新检查';return;}
 noticeOpen.value=false;progressOpen.value=true;job.value=null;remember({request_id:randomId().replaceAll('-',''),version:selected.version,current:selected.current});await dispatch();
}
async function update(){
 if(stopped||busy.value||active.value||!release.value?.update_available||release.value.blocked_reason)return;
 const selected={...release.value};
 try{await ElMessageBox.confirm(`将面板从 ${selected.current} 更新至 ${selected.version}，网站和业务数据库保持不变。`,'更新面板',{confirmButtonText:'立即更新',cancelButtonText:'取消',type:'warning'});}catch{return;}
 await beginUpdate(selected);
}
onMounted(async()=>{
 try{ignored.value=readReminder(localStorage,preferenceKey+':ignored')}catch{}
 try{deferred.value=readReminder(sessionStorage,preferenceKey+':later')}catch{}
 try{const saved=JSON.parse(localStorage.getItem(key)||'null');if(saved&&/^[a-f0-9]{32}$/.test(saved.request_id)&&typeof saved.version==='string'&&typeof saved.current==='string')pending.value=saved;}catch{}
 const observed=await readStatus();if(stopped)return;
 if(active.value)progressOpen.value=true;else if(observed&&props.autoCheck)void check(true);
});
onBeforeUnmount(()=>{stopped=true;if(timer)clearTimeout(timer)});
</script>
<template>
 <Teleport v-if="!hideControls" :to="controlsTarget||'body'" :disabled="!controlsTarget" defer>
 <div class="panel-update-manager" data-testid="panel-update-manager">
  <div class="panel-update-version"><span>{{ current }}</span><el-button link type="primary" :loading="checking" :disabled="active||busy" @click="check(false)">检查更新</el-button></div>
  <div v-if="release" class="panel-update-result"><span>{{ release.update_available?`新版本 ${release.version}`:'已是最新版本' }}</span><el-button v-if="release.update_available" type="primary" size="small" :disabled="active||busy||!!release.blocked_reason" @click="update">一键在线更新</el-button></div>
  <div v-if="release?.blocked_reason" class="panel-update-error" role="status">{{ release.blocked_reason }}</div>
  <div v-if="phase" class="panel-update-phase" role="status"><span :class="{'update-dot':active}"></span>{{ phase }}<span v-if="job"> · {{ job.release.version }}</span></div>
  <div v-if="error" class="panel-update-error" role="alert">{{ error }}<el-button v-if="pending&&uncertain&&!job" link type="primary" @click="remember(null);check(false)">重新检查</el-button><el-button v-if="pending&&uncertain" link type="primary" :loading="busy" @click="dispatch">重试原请求</el-button><el-button v-else link type="primary" @click="readStatus">刷新状态</el-button></div>
 </div>
 </Teleport>
 <el-dialog :model-value="noticeOpen" @update:model-value="noticeModelChange" :before-close="beforeNoticeClose" title="发现新版本" width="460px" class="panel-update-dialog" :close-on-click-modal="false" append-to-body>
  <template v-if="release">
   <div class="update-notice-versions"><span>{{ current }}</span><span aria-hidden="true">→</span><strong>{{ release.version }}</strong></div>
   <p v-if="release.blocked_reason" class="panel-update-error" role="status">{{ release.blocked_reason }}</p>
  </template>
  <template #footer><div class="update-notice-actions"><el-button @click="ignore">忽略此版本</el-button><el-button @click="later">稍后更新</el-button><el-button type="primary" :disabled="active||busy||!!release?.blocked_reason" @click="release&&beginUpdate({...release})">立即更新</el-button></div></template>
 </el-dialog>
 <el-dialog v-model="progressOpen" title="面板更新" width="460px" class="panel-update-dialog" :close-on-click-modal="false" append-to-body>
  <p class="panel-update-phase" role="status">{{ phase||'正在提交更新' }}<span v-if="job"> · {{ job.release.version }}</span></p>
  <p v-if="error" class="panel-update-error" role="alert">{{ error }}</p>
  <template #footer><el-button v-if="pending&&uncertain" :loading="busy" @click="dispatch">重试原请求</el-button><el-button @click="progressOpen=false">{{ active?'后台更新':'关闭' }}</el-button></template>
 </el-dialog>
</template>
<style scoped>
.update-notice-versions{display:flex;align-items:center;gap:12px;flex-wrap:wrap;overflow-wrap:anywhere}.update-notice-versions strong{color:var(--el-color-primary)}.update-notice-actions{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap}.update-notice-actions .el-button+.el-button{margin-left:0}
.panel-update-manager{width:100%;min-width:0;font-size:13px}.panel-update-version,.panel-update-result{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}.panel-update-version>span{overflow-wrap:anywhere}.panel-update-result{margin-top:9px}.panel-update-phase{margin-top:9px;font-size:12px;color:var(--el-color-success)}.panel-update-error{margin-top:8px;color:var(--el-color-danger);font-size:12px}.update-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--el-color-primary);margin-right:5px;animation:pulse 1s infinite}@keyframes pulse{50%{opacity:.3}}
</style>

<style>
.panel-update-dialog{max-width:calc(100vw - 32px)}
</style>
