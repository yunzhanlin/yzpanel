<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref } from 'vue';
import { ElMessageBox } from 'element-plus';
import { randomId } from './randomId';
import { panelBase } from './panelBase';
import { PanelResponseError } from './readJSONResponse';
import { panelVersionLabel, validUpdateRelease, type UpdateRelease as Release } from './panelUpdateReminder';
type Job={id:string;phase:string;release:Release;error?:string};
type Status={current:string;job:Job|null};
type Intent={request_id:string;version:string;current:string};
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;version:string}>();
const current=ref(props.version),release=ref<Release|null>(null),job=ref<Job|null>(null),busy=ref(false),error=ref(''),checking=ref(false),pending=ref<Intent|null>(null),uncertain=ref(false);
const key=`yzpanel-update:${location.host}${panelBase()}`;
const confirming = ref(false);
let timer:ReturnType<typeof setTimeout>|undefined,stopped=false,reading=false;
const active=computed(()=>!!pending.value || !!job.value&&['accepted','downloading','verifying','preflight','installing'].includes(job.value.phase));
const labels:Record<string,string>={accepted:'等待更新',downloading:'下载安装包',verifying:'校验签名',preflight:'检查更新条件',installing:'正在更新面板',succeeded:'更新完成',failed:'更新失败'};
const phase=computed(()=>job.value?labels[job.value.phase]||'读取状态':uncertain.value?'正在重新连接':'');
function remember(value:Intent|null){pending.value=value;try{if(value)localStorage.setItem(key,JSON.stringify(value));else localStorage.removeItem(key)}catch{}}
function schedule(){if(!stopped&&active.value)timer=setTimeout(()=>void readStatus(),2500)}
async function readStatus(){
 if(stopped||reading)return;reading=true;if(timer)clearTimeout(timer);
 try{
  const status=await props.api<Status>(pending.value?`/panel-update/requests/${pending.value.request_id}`:'/panel-update/status');
  if(stopped)return;current.value=status.current;uncertain.value=false;
  const completing=!!pending.value||active.value;
  if(status.job){job.value=status.job;if(['succeeded','failed'].includes(status.job.phase)){remember(null);if(status.job.phase==='succeeded'){release.value=null;error.value='';if(completing&&status.current!==props.version)timer=setTimeout(()=>location.reload(),1000)}else error.value='更新未完成，请查看更新状态后重试';}}
  else if(pending.value){job.value=null;uncertain.value=true;error.value='原请求尚未确认，可重试原请求';}else job.value=null;
 }catch{if(!stopped){uncertain.value=true;error.value=active.value?'正在重新连接并读取原更新任务':'更新状态读取失败';}}
 finally{reading=false;schedule()}
}
async function check(){if(checking.value||active.value)return;checking.value=true;error.value='';try{release.value=await props.api<Release>('/panel-update/check');current.value=release.value.current;}catch(e){error.value=e instanceof Error?e.message:'检查更新失败';}finally{checking.value=false;}}
async function dispatch(){if(busy.value||!pending.value)return;busy.value=true;error.value='';let refused=false;try{const result=await props.api<Status>('/panel-update','POST',pending.value);job.value=result.job;uncertain.value=false;}catch(e){if(e instanceof PanelResponseError&&[400,401,403,423].includes(e.status)){refused=true;remember(null);uncertain.value=false;error.value=e.message;if(release.value&&e.status===423)release.value.blocked_reason=e.message;}else{uncertain.value=true;error.value='请求回复中断，正在读取原更新任务';}}finally{busy.value=false;if(timer)clearTimeout(timer);if(!refused)void readStatus();}}
async function update() {
 const candidate = release.value;
 if (stopped || confirming.value || busy.value || active.value ||
     !candidate?.update_available || candidate.blocked_reason) return;
 confirming.value = true;
 try {
  await ElMessageBox.confirm(
   `将面板从 ${panelVersionLabel(candidate.current)} 更新至 ${panelVersionLabel(candidate.version)}，保留网站和业务数据库。`,
   '更新面板', { confirmButtonText: '立即更新', cancelButtonText: '取消', type: 'warning' });
 } catch { return; }
 finally { confirming.value = false; }
 if (stopped || active.value || busy.value || release.value !== candidate || candidate.blocked_reason) return;
 job.value = null;
 remember({request_id: randomId().replaceAll('-', ''), version: candidate.version, current: candidate.current});
 await dispatch();
}

function presentRelease(candidate: Release) {
 if (stopped || checking.value || confirming.value || busy.value || active.value || !validUpdateRelease(candidate)) return;
 release.value = candidate;
 void update();
}

defineExpose({presentRelease});
onMounted(()=>{try{const saved=JSON.parse(localStorage.getItem(key)||'null');if(saved&&/^[a-f0-9]{32}$/.test(saved.request_id)&&typeof saved.version==='string'&&typeof saved.current==='string')pending.value=saved;}catch{}void readStatus();});
onBeforeUnmount(()=>{stopped=true;if(timer)clearTimeout(timer)});
</script>
<template>
 <div class="panel-update-manager" data-testid="panel-update-manager">
  <div class="panel-update-version"><span>{{ panelVersionLabel(current) }}</span><el-button link type="primary" :loading="checking" :disabled="active||busy||confirming" @click="check">检查更新</el-button></div>
  <div v-if="release" class="panel-update-result"><span>{{ release.update_available?`新版本 ${panelVersionLabel(release.version)}`:'已是最新版本' }}</span><el-button v-if="release.update_available" type="primary" size="small" :disabled="active||busy||confirming||!!release.blocked_reason" @click="update">一键在线更新</el-button></div>
  <div v-if="release?.blocked_reason" class="panel-update-error" role="status">{{ release.blocked_reason }}</div>
  <div v-if="phase" class="panel-update-phase" role="status"><span :class="{'update-dot':active}"></span>{{ phase }}<span v-if="job"> · {{ panelVersionLabel(job.release.version) }}</span></div>
  <div v-if="error" class="panel-update-error" role="alert">{{ error }}<el-button v-if="pending&&uncertain&&!job" link type="primary" @click="remember(null);check()">重新检查</el-button><el-button v-if="pending&&uncertain" link type="primary" :loading="busy" @click="dispatch">重试原请求</el-button><el-button v-else link type="primary" @click="readStatus">刷新状态</el-button></div>
 </div>
</template>
<style scoped>
.panel-update-manager{width:100%;min-width:0;font-size:13px}.panel-update-version,.panel-update-result{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}.panel-update-version>span{overflow-wrap:anywhere}.panel-update-result{margin-top:9px}.panel-update-phase{margin-top:9px;font-size:12px;color:var(--el-color-success)}.panel-update-error{margin-top:8px;color:var(--el-color-danger);font-size:12px}.update-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--el-color-primary);margin-right:5px}
</style>
