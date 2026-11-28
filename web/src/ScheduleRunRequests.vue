<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref,watch} from 'vue';
import {ElMessageBox} from 'element-plus';
import {panelBase} from './panelBase';
import {randomId} from './randomId';
import {formatPanelDateTime} from './panelTime';
import {checkedOriginalScheduleRun,dispatchScheduleRun,encodeScheduleRunRequest,readScheduleRunRequest,scheduleRunPending,type ScheduleRunIntent,type ScheduleRunRequest} from './scheduleRunRequest';
const props=defineProps<{actor:string;csrf:string;api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>}>();
const emit=defineEmits<{registered:[id:string];viewjob:[id:string];showlogs:[id:string,name:string]}>();
const record=ref<ScheduleRunRequest>(),busy=ref(false),ready=ref(false),error=ref('');
const pending=computed(()=>scheduleRunPending(record.value)),canBegin=computed(()=>ready.value&&!busy.value&&!pending.value);
const detailOpen=ref(false),detailBusy=ref(false),detailError=ref(''),detail=ref<ReturnType<typeof checkedOriginalScheduleRun>>();
const stateName={queued:'排队中',running:'执行中',succeeded:'成功',failed:'失败',skipped:'已跳过'};
let generation=0,readSerial=0,disposed=false;
const storageKey=()=>`panel:${panelBase()}:schedule-run:v1:${props.actor}`;
function save(v:ScheduleRunRequest){const raw=encodeScheduleRunRequest(v,props.actor);try{sessionStorage.setItem(storageKey(),raw);if(sessionStorage.getItem(storageKey())!==raw)throw Error('readback mismatch');}catch{throw Error('浏览器无法保存并核对原执行请求，已停止后续提交。请检查存储权限或空间后重试。');}}
function load(){++generation;++readSerial;busy.value=false;ready.value=false;record.value=undefined;error.value='';detailOpen.value=false;detailBusy.value=false;detail.value=undefined;detailError.value='';try{if(!props.actor)throw Error('当前账号尚未核对');const raw=sessionStorage.getItem(storageKey());if(raw)record.value=readScheduleRunRequest(raw,props.actor);ready.value=true;}catch(e){error.value=e instanceof Error?e.message:'原执行请求不可读取';}}
async function run(){
 const original=record.value,epoch=generation;if(!original)return;
 const active=()=>!disposed&&generation===epoch&&record.value===original&&props.actor===original.actor;
 try{const id=await dispatchScheduleRun(original,{active,save:v=>{if(!active())throw Error('会话或原请求已改变');save(v);},post:(path,body,key)=>props.api(path,'POST',body,key)});if(active()&&id){error.value='';emit('registered',id);}}
 catch(e){if(active())error.value=`${e instanceof Error?e.message.replace(/[。.!！]+$/,''):'执行请求回复未确认'}。请核对原编号；不会自动再次提交。`;}
}
async function begin(payload:ScheduleRunIntent){
 if(!canBegin.value)throw Error('请先核对原执行请求');busy.value=true;const epoch=generation;
 try{const value:ScheduleRunRequest={format:1,actor:props.actor,key:randomId(),payload:JSON.parse(JSON.stringify(payload)),state:'prepared',run:'',closed:false};save(value);record.value=value;await run();}
 finally{if(epoch===generation)busy.value=false;}
}
async function resume(){
 if(!pending.value||!ready.value||busy.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('沿用原计划编号和修订。已登记时只返回原运行，失败运行也不会重跑；若原请求未到达，会首次登记，计划已修改或删除时将拒绝。','继续原执行请求',{confirmButtonText:'按原请求继续',cancelButtonText:'取消'});if(!disposed&&epoch===generation)await run();}
 catch(e){if(e instanceof Error&&epoch===generation)error.value=e.message;}finally{if(epoch===generation)busy.value=false;}
}
async function finish(){
 const original=record.value;if(!pending.value||!original||busy.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('只结束本页后续提交，不取消服务器运行。原请求可能已登记，请保留编号并先核对执行日志，再发起新请求。','结束后续提交',{confirmButtonText:'保留记录并结束',cancelButtonText:'返回核对'});if(disposed||epoch!==generation||record.value!==original)return;const value={...original,closed:true};save(value);record.value=value;error.value='';}
 catch(e){if(e instanceof Error&&epoch===generation)error.value=e.message;}finally{if(epoch===generation)busy.value=false;}
}
async function readDetail(){
 const original=record.value;if(!original?.run||detailBusy.value||!detailOpen.value)return;
 const epoch=generation,serial=++readSerial;detailBusy.value=true;detailError.value='';
 const active=()=>!disposed&&generation===epoch&&serial===readSerial&&detailOpen.value&&record.value===original;
 try{const result=await props.api<unknown>(`/schedules/runs/detail/${original.run}`);if(active())detail.value=checkedOriginalScheduleRun(result,original.payload,original.run);}
 catch(e){if(active())detailError.value=`原执行请求已登记，进度读取失败：${e instanceof Error?e.message.replace(/[。.!！]+$/,''):'请稍后重试'}。刷新只读取原运行。`;}
 finally{if(active())detailBusy.value=false;}
}
function showDetail(){detail.value=undefined;detailError.value='';detailOpen.value=true;void readDetail();}
watch(detailOpen,open=>{if(!open){++readSerial;detailBusy.value=false;}});
watch(()=>[props.actor,props.csrf],load);onMounted(load);onUnmounted(()=>{disposed=true;++generation;++readSerial;});
defineExpose({begin,canBegin,busy,pending});
</script>
<template>
 <section v-if="record||error" class="schedule-run-request" aria-label="原计划执行请求">
  <el-alert v-if="error" :title="error" type="warning" :closable="false"/>
  <template v-if="record">
   <strong>执行计划：{{record.payload.name}}</strong><p>目标：{{record.payload.target_summary}} · 计划修订 {{record.payload.expected_revision}}</p>
   <p class="request-key">原请求：{{record.key}}</p>
   <p v-if="record.state==='registered'">执行请求已登记，实际结果请查看原运行。</p>
   <p v-else-if="record.closed">已结束本页后续提交，服务器原运行仍需核对。</p>
   <p v-else>原请求的结果尚未确认。刷新或返回本页只读取记录，不会再次提交。</p>
   <div class="request-actions"><el-button v-if="pending" :loading="busy" @click="resume">核对并继续原请求</el-button><el-button v-if="pending" :disabled="busy" @click="finish">结束后续提交</el-button><el-button v-if="record.run" :disabled="busy" @click="showDetail">查看原运行</el-button><el-button :disabled="busy" @click="emit('showlogs',record.payload.schedule_id,record.payload.name)">查看该计划日志</el-button></div>
  </template>
  <el-button v-if="error&&!ready" :disabled="busy" @click="load">重新读取记录</el-button>
 </section>
 <el-dialog v-model="detailOpen" title="原计划执行记录" width="min(640px, 94vw)">
  <p v-if="record" class="request-key">运行编号：{{record.run}}</p>
  <el-alert v-if="detailError" :title="detailError" type="warning" :closable="false"/>
  <p v-if="detailBusy" role="status">正在读取原运行…</p>
  <template v-if="detail"><p>{{detail.schedule_name}} · {{stateName[detail.state]}} · 手动执行</p><p>提交：{{formatPanelDateTime(detail.scheduled_for * 1000)}}</p><p v-if="detail.started_at">开始：{{formatPanelDateTime(detail.started_at * 1000)}}</p><p v-if="detail.finished_at">结束：{{formatPanelDateTime(detail.finished_at * 1000)}}</p><p v-if="detail.error" class="run-error">{{detail.error}}</p><pre v-if="detail.log" class="run-log">{{detail.log}}</pre></template>
  <template #footer><div class="request-actions"><el-button :loading="detailBusy" @click="readDetail">刷新原运行</el-button><el-button v-if="detail?.job_id" @click="emit('viewjob',detail.job_id)">查看关联任务</el-button><el-button @click="detailOpen=false">关闭</el-button></div></template>
 </el-dialog>
</template>
<style scoped>
.schedule-run-request{padding:12px;margin:0 0 16px;border:1px solid var(--panel-border);border-radius:6px;overflow-wrap:anywhere}.schedule-run-request p{line-height:1.6;margin:8px 0}.request-key{font-size:12px;color:var(--panel-muted);overflow-wrap:anywhere}.request-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.request-actions .el-button{margin-left:0}.run-log{white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto}.run-error{color:var(--el-color-danger)}
</style>
