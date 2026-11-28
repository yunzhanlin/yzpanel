<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref,watch} from 'vue';
import {ElMessageBox} from 'element-plus';
import {panelBase} from './panelBase';
import {randomId} from './randomId';
import {dispatchDatabaseCreate,encodeDatabaseCreateRequest,readDatabaseCreateRequest,databaseCreatePending,type DatabaseCreatePayload,type DatabaseCreateRequest} from './databaseCreateRequest';
const props=defineProps<{actor:string;csrf:string;servers:{id:string;name:string;release_id:string}[];api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>}>();
const emit=defineEmits<{registered:[id:string];viewjob:[id:string];showjobs:[]}>();
const record=ref<DatabaseCreateRequest>(),busy=ref(false),ready=ref(false),error=ref('');
const pending=computed(()=>databaseCreatePending(record.value));
const canBegin=computed(()=>ready.value&&!busy.value&&!pending.value);
const targetServer=computed(()=>{const p=record.value?.payload;return p?.kind==='database'?props.servers.find(s=>s.id===p.server_id):undefined;});
let generation=0,disposed=false;
const storageKey=()=>`panel:${panelBase()}:database-create:v1:${props.actor}`;
function save(value:DatabaseCreateRequest){const raw=encodeDatabaseCreateRequest(value,props.actor);try{sessionStorage.setItem(storageKey(),raw);if(sessionStorage.getItem(storageKey())!==raw)throw Error('readback mismatch');}catch{throw Error('浏览器无法保存并核对原数据库创建记录，已停止后续提交。请检查存储权限或空间后重试。');}}
function load(){++generation;busy.value=false;ready.value=false;record.value=undefined;error.value='';try{if(!props.actor)throw Error('当前账号尚未核对');const raw=sessionStorage.getItem(storageKey());if(raw)record.value=readDatabaseCreateRequest(raw,props.actor);ready.value=true;}catch(e){error.value=e instanceof Error?e.message:'原数据库创建记录不可读取';}}
async function run(){
 const original=record.value,epoch=generation;if(!original)return;
 const active=()=>!disposed&&generation===epoch&&record.value===original&&props.actor===original.actor;
 try{const job=await dispatchDatabaseCreate(original,{active,save:v=>{if(!active())throw Error('会话或原请求已改变');save(v);},post:(path,body,key)=>props.api(path,'POST',body,key)});
 if(active()&&job){error.value='';emit('registered',job);}
 }catch(e){if(active())error.value=`${e instanceof Error?e.message.replace(/[。.!！]+$/,''):'数据库创建回复未确认'}。请保留原编号并核对；不会自动再次提交。`;}
}
async function begin(payload:DatabaseCreatePayload){
 if(!canBegin.value)throw Error('请先核对原数据库创建请求');
 busy.value=true;const epoch=generation;
 try{const value:DatabaseCreateRequest={format:1,actor:props.actor,key:randomId(),payload:JSON.parse(JSON.stringify(payload)),state:'prepared',job:'',closed:false};save(value);record.value=value;await run();}
 finally{if(epoch===generation)busy.value=false;}
}
async function resume(){
 if(!pending.value||!ready.value||busy.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('沿用下面的原实例或数据库参数和原请求编号。已登记时返回原任务；若原请求未到达，会首次登记。不会重试失败任务或更换 MySQL 版本、端口或所属实例。','继续原数据库创建请求',{confirmButtonText:'按原请求继续',cancelButtonText:'取消'});if(!disposed&&epoch===generation)await run();}
 catch(e){if(e instanceof Error&&epoch===generation)error.value=e.message;}
 finally{if(epoch===generation)busy.value=false;}
}
async function finish(){
 const original=record.value;if(!pending.value||!original||busy.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('只结束本页后续提交，不取消服务器任务。原实例或数据库可能已创建，请先保留编号并核对任务中心，再发起新的数据库创建请求。','结束后续提交',{confirmButtonText:'保留记录并结束',cancelButtonText:'返回核对'});if(disposed||epoch!==generation||record.value!==original)return;const value={...original,closed:true};save(value);record.value=value;error.value='';}
 catch(e){if(e instanceof Error&&epoch===generation)error.value=e.message;}
 finally{if(epoch===generation)busy.value=false;}
}
watch(()=>[props.actor,props.csrf],load);onMounted(load);onUnmounted(()=>{disposed=true;++generation;});
defineExpose({begin,canBegin,busy,pending});
</script>
<template>
 <section v-if="record||error" class="database-create-request" aria-label="原数据库创建请求">
  <el-alert v-if="error" :title="error" type="warning" :closable="false"/>
  <template v-if="record">
   <strong>{{record.payload.kind==='instance'?'创建实例':'创建数据库'}} · {{record.payload.name}}</strong>
   <p v-if="record.payload.kind==='instance'">MySQL {{record.payload.release_id.replace('mysql-','')}} · 本机端口 {{record.payload.port}}</p>
   <p v-else :title="'实例编号：'+record.payload.server_id">所属实例：{{targetServer?targetServer.name+' · MySQL '+targetServer.release_id.replace('mysql-',''):'原实例（当前列表暂不可读取，请核对任务中心）'}}</p>
   <p class="request-key">原请求：{{record.key}}</p>
   <p v-if="record.state==='registered'">创建任务已登记，实际结果请查看原任务。</p>
   <p v-else-if="record.closed">已结束本页后续提交，原服务器任务仍需核对。</p>
   <p v-else>原请求的结果尚未确认。刷新或重新打开窗口只读取记录，不会再次提交。</p>
   <div class="request-actions"><el-button v-if="pending" :loading="busy" @click="resume">核对并继续原请求</el-button><el-button v-if="pending" :disabled="busy" @click="finish">结束后续提交</el-button><el-button v-if="record.job" :disabled="busy" @click="emit('viewjob',record.job)">查看原任务</el-button></div>
  </template>
  <div class="request-actions"><el-button v-if="error&&!ready" :disabled="busy" @click="load">重新读取记录</el-button><el-button :disabled="busy" @click="emit('showjobs')">打开任务中心</el-button></div>
 </section>
</template>
<style scoped>
.database-create-request{padding:12px;margin:0 0 16px;border:1px solid var(--panel-border);border-radius:6px;overflow-wrap:anywhere}.database-create-request p{line-height:1.6;margin:8px 0}.request-key{font-size:12px;color:var(--panel-muted)}.request-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.request-actions .el-button{margin-left:0}
</style>
