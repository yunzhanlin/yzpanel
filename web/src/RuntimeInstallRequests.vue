<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref,watch} from 'vue';
import {ElMessage,ElMessageBox} from 'element-plus';
import {panelBase} from './panelBase';
import {randomId} from './randomId';
import {dispatchRuntimeInstall,readLegacyRuntimeBundle,readRuntimeInstallRequest,type RuntimeInstallRequest} from './runtimeInstallRequest';
const props=defineProps<{actor:string;csrf:string;api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>}>();
const emit=defineEmits<{registered:[jobs:string[]];showjobs:[]}>()
const record=ref<RuntimeInstallRequest>(),busy=ref(false),ready=ref(false),error=ref(''),legacy=ref('');
const pending=computed(()=>!!record.value&&!record.value.closed&&record.value.state!=='registered');
const canBegin=computed(()=>ready.value&&!busy.value&&!pending.value&&!legacy.value);
let generation=0,disposed=false;
const storageKey=()=>`panel:${panelBase()}:runtime-install:v1:${props.actor}`;
function save(value:RuntimeInstallRequest){const raw=JSON.stringify(value);readRuntimeInstallRequest(raw,props.actor);sessionStorage.setItem(storageKey(),raw);if(sessionStorage.getItem(storageKey())!==raw)throw Error('安装请求记录无法读回，未继续提交');}
function load(){++generation;busy.value=false;ready.value=false;record.value=undefined;legacy.value='';error.value='';try{if(!props.actor)throw Error('当前账号尚未核对');const raw=sessionStorage.getItem(storageKey());if(raw)record.value=readRuntimeInstallRequest(raw,props.actor);else{const old=sessionStorage.getItem('panel-pending-bundle');if(old){readLegacyRuntimeBundle(old);legacy.value=old;}}ready.value=true;}catch(e){error.value=e instanceof Error?e.message:'安装记录不可读取';}}
async function run(){
 const original=record.value,epoch=generation;if(!original)return;
 const active=()=>!disposed&&generation===epoch&&record.value===original&&props.actor===original.actor;
 try{await dispatchRuntimeInstall(original,{active,save:v=>{if(!active())throw Error('会话或原请求已改变');save(v);},post:(path,body,key)=>props.api(path,'POST',body,key)});
 if(!active())return;
 if(original.state==='registered'){try{if(original.legacy_raw&&sessionStorage.getItem('panel-pending-bundle')===original.legacy_raw)sessionStorage.removeItem('panel-pending-bundle');}catch{ElMessage.warning('原任务已登记，旧浏览器记录仍保留');}legacy.value='';emit('registered',[...original.jobs]);ElMessage.success(original.jobs.length?`已登记 ${original.jobs.length} 个原安装任务；实际结果请查看任务中心`:'原组合所需版本已安装');}
 else error.value='安装回复未确认。请核对原版本和编号，明确继续原请求。';
 }catch(e){if(active())error.value=e instanceof Error?e.message:'安装记录保存失败，已停止提交';}
}
async function submit(name:string,kind:'single'|'bundle',releases:string[]){
 if(!canBegin.value)throw Error('请先在软件商店核对原安装请求');
 busy.value=true;const epoch=generation;
 try{const value:RuntimeInstallRequest={format:1,key:randomId(),actor:props.actor,name,kind,releases:[...releases],state:'prepared',closed:false,jobs:[],installed:[],error:''};save(value);record.value=value;await run();}finally{if(epoch===generation)busy.value=false;}
}
async function resume(){
 if(busy.value||!ready.value||!pending.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('沿用原请求编号与原版本顺序。已登记时返回原任务；若原请求未到达，会首次登记。不会重试失败任务、替换版本或自动再安装。','核对原安装请求',{confirmButtonText:'按原请求继续',cancelButtonText:'取消'});if(!disposed&&epoch===generation)await run();}catch(e){if(e instanceof Error)error.value=e.message;}finally{if(epoch===generation)busy.value=false;}
}
async function adoptLegacy(){
 if(busy.value||!ready.value||!legacy.value)return;busy.value=true;const epoch=generation,raw=legacy.value;
 try{const old=readLegacyRuntimeBundle(raw);await ElMessageBox.confirm(`旧记录没有账号及入口归属。仅在确认它属于当前面板时，使用当前账号沿用原编号提交以下版本：${old.releases.join('、')}。记录在任务确认前保留，不自动更换选择。`,'核对旧组合请求',{confirmButtonText:'确认此面板并继续原请求',cancelButtonText:'取消'});if(disposed||epoch!==generation)return;if(sessionStorage.getItem('panel-pending-bundle')!==raw)throw Error('旧组合记录已改变，请重新读取');const value:RuntimeInstallRequest={format:1,key:old.key,actor:props.actor,name:'旧组合安装',kind:'bundle',releases:[...old.releases],state:'unknown',closed:false,jobs:[],installed:[],error:'',legacy_raw:raw};save(value);record.value=value;await run();}catch(e){if(e instanceof Error)error.value=e.message;}finally{if(epoch===generation)busy.value=false;}
}
async function finish(){if(!pending.value||busy.value||!record.value)return;busy.value=true;const original=record.value,epoch=generation;try{await ElMessageBox.confirm('只结束本页后续提交，不取消服务器任务。原请求仍可能已登记；再次发起同版本安装可能创建另一任务。请先保留原编号并核对任务中心。','结束后续提交',{confirmButtonText:'保留记录并结束',cancelButtonText:'返回核对'});if(disposed||epoch!==generation||record.value!==original)return;const value={...original,closed:true};save(value);record.value=value;legacy.value='';error.value='';}catch(e){if(e instanceof Error)error.value=e.message;}finally{if(epoch===generation)busy.value=false;}}
watch(()=>[props.actor,props.csrf],load);onMounted(load);onUnmounted(()=>{disposed=true;++generation;});
defineExpose({submit,canBegin,busy,pending});
</script>
<template>
 <section v-if="error||pending||legacy||record?.closed" class="store-install-request" aria-label="运行环境原安装请求">
  <el-alert v-if="error" :title="error" type="warning" :closable="false"/>
  <template v-if="record"><strong>{{record.name}}</strong><p>{{record.releases.join('、')}}</p><small>原请求：{{record.key}}</small><p v-if="record.closed">本页已结束后续提交，原请求仍需在任务中心核对。再次发起前请保留本记录。</p><p v-if="record.error">{{record.error}}</p><el-button v-if="pending" :loading="busy" :disabled="busy||!ready" @click="resume">核对原安装请求</el-button><el-button v-if="pending" :disabled="busy" @click="finish">结束后续提交</el-button><el-button @click="emit('showjobs')">查看任务中心</el-button></template>
  <template v-else-if="legacy"><strong>发现旧版组合安装记录</strong><p>归属尚未确认，未自动提交或替换旧编号。</p><el-button :loading="busy" :disabled="busy" @click="adoptLegacy">核对旧组合请求</el-button></template>
  <el-button v-if="!ready" :disabled="busy" @click="load">重新读取安装记录</el-button>
 </section>
</template>
<style scoped>.store-install-request{padding:14px;border:1px solid var(--panel-border);border-radius:6px;margin-bottom:12px;font-size:13px;overflow-wrap:anywhere}.store-install-request .el-alert{margin-bottom:10px}.store-install-request p{line-height:1.6}.store-install-request small{display:block;color:var(--panel-muted);margin:8px 0}</style>
