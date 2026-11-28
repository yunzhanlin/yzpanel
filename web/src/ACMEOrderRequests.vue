<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref,watch} from 'vue';
import {ElMessageBox} from 'element-plus';
import {panelBase} from './panelBase';
import {randomId} from './randomId';
import {dispatchACMEOrder,encodeACMEOrderRequest,readACMEOrderRequest,acmeOrderPending,type ACMEOrderPayload,type ACMEOrderRequest} from './acmeOrderRequest';
const props=defineProps<{actor:string;csrf:string;compact?:boolean;sites:{id:string;name:string}[];api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>}>();
const emit=defineEmits<{registered:[id:string];viewjob:[id:string];showjobs:[]}>();
const record=ref<ACMEOrderRequest>(),busy=ref(false),ready=ref(false),error=ref('');
const pending=computed(()=>acmeOrderPending(record.value));
const canBegin=computed(()=>ready.value&&!busy.value&&!pending.value);
const targetSite=computed(()=>props.sites.find(s=>s.id===record.value?.payload.site_id));
let generation=0,disposed=false;
const storageKey=()=>`panel:${panelBase()}:acme-order:v1:${props.actor}`;
function save(value:ACMEOrderRequest){const raw=encodeACMEOrderRequest(value,props.actor);try{sessionStorage.setItem(storageKey(),raw);if(sessionStorage.getItem(storageKey())!==raw)throw Error('readback mismatch');}catch{throw Error('浏览器无法保存并核对原证书申请记录，已停止后续提交。请检查存储权限或空间后重试。');}}
function load(){++generation;busy.value=false;ready.value=false;record.value=undefined;error.value='';try{if(!props.actor)throw Error('当前账号尚未核对');const raw=sessionStorage.getItem(storageKey());if(raw)record.value=readACMEOrderRequest(raw,props.actor);ready.value=true;}catch(e){error.value=e instanceof Error?e.message:'原证书申请记录不可读取';}}
async function run(){
 const original=record.value,epoch=generation;if(!original)return;
 const active=()=>!disposed&&generation===epoch&&record.value===original&&props.actor===original.actor;
 try{const job=await dispatchACMEOrder(original,{active,save:v=>{if(!active())throw Error('会话或原请求已改变');save(v);},post:(body,key)=>props.api('/acme/orders','POST',body,key)});
 if(active()&&job){error.value='';emit('registered',job);}
 }catch(e){if(active())error.value=`${e instanceof Error?e.message.replace(/[。.!！]+$/,''):'证书申请回复未确认'}。请保留原编号并核对；不会自动再次提交。`;}
}
async function begin(payload:ACMEOrderPayload){
 if(!canBegin.value)throw Error('请先核对原证书申请请求');
 busy.value=true;const epoch=generation;
 try{const value:ACMEOrderRequest={format:1,actor:props.actor,key:randomId(),payload:JSON.parse(JSON.stringify(payload)),state:'prepared',job:'',closed:false};save(value);record.value=value;await run();}
 finally{if(epoch===generation)busy.value=false;}
}
async function resume(){
 if(!pending.value||!ready.value||busy.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('沿用原网站、申请域名、CA、邮箱及条款确认。已登记时返回原订单；若原请求未到达，会按原参数首次登记，仍须通过当前域名和条款检查。不会自动同意新条款或重试失败订单。','继续原证书申请请求',{confirmButtonText:'按原请求继续',cancelButtonText:'取消'});if(!disposed&&epoch===generation)await run();}
 catch(e){if(e instanceof Error&&epoch===generation)error.value=e.message;}
 finally{if(epoch===generation)busy.value=false;}
}
async function finish(){
 const original=record.value;if(!pending.value||!original||busy.value)return;busy.value=true;const epoch=generation;
 try{await ElMessageBox.confirm('只结束本页后续提交，不取消服务器任务。原证书订单可能已登记，请先保留编号并核对任务中心，再发起新的证书申请请求。','结束后续提交',{confirmButtonText:'保留记录并结束',cancelButtonText:'返回核对'});if(disposed||epoch!==generation||record.value!==original)return;const value={...original,closed:true};save(value);record.value=value;error.value='';}
 catch(e){if(e instanceof Error&&epoch===generation)error.value=e.message;}
 finally{if(epoch===generation)busy.value=false;}
}
watch(()=>[props.actor,props.csrf],load);onMounted(load);onUnmounted(()=>{disposed=true;++generation;});
defineExpose({begin,canBegin,busy,pending});
</script>
<template>
 <section v-if="error || (record && (!compact || pending))" class="acme-order-request" :class="{'acme-order-compact':compact}" aria-label="原证书申请请求">
  <el-alert v-if="error" :title="error" type="warning" :closable="false"/>
  <template v-if="record">
   <strong>申请网站：{{targetSite?.name||'原网站（请核对任务中心）'}}</strong>
   <p>申请域名：{{record.payload.expected_domains.join('、')}}</p>
   <p>CA：{{record.payload.provider}} · 联系邮箱：{{record.payload.email}}</p>
   <p>{{record.payload.auto_renew?'自动续期':'不自动续期'}} · {{record.payload.redirect?'部署后跳转 HTTPS':'部署后保留 HTTP'}}</p>
   <details v-if="!compact"><summary>查看原条款确认</summary><p>沿用申请时确认，不自动接受后来变更。{{record.payload.terms_url||'本地测试 CA 无外部服务条款'}}</p></details>
   <p class="request-key">原请求：{{record.key}}</p>
   <p v-if="record.state==='registered'">证书订单已登记，实际结果请查看原任务。</p>
   <p v-else-if="record.closed">已结束本页后续提交，原证书订单仍需核对。</p>
   <p v-else>原请求的结果尚未确认。刷新或返回本页只读取记录，不会再次提交。</p>
   <div class="request-actions"><el-button v-if="pending" :loading="busy" @click="resume">核对并继续原请求</el-button><el-button v-if="pending" :disabled="busy" @click="finish">结束后续提交</el-button><el-button v-if="record.job" :disabled="busy" @click="emit('viewjob',record.job)">查看原任务</el-button></div>
  </template>
  <div class="request-actions"><el-button v-if="error&&!ready" :disabled="busy" @click="load">重新读取记录</el-button><el-button :disabled="busy" @click="emit('showjobs')">打开任务中心</el-button></div>
 </section>
</template>
<style scoped>
.acme-order-request{padding:12px;margin:0 0 16px;border:1px solid var(--panel-border);border-radius:6px;overflow-wrap:anywhere}.acme-order-request p{line-height:1.6;margin:8px 0}.request-key{font-size:12px;color:var(--panel-muted)}.request-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}.request-actions .el-button{margin-left:0}
.acme-order-compact{padding:10px;border-radius:2px;font-size:12px}.acme-order-compact p{margin:4px 0}
</style>
