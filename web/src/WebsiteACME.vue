<script setup lang="ts">
import {computed,onUnmounted,ref,watch} from 'vue';
import ACMEOrderRequests from './ACMEOrderRequests.vue';
import ACMEEAB from './ACMEEAB.vue';
import {websiteACMEAdmission,websiteACMEPayload,type WebsiteACMESite,type WebsiteCA} from './websiteACME';
import {formatPanelDateTime} from './panelTime';
const props=defineProps<{actor:string;csrf:string;site:WebsiteACMESite;dirty:boolean;api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>;onJob:(id:string)=>Promise<void>}>();
const emit=defineEmits<{deployed:[];busy:[value:boolean];showjobs:[]}>();
interface Account {provider:string;email:string;terms_url:string;terms_accepted_at:string}
interface Order {id:string;site_id:string;state:string;phase:string;error:string;created_at:string;certificate_id:string}
interface Renewal {site_id:string;enabled:boolean;last_error:string;next_attempt_at:number}
const requests=ref<InstanceType<typeof ACMEOrderRequests>>();
const providers=ref<WebsiteCA[]>([]),accounts=ref<Account[]>([]),orders=ref<Order[]>([]),renewal=ref<Renewal>();
const provider=ref('letsencrypt'),email=ref(''),accepted=ref(false),autoRenew=ref(true),redirect=ref(true),info=ref<WebsiteCA|null>(null);
const loading=ref(false),termsBusy=ref(false),busy=ref(false),error=ref(''),formError=ref('');
const eabReady=ref(false),eabBusy=ref(false);
const account=computed(()=>accounts.value.find(a=>a.provider===provider.value));
const acceptedBefore=computed(()=>!!info.value&&!!account.value?.terms_accepted_at&&account.value.terms_url===(info.value.terms||''));
const admission=computed(()=>websiteACMEAdmission(props.site,provider.value,props.dirty));
const activeOrder=computed(()=>orders.value.some(o=>['queued','running'].includes(o.state)));
const phases:Record<string,string>={prepare:'准备验证',account:'登记账户',order:'提交申请',challenge:'验证域名',finalize:'签发证书',deploy:'部署证书',complete:'已部署'};
const states:Record<string,string>={queued:'等待申请',running:'申请中',failed:'申请失败',succeeded:'已部署'};
let generation=0,termsGeneration=0,disposed=false,reading=false,completed='',timer:ReturnType<typeof setInterval>|undefined;
let identity={site:'',actor:'',csrf:''};
const current=(epoch:number)=>!disposed&&epoch===generation&&props.site.id===identity.site&&props.actor===identity.actor&&props.csrf===identity.csrf;
async function terms(){
 const epoch=generation,seq=++termsGeneration,id=provider.value;
 accepted.value=false;eabReady.value=false;info.value=null;termsBusy.value=true;formError.value='';email.value=account.value?.email||'';
 try{const value=await props.api<WebsiteCA>('/acme/providers/'+id);if(current(epoch)&&seq===termsGeneration&&provider.value===id)info.value=value;}
 catch(e){if(current(epoch)&&seq===termsGeneration)formError.value=(e as Error).message;}
 finally{if(current(epoch)&&seq===termsGeneration)termsBusy.value=false;}
}
async function refresh(){
 if(reading)return;reading=true;const epoch=generation,id=props.site.id;
 try{
  const [o,r,a]=await Promise.all([props.api<Order[]>('/acme/orders?site_id='+id),props.api<Renewal[]>('/acme/renewals'),props.api<Account[]>('/acme/accounts')]);
  if(!current(epoch))return;
  orders.value=o;renewal.value=r.find(v=>v.site_id===id);accounts.value=a;error.value='';
  const latest=o[0];if(latest?.state==='succeeded'&&completed&&completed!==latest.id){completed=latest.id;emit('deployed');}
  if(!completed&&latest?.state==='succeeded')completed=latest.id;
 }catch(e){if(current(epoch))error.value=(e as Error).message;}
 finally{if(current(epoch))reading=false;}
}
async function load(){
 const epoch=++generation;++termsGeneration;reading=false;info.value=null;orders.value=[];renewal.value=undefined;accounts.value=[];providers.value=[];
 identity={site:props.site.id,actor:props.actor,csrf:props.csrf};
 accepted.value=false;email.value='';error.value='';formError.value='';completed='';busy.value=false;loading.value=true;
 if(timer)clearInterval(timer);
 try{const p=await props.api<WebsiteCA[]>('/acme/providers');
  if(!current(epoch))return;providers.value=p;provider.value=p.some(v=>v.id==='letsencrypt')?'letsencrypt':p[0]?.id||'';
  await refresh();if(!current(epoch))return;
  // Mark a current order as awaiting completion; a reload observes it rather
  // than starting a replacement order.
  if(activeOrder.value)completed='pending';
  if(provider.value)await terms();
  if(current(epoch))timer=setInterval(()=>{if(!busy.value && (activeOrder.value || requests.value?.pending))void refresh();},5000);
 }catch(e){if(current(epoch))error.value=(e as Error).message;}
 finally{if(current(epoch))loading.value=false;}
}
async function submit(){
 if(busy.value||eabBusy.value||loading.value||termsBusy.value||activeOrder.value||error.value||!requests.value?.canBegin)return;
 const epoch=generation;busy.value=true;formError.value='';
 try{const body=websiteACMEPayload(props.site,{provider:provider.value,email:email.value,accepted:accepted.value,autoRenew:autoRenew.value,redirect:redirect.value},info.value,account.value,props.dirty,eabReady.value);await requests.value.begin(body);}
 catch(e){if(current(epoch))formError.value=(e as Error).message;}
 finally{if(current(epoch))busy.value=false;}
}
async function registered(id:string){completed='pending';await refresh();try{await props.onJob(id);}catch(e){error.value=(e as Error).message;}}
async function reload(){const epoch=generation,id=provider.value,mail=email.value;await Promise.all([refresh(),terms()]);if(current(epoch)&&provider.value===id&&!account.value)email.value=mail;}
async function toggleRenewal(value:unknown){
 if(busy.value||!renewal.value)return;const epoch=generation;busy.value=true;
 try{await props.api('/acme/renewals/'+props.site.id,'POST',{enabled:!!value});if(current(epoch))await refresh();}
 catch(e){if(current(epoch))error.value=(e as Error).message;}
 finally{if(current(epoch))busy.value=false;}
}
watch(()=>[props.site.id,props.actor,props.csrf],()=>void load(),{immediate:true});
watch(()=>busy.value||eabBusy.value||!!requests.value?.busy,v=>emit('busy',v));
onUnmounted(()=>{disposed=true;++generation;++termsGeneration;if(timer)clearInterval(timer);emit('busy',false);});
</script>
<template>
 <div v-loading="loading" class="website-acme">
  <ACMEOrderRequests ref="requests" compact :actor="actor" :csrf="csrf" :api="api" :sites="[site]" @registered="registered" @viewjob="onJob" @showjobs="emit('showjobs')"/>
  <el-alert v-if="error" :title="error" type="error" :closable="false"/>
  <el-form label-width="98px" :disabled="busy || activeOrder" class="website-control-form">
   <el-form-item label="证书机构"><el-select v-model="provider" aria-label="证书机构" @change="terms"><el-option v-for="p in providers" :key="p.id" :value="p.id" :label="p.name"/></el-select></el-form-item>
   <ACMEEAB :provider="provider" :required="!!info?.eab_required" :actor="actor" :csrf="csrf" :api="api" :disabled="busy||activeOrder" @ready="eabReady=$event" @busy="eabBusy=$event"/>
   <el-form-item label="验证方式"><el-radio-group model-value="http-01"><el-radio value="http-01">文件验证（HTTP）</el-radio></el-radio-group></el-form-item>
   <el-form-item label="申请域名"><div class="website-acme-domains"><el-checkbox v-for="d in [site.domain,...site.settings.domains]" :key="d" :model-value="true" disabled>{{d}}</el-checkbox></div></el-form-item>
   <el-form-item label="联系邮箱"><el-input v-model="email" type="email" aria-label="证书联系邮箱" :readonly="!!account" autocomplete="email"/></el-form-item>
   <el-form-item label="自动续期"><el-switch v-model="autoRenew" aria-label="申请后自动续期"/></el-form-item>
   <el-form-item label="强制 HTTPS"><el-switch v-model="redirect" aria-label="申请后强制 HTTPS"/></el-form-item>
   <el-form-item v-if="info?.terms" label="服务条款"><el-checkbox v-if="!acceptedBefore" v-model="accepted" aria-label="同意当前 CA 服务条款">我已阅读并同意</el-checkbox><span v-else>已确认</span><a :href="info.terms" target="_blank" rel="noopener noreferrer">CA 服务条款</a></el-form-item>
   <el-form-item><el-button type="primary" :loading="busy || termsBusy" :disabled="!!admission || !!error || activeOrder || !info || eabBusy || (!!info?.eab_required&&!eabReady) || (!acceptedBefore && !accepted && !!info?.terms) || !requests?.canBegin" @click="submit">申请并部署</el-button><el-button :disabled="busy || termsBusy || eabBusy" @click="reload">刷新</el-button></el-form-item>
  </el-form>
  <el-alert v-if="admission || formError" :title="formError || admission" type="warning" :closable="false"/>
  <div v-if="renewal" class="website-renewal"><span>自动续期</span><el-switch :model-value="renewal.enabled" :disabled="busy || activeOrder" aria-label="当前证书自动续期" @change="toggleRenewal"/><span v-if="renewal.enabled">{{formatPanelDateTime(renewal.next_attempt_at*1000)}}</span><span v-if="renewal.last_error" class="website-ssl-error">{{renewal.last_error}}</span></div>
  <el-table v-if="orders.length" :data="orders" class="website-acme-orders" aria-label="证书申请记录" size="small"><el-table-column label="申请时间" min-width="148"><template #default="{row}">{{formatPanelDateTime(row.created_at)}}</template></el-table-column><el-table-column label="状态" width="90"><template #default="{row}">{{states[row.state]||row.state}}</template></el-table-column><el-table-column label="结果" min-width="110"><template #default="{row}"><span :title="row.error">{{row.error || (row.state==='succeeded'?'已部署':(phases[row.phase]||'处理中'))}}</span></template></el-table-column><el-table-column label="操作" width="64"><template #default="{row}"><el-button link type="primary" @click="onJob(row.id)">详情</el-button></template></el-table-column></el-table>
 </div>
</template>
<style scoped>
.website-acme{font-size:12px}.website-control-form{max-width:570px;padding-top:6px}.website-control-form :deep(.el-form-item){margin-bottom:18px}.website-control-form :deep(.el-input),.website-control-form :deep(.el-select){width:300px;max-width:100%}.website-control-form a{color:#20a53a;margin-left:8px}.website-acme-domains{display:flex;flex-direction:column;max-width:100%;overflow-wrap:anywhere}.website-acme-domains :deep(.el-checkbox){margin-right:0;height:26px;white-space:normal}.website-acme-domains :deep(.el-checkbox__label){color:var(--el-text-color-regular)}.website-renewal{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:12px 0;border-top:1px solid var(--el-border-color-lighter)}.website-ssl-error{color:var(--el-color-danger)}.website-acme :deep(.el-alert){margin:8px 0}.website-acme-orders :deep(.cell){overflow-wrap:anywhere}
@media(max-width:600px){.website-control-form :deep(.el-form-item__label){width:84px!important}.website-control-form :deep(.el-form-item__content){margin-left:0!important;min-width:0}.website-control-form :deep(.el-input),.website-control-form :deep(.el-select){width:100%}}
</style>
