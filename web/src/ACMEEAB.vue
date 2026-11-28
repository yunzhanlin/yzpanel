<script setup lang="ts">
import {computed,onUnmounted,ref,watch} from 'vue';
const props=defineProps<{provider:string;required:boolean;actor:string;csrf:string;disabled?:boolean;api:<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>}>();
const emit=defineEmits<{ready:[value:boolean];busy:[value:boolean]}>();
interface State{configured:boolean;registered:boolean;revision:string}
const state=ref<State>(),kid=ref(''),secret=ref(''),editing=ref(false),loading=ref(false),saving=ref(false),error=ref('');
let generation=0,disposed=false;
const ready=computed(()=>!props.required||!!state.value&&!editing.value&&!loading.value&&!saving.value&&!error.value&&(state.value.configured||state.value.registered));
watch(ready,value=>emit('ready',value),{immediate:true});
watch(()=>loading.value||saving.value,value=>emit('busy',value));
const identity=()=>[props.provider,props.actor,props.csrf].join('\n');
async function load(){
 const epoch=++generation,original=identity();kid.value='';secret.value='';state.value=undefined;editing.value=false;error.value='';saving.value=false;
 if(!props.required){loading.value=false;return}loading.value=true;
 try{const value=await props.api<State>('/acme/providers/'+props.provider+'/eab');if(!disposed&&epoch===generation&&original===identity()){state.value=value;editing.value=!value.configured&&!value.registered;}}
 catch(e){if(!disposed&&epoch===generation&&original===identity())error.value=(e as Error).message;}
 finally{if(!disposed&&epoch===generation&&original===identity())loading.value=false;}
}
async function save(){
 if(saving.value||loading.value||props.disabled||!state.value||!kid.value||!secret.value)return;
 const epoch=generation,original=identity();saving.value=true;error.value='';
 // Credentials are sent only to the local configuration endpoint. They never
 // enter ACMEOrderRequests or its browser storage / task history.
 const body={key_id:kid.value,hmac_key:secret.value,expected_revision:state.value.revision};
 try{const value=await props.api<State>('/acme/providers/'+props.provider+'/eab','POST',body);if(!disposed&&epoch===generation&&original===identity()){state.value=value;editing.value=false;kid.value='';}}
 catch{if(!disposed&&epoch===generation&&original===identity())error.value='EAB 保存未确认，请刷新核对配置后再操作';}
 finally{if(!disposed&&epoch===generation&&original===identity()){secret.value='';saving.value=false;}}
}
watch(()=>[props.provider,props.required,props.actor,props.csrf],()=>void load(),{immediate:true});
onUnmounted(()=>{disposed=true;++generation;kid.value='';secret.value='';emit('busy',false);emit('ready',false);});
</script>
<template>
 <div v-if="required" class="acme-eab" aria-label="CA 账户绑定" v-loading="loading">
  <div class="acme-eab-status"><span>EAB 账户绑定</span><el-tag v-if="state?.registered" type="success">账户已登记</el-tag><el-tag v-else-if="state?.configured" type="success">已配置</el-tag><el-tag v-else type="info">未配置</el-tag><el-button v-if="state?.configured&&!state.registered&&!editing" link type="primary" :disabled="disabled||saving" @click="editing=true">修改</el-button></div>
  <template v-if="editing&&!state?.registered">
   <el-form-item label="EAB Key ID"><el-input v-model="kid" aria-label="EAB Key ID" autocomplete="off" :disabled="disabled||saving" maxlength="512"/></el-form-item>
   <el-form-item label="HMAC Key"><el-input v-model="secret" aria-label="EAB HMAC Key" type="password" show-password autocomplete="new-password" :disabled="disabled||saving" maxlength="172"/></el-form-item>
   <el-form-item><el-button type="primary" :loading="saving" :disabled="disabled||loading||!kid||!secret" @click="save">保存绑定</el-button><el-button v-if="state?.configured" :disabled="saving" @click="load">取消</el-button><a href="https://app.zerossl.com/developer" target="_blank" rel="noopener noreferrer">获取 EAB</a></el-form-item>
  </template>
  <el-alert v-if="error" :title="error" type="error" :closable="false"/>
  <el-button v-if="error" link type="primary" :disabled="saving||loading||disabled" @click="load">刷新绑定</el-button>
 </div>
</template>
<style scoped>
.acme-eab{padding:0;margin:0 0 14px;font-size:12px}.acme-eab-status{display:flex;align-items:center;gap:10px;margin:0 0 14px}.acme-eab a{color:#20a53a;margin-left:12px}.acme-eab :deep(.el-input){width:300px;max-width:100%}.acme-eab :deep(.el-alert){margin-bottom:8px}
@media(max-width:600px){.acme-eab :deep(.el-input){width:100%}}
</style>
