<script setup lang="ts">
import { onMounted, ref } from "vue";
import { panelBase } from "./panelBase";
import { readRecoveryProgressLinks, recoveryProgressPath, recoveryProgressStoragePrefix, type RecoveryProgressLink } from "./recoveryProgressLinks";

// Works before login and without Core. Only an explicit click reads this
// tab's own progress namespace; no API, login, restore or storage mutation.
const available=ref(false),open=ref(false),owners=ref<string[]>([]),owner=ref(""),links=ref<RecoveryProgressLink[]>([]),error=ref("");
const entry=panelBase(),prefix=recoveryProgressStoragePrefix(entry);
function ownerKeys(){
  const values:string[]=[];
  for(let i=0;i<sessionStorage.length;i++){
    const key=sessionStorage.key(i);
    if(key?.startsWith(prefix)){
      const actor=key.slice(prefix.length);
      if(actor && actor.length<=80)values.push(actor);
    }
  }
  return [...new Set(values)].sort();
}
function show(){
  error.value="";links.value=[];open.value=true;
  try{owners.value=ownerKeys();owner.value=owners.value[0]??"";if(!owners.value.length)error.value="本标签页未找到此面板入口的恢复进度记录。";}
  catch{error.value="本标签页记录暂不可读取。请使用此前保存的原任务进度链接。";}
}
function read(){
  links.value=[];error.value="";
  try{
    if(!owners.value.includes(owner.value))throw Error("请先核对记录归属");
    const raw=sessionStorage.getItem(prefix+owner.value);
    if(raw===null)throw Error("原记录已不在本标签页中，请使用此前保存的链接");
    links.value=readRecoveryProgressLinks(raw,owner.value);
    if(!links.value.length)error.value="该归属尚无保存的进度链接。";
  }catch(e){error.value=e instanceof Error?e.message:"原进度记录不可核对，未替换链接";}
}
onMounted(()=>{try{available.value=ownerKeys().length>0;}catch{available.value=true;}});
</script>
<template>
  <aside v-if="available" class="local-recovery-progress" aria-label="本标签页恢复进度">
    <button v-if="!open" type="button" @click="show">查看本标签页恢复进度</button>
    <template v-else>
      <div class="local-progress-title"><strong>本标签页恢复进度</strong><button type="button" @click="open=false;links=[]">收起</button></div>
      <p>面板服务暂不可用时仍可读取本页保留的链接。这些记录不是登录状态；只能查看进度，不能启动恢复或取得管理员权限。请勿转发链接。</p>
      <label>记录归属<select v-model="owner" aria-label="恢复进度记录归属" @change="links=[];error='' "><option v-for="name in owners" :key="name" :value="name">{{name}}</option></select></label>
      <button type="button" :disabled="!owner" @click="read">读取所选记录</button>
      <p v-if="error" role="alert">{{error}}</p>
      <ul><li v-for="link in links" :key="link.id"><code>{{link.id}}</code><a :href="entry+recoveryProgressPath(link)" rel="noreferrer">查看原任务进度</a></li></ul>
      <small>读取不提交任何请求。记录仅在本标签页保留；链接是否仍有效由服务器核验。</small>
    </template>
  </aside>
</template>
<style scoped>
.local-recovery-progress{position:fixed;right:20px;bottom:20px;z-index:1000;max-width:calc(100vw - 32px);width:max-content;box-sizing:border-box;background:var(--panel-surface,#fff);color:var(--panel-text,#14263d);border:1px solid var(--panel-border,#dce4ec);border-radius:7px;padding:12px;box-shadow:0 4px 18px #13263c12;font-size:13px}.local-recovery-progress:has(.local-progress-title){width:420px;max-height:calc(100vh - 40px);overflow:auto}.local-recovery-progress button{font:inherit;color:var(--panel-primary,#00ad58);background:transparent;border:1px solid var(--panel-border,#dce4ec);border-radius:4px;padding:7px 10px;cursor:pointer}.local-recovery-progress button:disabled{opacity:.5;cursor:default}.local-progress-title{display:flex;align-items:center;justify-content:space-between;gap:12px}.local-recovery-progress p,.local-recovery-progress small{line-height:1.6}.local-recovery-progress label{display:flex;gap:8px;align-items:center;margin:10px 0}.local-recovery-progress select{flex:1;min-width:0;max-width:100%;padding:5px;background:var(--panel-surface,#fff);color:inherit;border:1px solid var(--panel-border,#dce4ec);border-radius:4px}.local-recovery-progress ul{padding:0;list-style:none}.local-recovery-progress li{padding:8px 0;border-top:1px solid var(--panel-border,#dce4ec)}.local-recovery-progress code{display:block;overflow-wrap:anywhere;margin-bottom:6px;font-size:12px}.local-recovery-progress a{color:var(--panel-primary,#00ad58)}
</style>
