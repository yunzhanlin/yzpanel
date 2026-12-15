<script setup lang="ts">
import ApacheService from "./ApacheService.vue";
import ApacheMonitor from "./ApacheMonitor.vue";
import {computed,ref} from "vue";
import {parseApacheRuntimeStatus,type ApacheRuntimeStatus as Status} from "./apacheRuntime";
import {randomId} from "./randomId";
import {apacheBodyBuildInventory,type ApacheBodyBuild} from "./apacheBodyBuild";
type API=<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>;
const props=defineProps<{api:API;onJob:(id:string)=>unknown;onInstall:()=>unknown}>();
const visible=ref(false),tab=ref("load"),busy=ref(false),known=ref(false),error=ref(""),status=ref<Status>(),engines=ref<ApacheBodyBuild[]>([]),engine=ref(""),pending=ref("");
const serviceBusy=ref(false);
const candidates=computed(()=>engines.value.filter(row=>row.state==="ready"&&row.apache_version==="2.4.71"&&(status.value?.waf_version!=="2.5.1"||row.native_cc_version==="1.1.0")));
const selectionReady=computed(()=>status.value?.target_installed&&status.value.service_state==="active"&&status.value.selected_id==="apache-2.4.68"&&status.value.running_id===status.value.selected_id&&(!status.value.native_engine_required||candidates.value.some(row=>row.job_id===engine.value)));

async function refresh(){
 if(busy.value)return;busy.value=true;known.value=false;error.value="";
 try{
  const actual=parseApacheRuntimeStatus(await props.api<unknown>("/runtimes/apache"));
  const next:ApacheBodyBuild[]=[];
  if(actual.native_engine_required){const inventory=await props.api<unknown>("/software/apache-waf/body-engines");if(!apacheBodyBuildInventory(inventory))throw Error("完整兼容引擎库存不能核实");next.push(...inventory.entries)}
  status.value=actual;engines.value=next;known.value=true;
  if(!pending.value&&!candidates.value.some(row=>row.job_id===engine.value))engine.value="";
 }catch(e){error.value=(e as Error).message}finally{busy.value=false}
}
async function open(){tab.value=pending.value?"versions":"load";visible.value=true;await refresh()}
async function activate(){
 if(serviceBusy.value||busy.value||!known.value||!selectionReady.value)return;
 busy.value=true;error.value="";pending.value ||= randomId().replace(/-/g, "");
 try{
  const result=await props.api<{job_id:string}>("/runtimes/apache/switch","POST",{release_id:"apache-2.4.71",engine_job_id:status.value?.native_engine_required?engine.value:""},pending.value);
  if(!result||!/^[a-f0-9]{32}$/.test(result.job_id))throw Error("原任务响应无法核实");
  pending.value="";visible.value=false;await props.onJob(result.job_id);
 }catch(e){error.value=`提交未确认：${(e as Error).message}。再次点击沿用原请求标识核对，不另建切换。`}finally{busy.value=false}
}
defineExpose({open});
</script>
<template>
 <el-dialog v-model="visible" title="Apache 管理" width="min(940px,96vw)" :close-on-click-modal="!busy&&!serviceBusy" :close-on-press-escape="!serviceBusy" :show-close="!serviceBusy">
  <div class="apache-runtime-manager app-management-surface">
   <div v-if="known&&status" class="service-state">
    <el-tag :type="status.service_state==='active'?'success':'warning'">{{status.service_state==='active'?'运行中':status.service_state==='inactive'?'已停止':'异常'}}</el-tag>
    <strong>{{status.running_id||'未运行'}}</strong>
    <span>WAF {{status.waf_version||'未安装'}}</span>
   </div>
   <el-alert v-if="error" type="error" :title="error" :closable="false"/>
   <p v-if="!known" role="status">{{busy?'正在核对实际可执行程序与配置':'实际运行版本尚未核实'}}</p>
   <el-tabs v-model="tab" :before-leave="() => !serviceBusy">
    <el-tab-pane label="服务" name="service">
     <ApacheService v-if="visible&&tab==='service'" :api="api" @busy="serviceBusy=$event" @changed="refresh"/>
    </el-tab-pane>
    <el-tab-pane label="负载状态" name="load">
     <ApacheMonitor v-if="visible&&tab==='load'&&known" :api="api"/>
    </el-tab-pane>
    <el-tab-pane label="配置文件" name="config">
     <ApacheMonitor v-if="visible&&tab==='config'&&known" :api="api" view="config"/>
    </el-tab-pane>
    <el-tab-pane label="错误日志" name="errors">
     <ApacheMonitor v-if="visible&&tab==='errors'&&known" :api="api" view="errors"/>
    </el-tab-pane>
    <el-tab-pane label="版本切换" name="versions">
    <p>切换会短暂重启 Apache，保留站点文件、PHP 绑定和改写规则。</p>
   <template v-if="known&&status">
    <dl><dt>配置选择</dt><dd>{{status.selected_id}}</dd><dt>实际主进程</dt><dd>{{status.running_id||'未运行'}} · {{status.service_state}}</dd><dt>推荐版本</dt><dd>Apache 2.4.71 · {{status.target_installed?'已完整安装':'尚未安装'}}</dd></dl>
    <el-alert :type="status.activation_needed?'warning':'success'" :closable="false" :title="status.activation_needed?'当前网站尚未确认切换到推荐版本；安装记录不能代替实际进程核验':'配置与实际主进程均已使用 Apache 2.4.71'"/>
    <p v-if="!status.target_installed"><el-button :disabled="busy" @click="onInstall">从应用商店安装 Apache 更新</el-button></p>
    <template v-if="status.native_engine_required">
     <p>现有 WAF 使用原生模块。先在 Apache WAF 的引擎构建页构建 2.4.71 兼容引擎，然后明确选择；原引擎、策略和封存副本保留。</p>
     <el-select v-model="engine" aria-label="Apache 2.4.71 兼容引擎" placeholder="选择实际完整性与 ABI 已验证的构建" :disabled="busy||!!pending" style="width:100%"><el-option v-for="row in candidates" :key="row.job_id" :value="row.job_id" :label="`Apache ${row.apache_version} · ${row.native_cc_version||'仅请求体'} · ${row.job_id}`"/></el-select>
     <p v-if="!candidates.length">当前没有匹配的新引擎，未降低原防护能力或复用旧版 ABI。</p>
    </template>
    <p>切换前后核对完整域名、实际二进制、配置与防护生效状态。失败时恢复原程序和完整配置；未完成的原任务保留，读取回执不会再次重启服务。</p>
   </template>
    </el-tab-pane>
   </el-tabs>
  </div>
  <template #footer><el-button :disabled="busy||serviceBusy" @click="visible=false">关闭</el-button><el-button :disabled="busy||serviceBusy" @click="refresh">核对实际版本</el-button><el-button v-if="tab==='versions'" type="primary" :loading="busy" :disabled="!known||!selectionReady" @click="activate">{{pending?'核对原切换请求':'切换网站到 2.4.71'}}</el-button></template>
 </el-dialog>
</template>
<style scoped>
.service-state{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:10px}
.apache-runtime-manager{font-size:14px;line-height:1.7}.apache-runtime-manager p{margin:14px 0}.apache-runtime-manager dl{display:grid;grid-template-columns:110px 1fr;gap:8px;padding:16px;background:var(--el-fill-color-light);border-radius:8px}.apache-runtime-manager dt{color:var(--el-text-color-secondary)}.apache-runtime-manager dd{margin:0;overflow-wrap:anywhere}@media(max-width:500px){.apache-runtime-manager dl{grid-template-columns:1fr;gap:2px}.apache-runtime-manager dd{margin-bottom:10px}}
</style>
