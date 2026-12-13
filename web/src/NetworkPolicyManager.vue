<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessage, ElMessageBox, ElSelectV2 } from "element-plus";
import "element-plus/es/components/select-v2/style/css";
import { formatPanelDateTime } from "./panelTime";

type Forward = {protocol:string;port:number;destination:number;source:string;target:string;enabled:boolean};
type Block = {protocol:string;ports:string;places:string[];enabled:boolean};
type Policy = {revision:number;forwards:Forward[];blocks:Block[]};
type State = {policy:Policy;loaded:boolean;pending:boolean;change_id?:string;deadline?:number;preview?:string;digest?:string};
type Catalogue = {countries:string[];regions:{id:string;province:string;city?:string}[];release:string};
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;kind:string}>();
const emit=defineEmits<{changed:[]}>();
const base="/security/network/";
const state=ref<State>(), catalogue=ref<Catalogue>(), error=ref(""), busy=ref(false), query=ref("");
const forwarding=computed(()=>props.kind==="forward");
const editing=ref(false), editRevision=ref(-1), index=ref(-1), targetType=ref("local");
const fresh=():Forward=>({protocol:"tcp",port:18080,destination:8080,source:"",target:"",enabled:true});
const freshBlock=():Block=>({protocol:"both",ports:"",places:[],enabled:true});
const forward=ref(fresh()), block=ref(freshBlock());
const mode=ref("country"), allPorts=ref(false);
const options=computed(()=>{
  if(!catalogue.value)return [];
  const names=new Intl.DisplayNames(["zh-CN"],{type:"region"});
  return [...catalogue.value.countries.map(code=>({value:code,label:names.of(code)+" · "+code,mode:"country"})),
    ...catalogue.value.regions.map(r=>({value:r.id,label:r.province+(r.city?" · "+r.city:""),mode:r.city?"city":"province"}))];
});
const names=computed(()=>new Map(options.value.map(o=>[o.value,o.label])));
const label=(b:Block)=>b.places.map(id=>names.value.get(id)||id).join("、");
const rows=computed(()=>{
  const p=state.value?.policy;
  const term=query.value.toLowerCase().trim();
  return (forwarding.value?p?.forwards:p?.blocks)?.map((r,i)=>({r,i})).filter(({r})=>
    ("source" in r?[r.source,r.target||"本机",r.port,r.destination,r.protocol]:[label(r),r.ports,r.protocol])
      .some(value=>String(value).toLowerCase().includes(term)))||[];
});
const locked=computed(()=>busy.value||!state.value||state.value.pending);
let timer:ReturnType<typeof setTimeout>|undefined;
let disposed=false;
onBeforeUnmount(()=>{disposed=true;clearTimeout(timer)});
async function read(){
  if(busy.value||disposed)return;
  clearTimeout(timer);
  busy.value=true;
  error.value="";
  try{
    const data=await props.api<State>(base+"status");
    if(!Number.isSafeInteger(data.policy?.revision))throw Error("网络策略版本无效");
    data.policy.forwards??=[];
    data.policy.blocks??=[];
    state.value=data;
    if(data.pending&&!disposed)timer=setTimeout(read,4000);
    if(!forwarding.value&&!catalogue.value)catalogue.value=await props.api<Catalogue>(base+"places");
  }catch(e){error.value=(e as Error).message;state.value=undefined}
  finally{busy.value=false}
}
onMounted(read);
function edit(i=-1){
  if(locked.value)return;
  index.value=i;
  editRevision.value=state.value!.policy.revision;
  const p=state.value!.policy;
  forward.value=forwarding.value&&i>=0?{...p.forwards[i]}:fresh();
  targetType.value=forward.value.target?"remote":"local";
  block.value=!forwarding.value&&i>=0?JSON.parse(JSON.stringify(p.blocks[i])):freshBlock();
  allPorts.value=block.value.ports==="*";
  mode.value=options.value.find(o=>o.value===block.value.places[0])?.mode||"country";
  editing.value=true;
}
function describe(r:Forward|Block){
  return "source" in r ? r.protocol.toUpperCase()+" "+r.port+" → "+(r.target||"本机")+":"+r.destination+" · "+r.source
    : label(r)+" · "+r.protocol.toUpperCase()+" "+r.ports;
}
async function stage(action:"save"|"delete"|"toggle",i=index.value){
  if(locked.value)return;
  const kind=props.kind;
  const policy:Policy=JSON.parse(JSON.stringify(state.value!.policy));
  if(action==="save" && policy.revision!==editRevision.value){
    editing.value=false;
    ElMessage.warning("策略版本已变化，请重新选择规则");
    return;
  }
  const list:(Forward|Block)[]=forwarding.value?policy.forwards:policy.blocks;
  const before=list[i];
  let item=before;
  if(action==="delete")list.splice(i,1);
  if(action==="toggle"){item={...before,enabled:!before.enabled};list[i]=item}
  if(action==="save"){
    item=forwarding.value?{...forward.value,source:forward.value.source.trim(),target:targetType.value==="local"?"":forward.value.target.trim()}
      :{...block.value,places:[...block.value.places].sort(),ports:allPorts.value?"*":block.value.ports.trim()};
    if(i<0)list.push(item);else list[i]=item;
  }
  const verb=action==="delete"?"删除":action==="toggle"?(item.enabled?"启用":"停用"):i<0?"添加":"修改";
  busy.value=true;
  try{
    const preview=await props.api<State>(base+"preview","POST",{policy});
    if(disposed||props.kind!==kind)return;
    if(!preview.digest||!preview.preview)throw Error("未取得候选策略校验结果");
    const msg=verb+" "+describe(item)+(action==="save" && !item.enabled?"（停用）":"")+"\n\n"+preview.preview.trim()+"\n\n应用后须在 45 秒内从新连接确认，否则自动恢复。";
    await ElMessageBox.confirm(msg,"网络策略校验通过",{customClass:"network-confirm",confirmButtonText:"应用并计时",cancelButtonText:"取消",type:"warning"});
    if(disposed||props.kind!==kind)return;
    await props.api(base+"apply","POST",{policy,digest:preview.digest});
    editing.value=false;
    emit("changed");
  }catch(e){if(e==="cancel"||e==="close")return;ElMessage.error((e as Error).message)}
  finally{busy.value=false;if(!disposed)await read()}
}
async function finish(op:"confirm"|"rollback"){
  if(!state.value?.change_id||busy.value)return;
  busy.value=true;
  try{
    await props.api(base+op,"POST",{change_id:state.value.change_id});
    ElMessage.success(op==="confirm"?"已确认网络策略":"已恢复原策略");
    emit("changed");
  }catch(e){ElMessage.error((e as Error).message)}
  finally{busy.value=false;await read()}
}
</script>
<template>
 <section class="network-policy" :aria-busy="busy">
  <div class="network-tools">
   <el-button type="primary" :disabled="locked" @click="edit()">{{ forwarding?'添加端口转发':'添加地区规则' }}</el-button>
   <el-button :loading="busy && !editing" @click="read">刷新策略</el-button>
   <span v-if="state">版本 {{state.policy.revision}} · {{state.pending?'待确认':state.loaded?'网络规则表已加载':'未检测到网络规则表'}}</span>
   <el-input v-model="query" clearable :placeholder="forwarding?'端口、来源或目标':'地区、端口或协议'" aria-label="搜索网络策略"/>
  </div>
  <p>端口转发和地区封禁独立于系统防火墙开关，两页共用同一策略版本。</p>
  <el-alert v-if="error" type="error" :title="error" :closable="false"/>
  <el-alert v-if="state?.pending" type="warning" :closable="false" title="存在待确认的防火墙变更">
   <template v-if="state.change_id">
    <p>请核对新连接，确认期限 {{formatPanelDateTime((state.deadline||0)*1000)}}</p>
    <el-button type="warning" :disabled="busy" @click="finish('confirm')">确认新连接可访问</el-button>
    <el-button :disabled="busy" @click="finish('rollback')">立即恢复</el-button>
   </template>
  </el-alert>
  <p v-if="forwarding">仅处理进入本机的 IPv4 新连接。跨主机转发需要内网目标、指定来源和系统 IPv4 转发。请另行核对目标端口访问策略。</p>
  <p v-else>按源 IP 匹配 TCP / UDP 新连接，先于端口转发执行。管理端口保留。IP 归属地可能存在偏差。<a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">DB-IP Lite</a> {{catalogue?.release}} · CC BY 4.0</p>
  <el-table v-if="state" :data="rows" :empty-text="query?'没有匹配的规则':'暂无规则'" max-height="510">
   <el-table-column v-if="forwarding" label="入口端口" prop="r.port" min-width="100"/>
   <el-table-column v-else label="国家 / 地区" min-width="200"><template #default="{row}">{{label(row.r)}}</template></el-table-column>
   <el-table-column label="协议" width="88"><template #default="{row}">{{row.r.protocol==='both'?'TCP/UDP':row.r.protocol.toUpperCase()}}</template></el-table-column>
   <el-table-column v-if="forwarding" label="来源网段" prop="r.source" min-width="158"/>
   <el-table-column v-if="forwarding" label="目标地址与端口" min-width="164"><template #default="{row}">{{row.r.target||'本机'}}:{{row.r.destination}}</template></el-table-column>
   <el-table-column v-else label="封禁端口" min-width="130"><template #default="{row}">{{row.r.ports==='*'?'全部':row.r.ports}}</template></el-table-column>
   <el-table-column label="状态" width="86"><template #default="{row}"><el-tag :type="row.r.enabled?'success':'info'">{{row.r.enabled?'启用':'停用'}}</el-tag></template></el-table-column>
   <el-table-column label="操作" width="158" fixed="right"><template #default="{row}">
    <el-button link type="primary" :disabled="locked" @click="edit(row.i)">编辑</el-button>
    <el-button link :disabled="locked" @click="stage('toggle',row.i)">{{row.r.enabled?'停用':'启用'}}</el-button>
    <el-button link type="danger" :disabled="locked" @click="stage('delete',row.i)">删除</el-button>
   </template></el-table-column>
  </el-table>
  <el-dialog top="5vh" v-model="editing" :title="(index<0?'添加':'编辑')+(forwarding?'端口转发':'地区规则')" width="min(570px,94vw)" :close-on-click-modal="false" destroy-on-close>
   <el-form label-position="top" :disabled="busy">
    <template v-if="forwarding">
     <el-form-item label="转发目标"><el-radio-group v-model="targetType"><el-radio-button value="local">本机</el-radio-button><el-radio-button value="remote">内网主机</el-radio-button></el-radio-group></el-form-item>
     <el-form-item label="协议"><el-radio-group v-model="forward.protocol"><el-radio-button value="tcp">TCP</el-radio-button><el-radio-button value="udp">UDP</el-radio-button></el-radio-group></el-form-item>
     <el-form-item label="入口端口"><el-input-number v-model="forward.port" aria-label="入口端口" :min="1" :max="65535" :precision="0" :controls="false"/></el-form-item>
     <el-form-item label="来源 IPv4 网段"><el-input v-model="forward.source" placeholder="例如 192.0.2.0/24"/><el-button v-if="targetType==='local'" link @click="forward.source='0.0.0.0/0'">填入全部 IPv4 来源</el-button></el-form-item>
     <el-form-item v-if="targetType==='remote'" label="内网目标 IPv4"><el-input v-model="forward.target" placeholder="例如 10.0.0.2"/></el-form-item>
     <el-form-item label="目标端口"><el-input-number v-model="forward.destination" aria-label="目标端口" :min="1" :max="65535" :precision="0" :controls="false"/></el-form-item>
     <el-switch v-model="forward.enabled" active-text="启用转发"/>
    </template>
    <template v-else>
     <el-form-item label="封禁来源"><el-radio-group v-model="mode"><el-radio-button value="country">国家 / 地区</el-radio-button><el-radio-button value="province">省份</el-radio-button><el-radio-button value="city">城市</el-radio-button></el-radio-group></el-form-item>
     <el-form-item label="选择地区">
      <ElSelectV2 v-model="block.places" :options="options.filter(o=>o.mode===mode||block.places.includes(o.value))" multiple filterable :multiple-limit="16" placeholder="搜索地区，最多 16 项" aria-label="选择地区"/>
     </el-form-item>
     <el-form-item label="协议"><el-radio-group v-model="block.protocol"><el-radio-button value="both">TCP / UDP</el-radio-button><el-radio-button value="tcp">TCP</el-radio-button><el-radio-button value="udp">UDP</el-radio-button></el-radio-group></el-form-item>
     <el-form-item label="端口范围"><el-checkbox v-model="allPorts">全部端口（保留管理端口）</el-checkbox><el-input v-if="!allPorts" v-model="block.ports" placeholder="按升序填写，如 80,443,8000-8090"/></el-form-item>
     <el-switch v-model="block.enabled" active-text="启用封禁"/>
    </template>
   </el-form>
   <template #footer><el-button :disabled="busy" @click="editing=false">取消</el-button><el-button type="primary" :loading="busy" @click="stage('save')">校验并预览</el-button></template>
  </el-dialog>
 </section>
</template>
<style scoped>
.network-policy{min-width:0;font-variant-numeric:tabular-nums}
.network-tools{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.network-tools .el-button{margin:0}
.network-tools .el-input{width:min(100%,240px);margin-left:auto}
.network-policy p,.network-tools span{color:var(--panel-muted);font-size:13px;line-height:1.6}
.network-policy a{color:var(--el-color-primary)}
:global(.network-confirm .el-message-box__message){white-space:pre-wrap;overflow-wrap:anywhere;max-height:55vh;overflow:auto}
@media(max-width:700px){.network-tools .el-input{width:100%}}
</style>
