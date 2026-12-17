<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { ElMessageBox } from "element-plus";

type Entry={id:string;list:string;kind:string;value:string;note:string;enabled:boolean;updated:string};
type Inventory={revision:number;rows:Entry[]};
type KEV={version:string;count:number;checked:number;stale:boolean;matches:Record<string,{vendorProject:string;product:string;dateAdded:string;requiredAction:string}>};
const onlyKEV=ref(false);
async function refreshKEV(){
 if(busy.value)return;
 busy.value=true;error.value="";
 try{await props.api(base+"intelligence/kev","POST",{confirm:"CISA KEV"})}
 catch(e){error.value=e instanceof Error?e.message:"更新失败";return}
 finally{busy.value=false}
 page.value=1;await load();
}
type Rule={sid:number;revision:number;title:string;category:string;references:string[]|null};
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;mode:string}>();
const base="/software/network-threat-detection/";
const busy=ref(false),error=ref(""),notice=ref(""),query=ref(""),kind=ref(""),status=ref("");
const inventory=ref<Inventory>(),feed=ref<{rows:Rule[];sequence:number;kev?:KEV}>(),page=ref(1);
const editing=ref<Entry>(),grant=ref<{token:string;expires:number}>();
let live=true;
onBeforeUnmount(()=>{live=false;grant.value=undefined;editing.value=undefined});
const target=ref(""),lookup=ref<Inventory & {value:string}>();
const opposite=computed(()=>new Set((inventory.value?.rows||[]).filter(r=>r.enabled&&r.list!==props.mode).map(r=>r.value)));
async function inspect(){
 if(busy.value||!target.value.trim())return;
 busy.value=true;error.value="";lookup.value=undefined;
 try{lookup.value=await props.api(base+"intelligence/lookup","POST",{value:target.value.trim()})}
 catch(e){error.value=e instanceof Error?e.message:"指标核对失败"}
 finally{busy.value=false}
}
const list=computed(()=>props.mode==="allow"?"白名单":"本地威胁指标");
const filtered=computed(()=>(inventory.value?.rows||[]).filter(r=>r.list===props.mode&&(!kind.value||r.kind===kind.value)&&(!status.value||String(r.enabled)===status.value)&&[r.value,r.note].some(v=>v.toLowerCase().includes(query.value.trim().toLowerCase()))));
const rules=computed(()=>(feed.value?.rows||[]).filter(r=>(!onlyKEV.value||r.references?.some(id=>feed.value?.kev?.matches[id]))&&[r.sid,r.title,r.category,...(r.references||[]),...(r.references||[]).map(id=>feed.value?.kev?.matches[id]?.product||"")].join(" ").toLowerCase().includes(query.value.trim().toLowerCase())));
const when=(t:string|number)=>new Date(t).toLocaleString("zh-CN",{hour12:false});
async function load(){
 if(busy.value||props.mode==="sync")return;
 busy.value=true;error.value="";notice.value="";
 try{
 if(props.mode==="rules"){
 feed.value=undefined;
 feed.value=await props.api(base+"intelligence/rules");if(!feed.value?.kev)onlyKEV.value=false;
 }else{
 inventory.value=undefined;
 inventory.value=await props.api(base+"intelligence");
 }
 }catch(e){error.value=e instanceof Error?e.message:"读取失败"}
 finally{busy.value=false}
}
const importing=ref(false),source=ref(""),lines=ref("");
async function importIntel(){
 if(!inventory.value||busy.value)return;
 const values=lines.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
 if(!source.value.trim()||!values.length||values.length>100){error.value="请填写来源和 1 至 100 条指标";return}
 const before=inventory.value;
 try{await ElMessageBox.confirm("导入 "+values.length+" 条指标并启用风险标记？已有指标保持不变。","导入情报")}catch{return}
 if(!live||busy.value)return;
 busy.value=true;error.value="";notice.value="";
 try{
 const next=await props.api<Inventory>(base+"intelligence","POST",{action:"import",revision:before.revision,list:"intel",values,note:source.value.trim()});
 const count=next.rows.length-before.rows.length;
 inventory.value=next;notice.value="新增 "+count+" 条，跳过重复 "+(values.length-count)+" 条";
 importing.value=false;lines.value="";source.value="";
 }catch(e){error.value=e instanceof Error?e.message:"导入失败"}
 finally{busy.value=false}
}
function edit(r?:Entry){
 editing.value=r?{...r}:{list:props.mode,id:"",kind:"ip",value:"",note:"",enabled:true,updated:""};
 error.value="";notice.value="";
}
async function change(action:string,r:Entry){
 if(!inventory.value||busy.value)return;
 if(action==="delete"){
 try{await ElMessageBox.confirm("删除 "+r.value+"？历史告警会保留。","删除指标",{confirmButtonText:"确认删除",cancelButtonText:"取消"})}catch{return}
 }
 if(!live||busy.value)return;
 busy.value=true;error.value="";notice.value="";
 try{
 const fields=action==="delete"?{}:action==="toggle"?{enabled:!r.enabled}:{list:r.list,kind:r.kind,value:r.value.trim(),note:r.note,enabled:r.enabled};
 inventory.value=await props.api(base+"intelligence","POST",{action,id:r.id,revision:inventory.value.revision,...fields});
 editing.value=undefined;notice.value="已保存。重新查询事件后显示最新匹配结果。";
 }catch(e){error.value=e instanceof Error?e.message:"保存失败，请刷新核对"}
 finally{busy.value=false}
}
async function authorize(action:string){
 const issue=action==="issue";
 try{await ElMessageBox.confirm(issue?"签发新的 30 分钟授权？旧授权立即失效。云控只能查询规则状态并请求一次更新。":"撤销本机 IDS 同步授权？已提交的检查会继续。","云控同步",{confirmButtonText:"确定",cancelButtonText:"取消"})}catch{return}
 if(!live||busy.value)return;
 busy.value=true;grant.value=undefined;error.value="";notice.value="";
 try{
 const reply=await props.api<{token:string;expires:number}>(base+"sync-grant","POST",{action,confirm:"IDS "+action});
 if(live&&issue)grant.value=reply;
 else notice.value="授权已撤销";
 }catch(e){error.value=e instanceof Error?e.message:"授权操作失败"}
 finally{busy.value=false}
}
void load();
</script>
<template>
<section class="ids-list" v-loading="busy">
 <el-alert v-if="error" :title="error" type="error" :closable="false"/>
 <p v-if="notice" role="status">{{notice}}</p>
 <template v-if="mode==='sync'">
  <p>云控只能查询本机规则更新状态，并请求一次签名检查。不会启动采集、切换规则或执行终端命令。</p>
  <div class="tools"><el-button type="primary" @click="authorize('issue')">签发同步授权</el-button><el-button @click="authorize('revoke')">撤销授权</el-button></div>
  <template v-if="grant"><p>授权到期 {{when(grant.expires*1000)}} · 离开页面后不再显示</p>
   <el-input aria-label="一次性同步令牌" readonly :model-value="grant.token" type="password" show-password autocomplete="off"/>
  </template>
 </template>
 <template v-else-if="mode==='rules'">
  <div class="tools">
   <el-input v-model="target" placeholder="核对 IP 或完整域名" :disabled="busy" clearable maxlength="254" @input="lookup=undefined" @keyup.enter="inspect"/>
   <el-button :disabled="!target.trim()||busy" @click="inspect">核对本地名单</el-button>
  </div>
  <div v-if="lookup" role="status">
   <p>{{lookup.value}} · 名单版本 {{lookup.revision}} · {{lookup.rows.filter(r=>r.enabled).length>1?'冲突待核对':lookup.rows.length?'匹配 '+lookup.rows.length+' 条':'无本地记录，风险未知'}}</p>
   <p v-for="hit in lookup.rows" :key="hit.id">{{hit.list==='allow'?'白名单':'威胁指标'}} · {{hit.enabled?'已启用':'已停用'}} · {{hit.note||'无备注'}} · {{when(hit.updated)}}</p>
  </div>
  <div class="tools"><el-input v-model="query" placeholder="规则 ID、名称、类别或 CVE" clearable @input="page=1"/><el-button @click="page=1;load()">刷新</el-button></div>
  <div class="tools">
   <el-button @click="refreshKEV">更新 CISA 情报</el-button>
   <el-checkbox v-model="onlyKEV" :disabled="!feed?.kev" @change="page=1">仅显示已知遭利用漏洞</el-checkbox>
  </div>
  <p v-if="feed?.kev">CISA KEV {{feed.kev.version}} · 目录 {{feed.kev.count}} 条 · 关联 {{Object.keys(feed.kev.matches).length}} 个 CVE · {{when(feed.kev.checked*1000)}} 核对{{feed.kev.stale?'，超过 24 小时未更新':''}}。关联表示规则引用，不代表本机存在该漏洞。</p>
  <p v-else>尚无可用 CISA 缓存。更新通过 HTTPS 下载公开目录，匹配在本地完成。</p>
  <template v-if="feed">
   <p>ET Open Web · 第 {{feed.sequence}} 期 · 已验签 {{feed.rows.length}} 条 · 匹配 {{rules.length}} 条。规则目录用于核对事件，不能证明当前采集已使用此版本。</p>
   <el-table :data="rules.slice((page-1)*25,page*25)" empty-text="无匹配规则" max-height="440">
    <el-table-column prop="sid" label="规则 ID" width="100"/><el-table-column prop="revision" label="修订" width="70"/>
    <el-table-column prop="title" label="检测指标" min-width="265"/><el-table-column prop="category" label="规则分类" min-width="170"/>
    <el-table-column v-if="feed.kev" label="已知遭利用漏洞" min-width="200"><template #default="{row}">
     <template v-for="id in row.references||[]" :key="id">
      <details v-if="feed.kev?.matches[id]"><summary>{{id}} · {{feed.kev.matches[id].product}}</summary>
      {{feed.kev.matches[id].vendorProject}} · 收录于 {{feed.kev.matches[id].dateAdded}}<p>{{feed.kev.matches[id].requiredAction}}</p></details>
     </template>
    </template></el-table-column>
    <el-table-column label="漏洞编号" min-width="150"><template #default="{row}">{{row.references?.join("、")||"—"}}</template></el-table-column>
   </el-table>
   <el-pagination v-model:current-page="page" :total="rules.length" :page-size="25" layout="prev, pager, next" :pager-count="5"/>
  </template>
 </template>
 <template v-else>
  <p>{{mode==='allow'?'白名单用于事件降噪。命中威胁指标的事件仍需复核，原始日志和计数不变。':'本地指标只标记风险，不自动封禁。'}} IP 匹配来源和目标。域名仅精确匹配事件中已有的主机名，不进行外部查询。</p>
  <div class="tools">
   <el-button type="primary" :disabled="!inventory||!!editing||importing" @click="edit()">添加{{list}}</el-button>
   <el-button v-if="mode==='intel'" :disabled="!inventory||!!editing||busy" @click="importing=!importing">{{importing?'取消导入':'批量导入'}}</el-button>
   <el-input v-model="query" placeholder="地址、域名或备注" clearable/>
   <el-select v-model="kind" aria-label="筛选类型"><el-option label="全部类型" value=""/><el-option label="IP" value="ip"/><el-option label="域名" value="domain"/></el-select>
   <el-select v-model="status" aria-label="筛选状态"><el-option label="全部状态" value=""/><el-option label="已启用" value="true"/><el-option label="已停用" value="false"/></el-select>
   <el-button :disabled="!!editing" @click="load">刷新</el-button>
  </div>
  <div v-if="editing" class="tools">
   <el-select v-model="editing.kind" aria-label="匹配类型"><el-option label="IP" value="ip"/><el-option label="域名" value="domain"/></el-select>
   <el-input v-model="editing.value" aria-label="匹配内容" placeholder="匹配内容" maxlength="254"/>
   <el-input v-model="editing.note" aria-label="指标备注" :placeholder="mode==='allow'?'备注':'威胁依据（必填）'" maxlength="120"/>
   <el-switch v-model="editing.enabled" active-text="启用"/>
   <el-button type="primary" :disabled="!editing.value.trim()||(mode==='intel'&&!editing.note.trim())" @click="change(editing.id?'edit':'add',editing)">保存</el-button>
   <el-button @click="editing=undefined">取消</el-button>
  </div>
  <div v-if="mode==='intel'&&importing">
   <el-input v-model="source" aria-label="情报来源" placeholder="情报来源及依据" maxlength="120"/>
   <el-input v-model="lines" type="textarea" :rows="5" aria-label="情报指标" placeholder="每行一个 IP 或域名，最多 100 条" maxlength="26000"/>
   <el-button type="primary" :disabled="busy" @click="importIntel">确认导入</el-button>
  </div>
  <el-table v-if="inventory" :data="filtered" max-height="420" empty-text="暂无匹配记录">
   <el-table-column label="类型" width="72"><template #default="{row}">{{row.kind==='ip'?'IP':'域名'}}</template></el-table-column>
   <el-table-column label="匹配内容" min-width="175"><template #default="{row}">{{row.value}} <el-tag v-if="row.enabled&&opposite.has(row.value)" type="warning">冲突待核对</el-tag></template></el-table-column>
   <el-table-column prop="note" label="备注" min-width="130"/>
   <el-table-column label="更新时间" min-width="168"><template #default="{row}">{{when(row.updated)}}</template></el-table-column>
   <el-table-column label="状态" width="88"><template #default="{row}">{{row.enabled?'已启用':'已停用'}}</template></el-table-column>
   <el-table-column label="操作" width="165"><template #default="{row}">
    <el-button link :disabled="!!editing||importing" @click="edit(row)">编辑</el-button>
    <el-button link :disabled="!!editing" @click="change('toggle',row)">{{row.enabled?'停用':'启用'}}</el-button>
    <el-button type="danger" link :disabled="!!editing" @click="change('delete',row)">删除</el-button>
   </template></el-table-column>
  </el-table>
 </template>
</section>
</template>
<style scoped>
.ids-list{min-width:0;display:grid;gap:12px;font-variant-numeric:tabular-nums}
.ids-list p{margin:0;line-height:1.65}
.tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.tools .el-input{max-width:290px;flex:1 1 168px}
.tools .el-select{width:118px}
.tools .el-button+.el-button{margin-left:0}
</style>
