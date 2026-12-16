<script setup lang="ts">
import { ref } from "vue";
import { ElMessageBox } from "element-plus";
type Limits={enabled:boolean;concurrent:number;per_ip:number;rate_kb:number};
type Plan={id:string;name:string;limits:Limits;disk_mib:number;updated?:string};
type Inventory={revision:number;rows:Plan[]};
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;limits:Limits;disabled:boolean}>();
const emit=defineEmits<{use:[limits:Limits,disk:number]}>();
const plans=ref<Inventory>(),draft=ref<Plan>(),loading=ref(false),error=ref("");
const path="/site-packages";
async function refresh(){
 if(loading.value)return;
 loading.value=true;error.value="";plans.value=undefined;
 try{plans.value=await props.api<Inventory>(path)}
 catch(e){error.value=e instanceof Error?e.message:"资源包读取失败"}
 finally{loading.value=false}
}
function edit(p?:Plan){
 draft.value=p?{...p,limits:{...p.limits}}:{id:"",name:"",limits:{...props.limits,enabled:true},disk_mib:0};
 error.value="";
}
async function save(p:Plan,remove=false){
 if(!plans.value||loading.value||props.disabled)return;
 const revision=plans.value.revision;
 loading.value=true;error.value="";
 try{
  if(remove){
   try{await ElMessageBox.confirm("删除资源包「"+p.name+"」？已应用的网站保留现有参数。","删除资源包",{confirmButtonText:"确认删除",cancelButtonText:"取消",type:"warning"})}
   catch{return}
  }
  plans.value=await props.api<Inventory>(path,"POST",{revision,action:remove?"delete":p.id?"edit":"add",package:p});
  draft.value=undefined;
 }catch(e){error.value=e instanceof Error?e.message:"结果未确认，请刷新列表"}
 finally{loading.value=false}
}
void refresh();
</script>
<template>
 <section class="site-packages" aria-label="自定义资源包">
  <div class="plan-actions">
   <strong>自定义资源包</strong>
   <el-button :disabled="!plans||disabled||loading||!!draft" @click="edit()">新建资源包</el-button>
   <el-button :disabled="loading||!!draft" @click="refresh">刷新列表</el-button>
  </div>
  <p>资源包可跨站复用。修改模板不影响已应用的网站。流量参数和磁盘配额分别保存。</p>
  <el-alert v-if="error" type="error" :title="error" :closable="false"/>
  <el-form v-if="draft" :disabled="loading||disabled" label-position="top" class="plan-editor" @submit.prevent>
   <el-form-item label="名称"><el-input v-model.trim="draft.name" aria-label="资源包名称" maxlength="32"/></el-form-item>
   <el-form-item label="并发连接"><el-input-number v-model="draft.limits.concurrent" aria-label="资源包并发" :min="1" :max="65535" :precision="0"/></el-form-item>
   <el-form-item label="单 IP 并发"><el-input-number v-model="draft.limits.per_ip" :min="1" :max="65535" :precision="0"/></el-form-item>
   <el-form-item label="单请求速率 (KB/s)"><el-input-number v-model="draft.limits.rate_kb" :min="1" :max="1048576" :precision="0"/></el-form-item>
   <el-form-item label="磁盘 MiB（0 跳过）"><el-input-number v-model="draft.disk_mib" :min="0" :max="104857600" :precision="0"/></el-form-item>
   <div class="plan-actions"><el-button type="primary" :disabled="!draft.name.trim()||!draft.limits.concurrent||!draft.limits.rate_kb||!draft.limits.per_ip||draft.disk_mib==null" @click="save(draft)">保存资源包</el-button><el-button @click="draft=undefined;error=''">取消</el-button></div>
  </el-form>
  <el-table v-if="plans?.rows.length" :data="plans.rows" max-height="310" row-key="id">
   <el-table-column prop="name" label="名称" min-width="125"/>
   <el-table-column label="总并发 / 单 IP" min-width="126"><template #default="{row}">{{row.limits.concurrent}} / {{row.limits.per_ip}}</template></el-table-column>
   <el-table-column prop="limits.rate_kb" label="速率 KB/s" width="110"/>
   <el-table-column label="磁盘 MiB" width="112"><template #default="{row}">{{row.disk_mib||"跳过"}}</template></el-table-column>
   <el-table-column label="操作" width="170"><template #default="{row}">
    <el-button link type="primary" :disabled="loading||disabled||!!draft" @click="emit('use',{...row.limits},row.disk_mib)">填入</el-button>
    <el-button link :disabled="loading||disabled||!!draft" @click="edit(row)">编辑</el-button>
    <el-button link :disabled="loading||disabled||!!draft" @click="save(row,true)">删除</el-button>
   </template></el-table-column>
  </el-table>
  <p v-else-if="!error&&!draft">{{loading?"正在读取":"暂无自定义资源包"}}</p>
 </section>
</template>
<style scoped>
.site-packages{margin:12px 0;font-variant-numeric:tabular-nums}
.site-packages p{font-size:13px;color:var(--el-text-color-secondary)}
.plan-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.plan-editor{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:0 12px}
.plan-editor :deep(.el-input-number){width:100%}
</style>
