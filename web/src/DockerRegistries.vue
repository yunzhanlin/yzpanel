<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { ElMessageBox } from "element-plus";
type Entry={name:string;namespace:string;note:string;id:string;host:string;username:string;revision:string};
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>}>();
const rows=ref<Entry[]>([]), busy=ref(false), error=ref(""), notice=ref("");
const editing=ref<Entry>(), password=ref(""), repository=ref(""), tags=ref<string[]>([]);
let alive=true;
const base="/docker/registries";
async function refresh(){
  const result=await props.api<{registries:Entry[]}>(base);
  if(!Array.isArray(result.registries))throw Error("仓库列表异常");
  rows.value=result.registries;
}
function edit(row?:Entry){
  password.value="";
  editing.value=row?{...row}:{name:"",namespace:"",note:"",id:"",revision:"",host:"",username:""};
  notice.value=error.value="";
}
async function run(action:string,row?:Entry){
  if(busy.value)return;
  busy.value=true;
  error.value=notice.value="";
  tags.value=[];
  try{
    if(!row){await refresh();return;}
    if(action==="delete"){
      try{await ElMessageBox.confirm("删除 "+row.host+" 的仓库记录及凭据？本地镜像保留。","删除仓库",{confirmButtonText:"删除",cancelButtonText:"取消",type:"warning"});}
      catch{return;}
    }
    if(!alive)return;
    const saving=action==="add"||action==="edit";
    const result=await props.api<{tags?:string[];repository?:string}>(base+"/"+action,"POST",saving?
      {...row,host:row.host.trim().toLowerCase(),password:password.value}:
      {id:row.id,revision:row.revision,repository:action==="tags"?repository.value.trim():""});
    if(action==="tags"){
      tags.value=result.tags??[];
      notice.value=row.host+"/"+result.repository+" · "+(tags.value.length?"标签（最多 100 条）":"暂无标签");
    }else if(action==="check")notice.value=row.host+" · Registry V2 响应正常";
    else{
      editing.value=undefined;
      notice.value=action==="delete"?"仓库记录已删除":"仓库记录已保存";
      await refresh();
    }
  }catch(e){error.value=e instanceof Error?e.message:"仓库操作失败";}
  finally{password.value="";busy.value=false;}
}
onMounted(()=>void run("refresh"));
onUnmounted(()=>{alive=false;password.value="";});
</script>
<template>
  <section aria-label="仓库管理">
    <div class="registry-actions">
      <el-button type="primary" :disabled="busy" @click="edit()">添加仓库</el-button>
      <el-button :disabled="busy" @click="run('refresh')">刷新仓库</el-button>
      <el-input v-model="repository" :disabled="busy" placeholder="镜像名称，如 library/nginx" aria-label="仓库镜像名称" clearable/>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false"/>
    <p v-if="notice" role="status">{{notice}}</p>
    <p v-if="tags.length" class="registry-tags">{{tags.join(" · ")}}</p>
    <el-table :data="rows" empty-text="暂无仓库记录" v-loading="busy">
      <el-table-column label="仓库名" prop="name" min-width="130" show-overflow-tooltip/>
      <el-table-column label="HTTPS 仓库" prop="host" min-width="180"/>
      <el-table-column label="账号" min-width="100"><template #default="{row}">{{row.username || "匿名"}}</template></el-table-column>
      <el-table-column label="命名空间" prop="namespace" min-width="130" show-overflow-tooltip/>
      <el-table-column label="备注" prop="note" min-width="150" show-overflow-tooltip/>
      <el-table-column label="操作" fixed="right" width="265"><template #default="{row}">
        <el-button link type="primary" :disabled="busy" @click="run('check',row)">检测</el-button>
        <el-button link type="primary" :disabled="busy || !repository.trim()" @click="run('tags',row)">查询标签</el-button>
        <el-button link type="primary" :disabled="busy" @click="edit(row)">编辑</el-button>
        <el-button link type="danger" :disabled="busy" @click="run('delete',row)">删除</el-button>
      </template></el-table-column>
    </el-table>
    <el-dialog :model-value="!!editing" :title="editing?.id?'编辑仓库':'添加仓库'" append-to-body width="min(460px,94vw)" top="4vh" :close-on-click-modal="false" :show-close="!busy" :close-on-press-escape="!busy" @close="editing=undefined;password=''">
      <el-form v-if="editing" label-position="top" :disabled="busy" @submit.prevent>
        <el-form-item label="仓库域名"><el-input v-model="editing.host" placeholder="docker.io 或 registry.example.com:5000"/></el-form-item>
        <el-form-item label="仓库名"><el-input v-model="editing.name" maxlength="100" placeholder="默认使用仓库域名"/></el-form-item>
        <el-form-item label="账号（匿名访问留空）"><el-input v-model="editing.username" autocomplete="off"/></el-form-item>
        <el-form-item label="访问令牌或密码"><el-input v-model="password" type="password" autocomplete="new-password" placeholder="编辑账号时需重新填写"/></el-form-item>
        <el-form-item label="命名空间"><el-input v-model="editing.namespace" maxlength="200" placeholder="查询标签时自动补全，如 library"/></el-form-item>
        <el-form-item label="备注"><el-input v-model="editing.note" maxlength="256"/></el-form-item>
        <p>仅用于 HTTPS 仓库检测和标签查询。支持 Docker Hub 和基本认证。</p>
        <el-alert v-if="error" :title="error" type="error" :closable="false"/>
        <el-button type="primary" :disabled="!editing.host.trim() || !!editing.username!==!!password" @click="run(editing.id?'edit':'add',editing)">保存仓库</el-button>
        <el-button @click="editing=undefined;password=''">取消</el-button>
      </el-form>
    </el-dialog>
  </section>
</template>
<style scoped>
.registry-actions{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.registry-actions .el-input{max-width:300px}
.registry-tags{overflow-wrap:anywhere;max-height:120px;overflow:auto}
</style>
