<script setup lang="ts">
import {computed,onBeforeUnmount,ref,watch} from 'vue'
import {ElMessageBox} from 'element-plus'
import {hostBytes} from './hostDisk'
import {formatPanelDateTime} from './panelTime'
type Candidate={id:string;path:string;size:number;modified:number}
type Result={files:Candidate[];limited:boolean;removed:number;skipped:number;bytes:number}
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>}>()
const categories=[
  {id:'apt',label:'软件包缓存',help:'仅扫描 APT 下载目录中的 .deb 安装包。不会卸载软件。'},
  {id:'temp',label:'Nginx 临时文件',help:'仅扫描面板管理的请求体、代理及 FastCGI、uWSGI、SCGI 临时目录中的数字临时文件。'},
  {id:'web',label:'归档日志',help:'仅扫描 Nginx、Apache 和面板网关的 access.log.N.gz、error.log.N.gz。保留当前日志和站点独立日志。'}
]
const category=ref('apt'),days=ref(30),busy=ref(false),message=ref(''),error=ref('')
const report=ref<Result>(),selected=ref<Candidate[]>([])
const total=computed(()=>hostBytes(String(selected.value.reduce((sum,row)=>sum+BigInt(row.size),0n))))
let epoch=0
function reset(){epoch++;report.value=undefined;selected.value=[];message.value='';error.value=''}
watch([category,days],reset,{flush:'sync'})
onBeforeUnmount(reset)
async function run(apply:boolean){
  if(busy.value||apply&&(!selected.value.length||selected.value.length>50))return
  const id=epoch, rows=apply?[...selected.value]:[]
  const input={category:category.value,days:days.value,ids:rows.map(row=>row.id),confirm:apply?'DELETE':''}
  busy.value=true;message.value='';error.value=''
  try{
    if(apply)await ElMessageBox.confirm([...rows.map(r=>r.path),'永久删除后无法恢复。'].join('\n'),'永久删除 '+rows.length+' 项 · '+total.value,{type:'warning',customClass:'system-cleanup-confirm',confirmButtonText:'确认永久删除',cancelButtonText:'取消'})
    if(id!==epoch)return
    report.value=undefined;selected.value=[]
    const result=await props.api<Result>('/app-modules/disk-analysis/cleanup/'+(apply?'apply':'preview'),'POST',input)
    if(id!==epoch)return
    if(!Array.isArray(result.files)||result.files.some(f=>!Number.isSafeInteger(f.size)||f.size<0||!f.path||!/^[a-f0-9]{32}$/.test(f.id)))throw Error('候选清单无效，请重新扫描')
    if(apply){
      if(result.removed+result.skipped!==rows.length)throw Error('清理结果待核对，请重新扫描')
      message.value='已删除 '+result.removed+' 项，文件大小 '+hostBytes(String(result.bytes))+'，跳过 '+result.skipped+' 项'
    }else report.value=result
  }catch(e){if(id===epoch&&e!=='cancel'&&e!=='close')error.value=(e as Error).message}
  finally{busy.value=false}
}
</script>
<template>
  <section class="system-cleanup">
    <el-radio-group v-model="category" :disabled="busy" aria-label="系统清理分类">
      <el-radio-button v-for="item in categories" :key="item.id" :value="item.id">{{item.label}}</el-radio-button>
    </el-radio-group>
    <p>{{categories.find(item=>item.id===category)?.help}} 跳过链接及近期变动的文件。</p>
    <div class="actions">
      <el-select v-model="days" aria-label="系统保留天数" :disabled="busy" style="width:160px"><el-option v-for="n in [7,30,90,180]" :key="n" :value="n" :label="'保留最近 '+n+' 天'"/></el-select>
      <el-button type="primary" :loading="busy" @click="run(false)">扫描系统垃圾</el-button>
    </div>
    <el-alert v-if="message||error" :type="error?'error':'success'" :title="error||message" :closable="false"/>
    <template v-if="report">
      <p v-if="report.limited">只展示前 500 项，清理后请重新扫描。</p>
      <el-table :data="report.files" max-height="370" row-key="id" empty-text="没有符合条件的文件" @selection-change="selected=$event">
        <el-table-column type="selection" width="44" :selectable="()=>!busy"/>
        <el-table-column prop="path" label="文件" min-width="230"/>
        <el-table-column prop="size" sortable label="大小" width="120"><template #default="{row}">{{hostBytes(String(row.size))}}</template></el-table-column>
        <el-table-column prop="modified" sortable label="修改时间" min-width="155"><template #default="{row}">{{formatPanelDateTime(new Date(row.modified*1000))}}</template></el-table-column>
      </el-table>
      <div class="actions">已选 {{selected.length}} / {{report.files.length}} 项 · {{total}}
        <el-button type="danger" :disabled="busy||!selected.length||selected.length>50" @click="run(true)">永久删除所选</el-button>
        <small>每次最多 50 项</small>
      </div>
    </template>
  </section>
</template>
<style scoped>
.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:14px 0;font-variant-numeric:tabular-nums}
p{font-size:13px;color:var(--el-text-color-secondary);line-height:1.6}
:global(.system-cleanup-confirm .el-message-box__message){white-space:pre-wrap;overflow-wrap:anywhere;max-height:50vh;overflow:auto}
</style>
