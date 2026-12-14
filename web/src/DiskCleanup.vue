<script setup lang="ts">
import {computed,onBeforeUnmount,ref,watch} from 'vue'
import {ElMessageBox} from 'element-plus'
import {checkedTrashMutation,readTrashPage,validRestorePath} from './fileTrashReceipt'
import {hostBytes} from './hostDisk'
import {formatPanelDateTime} from './panelTime'
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;sites:{id:string;domain:string;name:string}[]}>()
type Item={path:string;kind:string;time:string;size?:number;id?:string;reason?:string}
type FileRow={path:string;kind:string;name:string;modified_at:string;size:number;pinned?:boolean}
const site=ref(''),folder=ref(''),days=ref(30),mode=ref('temp')
const items=ref<Item[]>([]),chosen=ref<Item[]>([]),busy=ref(false),notice=ref(''),error=ref(''),scanned=ref(false)
const selectedSite=computed(()=>props.sites.find(s=>s.id===site.value))
const purging=computed(()=>mode.value==='trash')
let epoch=0
function reset(){epoch++;items.value=[];chosen.value=[];notice.value='';error.value='';scanned.value=false}
watch([site,folder,days,mode,selectedSite],reset,{flush:'sync'})
onBeforeUnmount(reset)
async function list(token:number){
  const cutoff=Date.now()-days.value*86400000
  const root='/sites/'+site.value+'/files',path=folder.value.trim()
  const records:Item[]=[]
  if(!selectedSite.value||(!purging.value&&path&&!validRestorePath(path)))throw Error('请选择站点并填写有效相对目录')
  for(let page=1;page<=100;page++){
    if(token!==epoch)throw Error('扫描已取消')
    if(purging.value){
      const data=readTrashPage(await props.api(root+'/trash?page='+page+'&limit=20'),page)
      for(const row of data.entries)if(row.kind==='file'&&Date.parse(row.deleted_at)<cutoff)
        records.push({...row,time:row.deleted_at})
      if(page*20>=data.total)return records
    }else{
      const data=await props.api<{entries:FileRow[];total:number;page:number;path:string;truncated:boolean}>(root+'?'+new URLSearchParams({path,page:String(page),limit:'100'}))
      if(data.truncated||(data.path!==path&&!(path===''&&data.path==='.'))||data.page!==page||!Array.isArray(data.entries)||!Number.isSafeInteger(data.total))throw Error('目录清单不完整，请缩小范围')
      for(const f of data.entries){
        if(f.kind!=='file'||f.pinned||!validRestorePath(f.path)||f.path!==(path?path+'/':'')+f.name||f.name.includes('/')||!Number.isSafeInteger(f.size)||f.size<0)continue
        if(Date.parse(f.modified_at)<cutoff&&(/\.(tmp|temp|swp|swo|part)$/i.test(f.name)||f.name.endsWith('~')||/^\.DS_Store$/.test(f.name)))
          records.push({path:f.path,kind:'file',time:f.modified_at,size:f.size})
      }
      if(page*100>=data.total)return records
    }
  }
  throw Error('记录超出扫描范围')
}
async function scan(){
  reset();const token=epoch;busy.value=true
  try{
    const rows=await list(token)
    if(token===epoch){items.value=rows;scanned.value=true}
  }catch(e){if(token===epoch)error.value=(e as Error).message}
  finally{busy.value=false}
}
async function clean(){
  if(!chosen.value.length||busy.value)return
  const token=epoch,selected=[...chosen.value],target=site.value,action=purging.value?'purge':'trash'
  const title=purging.value?'永久删除回收项':'移入回收站'
  busy.value=true
  let completed=0
  try{
    await ElMessageBox.confirm([selectedSite.value?.domain,...selected.map(i=>i.path),purging.value?'永久删除后无法恢复。':'可在文件管理中恢复，清空回收项后才释放空间。'].join('\n'),title+' · '+selected.length+' 项',{type:'warning',confirmButtonText:title,cancelButtonText:'取消',customClass:'cleanup-confirm'})
    if(token!==epoch)return
    const fresh=await list(token)
    if(selected.some(i=>!fresh.some(f=>f.id===i.id&&f.path===i.path&&f.time===i.time&&f.size===i.size&&f.reason===i.reason)))throw Error('候选文件已变化，请重新扫描')
    for(const i of selected){
      if(token!==epoch)return
      const result=await props.api('/sites/'+target+'/files/action','POST',action==='purge'?{action,trash_id:i.id}:{action,path:i.path})
      checkedTrashMutation(result,action,i)
      completed++
    }
    if(token===epoch){reset();notice.value=title+'完成，共 '+completed+' 项'}
  }catch(e){
    if(token===epoch&&e!=='cancel'&&e!=='close'){reset();error.value='已确认 '+completed+' 项。'+(e as Error).message+'，请核对回收站后重扫。'}
  }finally{busy.value=false}
}
</script>
<template>
  <section class="cleanup">
    <el-radio-group v-model="mode" :disabled="busy"><el-radio-button value="temp">站点临时文件</el-radio-button><el-radio-button value="trash">过期回收项</el-radio-button></el-radio-group>
    <div class="tools">
      <el-select v-model="site" filterable placeholder="选择站点" aria-label="清理站点" :disabled="busy">
        <el-option v-for="s in sites" :key="s.id" :label="s.domain||s.name" :value="s.id"/>
      </el-select>
      <el-input v-if="!purging" v-model="folder" :disabled="busy" placeholder="相对目录，留空为站点根目录" aria-label="清理目录"/>
      <el-select v-model="days" aria-label="清理期限" :disabled="busy"><el-option v-for="n in [7,30,90,180]" :key="n" :value="n" :label="n+' 天以前'"/></el-select>
      <el-button type="primary" :disabled="!selectedSite||busy" @click="scan">扫描垃圾</el-button>
    </div>
    <p>{{purging?'按回收时间筛选普通文件及编辑副本，永久删除前请核对路径。':'仅检查当前目录下未置顶的 .tmp、.temp、.swp、.swo、.part、~ 结尾文件及 .DS_Store。请确认文件已停用。'}}</p>
    <el-alert v-if="error||notice" :type="error?'error':'success'" :title="error||notice" :closable="false"/>
    <template v-if="scanned">
      <el-table :data="items" max-height="380" empty-text="没有符合条件的文件" @selection-change="chosen=$event">
        <el-table-column type="selection" width="46" :selectable="()=>!busy"/>
        <el-table-column prop="path" label="文件路径" min-width="180"/>
        <el-table-column label="大小 / 类型" width="116"><template #default="{row}">{{purging?row.reason==='edit'?'编辑副本':'已删除文件':hostBytes(String(row.size))}}</template></el-table-column>
        <el-table-column :label="purging?'回收时间':'修改时间'" min-width="162"><template #default="{row}">{{formatPanelDateTime(row.time)}}</template></el-table-column>
      </el-table>
      <div class="tools">已选 {{chosen.length}} / {{items.length}} 项 <span v-if="!purging">{{hostBytes(String(chosen.reduce((n,r)=>n+BigInt(r.size??0),0n)))}}</span>
        <el-button :type="purging?'danger':'primary'" :disabled="busy||!chosen.length||chosen.length>50" @click="clean">{{purging?'永久删除':'移入回收站'}}</el-button>
        <small>每次最多 50 项</small>
      </div>
    </template>
  </section>
</template>
<style scoped>
.tools{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:14px 0}
.tools .el-select{width:min(180px,100%)}
.tools .el-input{width:min(250px,100%)}
p{font-size:13px;color:var(--el-text-color-secondary);line-height:1.6}
:global(.cleanup-confirm .el-message-box__message){white-space:pre-wrap;overflow-wrap:anywhere;max-height:50vh;overflow:auto}
</style>
