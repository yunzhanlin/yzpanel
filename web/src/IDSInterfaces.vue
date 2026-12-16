<script setup lang="ts">
import {computed, onBeforeUnmount, ref} from "vue";
type Device={name:string;up:boolean;default:boolean;rx:number;tx:number;in_bps:number|null;out_bps:number|null};
type Sample={sampled:number;interval:number;rows:Device[]|null};
const columns=[{key:"in_bps",label:"接收速率",rate:true},{key:"out_bps",label:"发送速率",rate:true},{key:"rx",label:"累计接收",rate:false},{key:"tx",label:"累计发送",rate:false}];
const props=defineProps<{api:<T>(path:string)=>Promise<T>;disabled?:boolean}>();
const emit=defineEmits<{select:[name:string]}>();
const sample=ref<Sample>(),busy=ref(false),error=ref(""),selected=ref("");
const now=ref(Date.now());
const stale=computed(()=>!sample.value?.sampled||Math.abs(now.value/1000-sample.value.sampled)>120);
function bytes(value:number|null,rate=false){
 if(value==null||!Number.isFinite(value)||value<0||(rate&&stale.value))return "—";
 const i=Math.min(5,Math.floor(Math.log2(Math.max(value,1))/10));
 return (value/1024**i).toFixed(i?2:0)+" "+["B","KiB","MiB","GiB","TiB","PiB"][i]+(rate?"/s":"");
}
async function refresh(){
 if(busy.value)return;
 busy.value=true;error.value="";
 try{sample.value=await props.api<Sample>("/software/network-threat-detection/intelligence/interfaces")}
 catch{sample.value=undefined;error.value="网卡采样读取失败"}
 finally{now.value=Date.now();busy.value=false}
}
function choose(name:string){selected.value=name;emit("select",name)}
const timer=setInterval(()=>{now.value=Date.now();if(!document.hidden)void refresh()},30000);
onBeforeUnmount(()=>clearInterval(timer));
void refresh();
</script>
<template>
 <section class="ids-interfaces" aria-label="网卡流量">
  <el-button :loading="busy" @click="refresh">刷新网卡流量</el-button>
  <span v-if="sample?.sampled">采样于 {{new Date(sample.sampled*1000).toLocaleString('zh-CN')}} · {{stale?'采样已过期':sample.interval?sample.interval+' 秒平均速率':'等待连续采样'}}</span>
  <el-table :data="sample?.rows||[]" max-height="320" :empty-text="error||(busy?'正在读取':'暂无网卡采样')">
   <el-table-column label="网卡" min-width="152"><template #default="{row}">{{row.name}} {{row.default?'· 默认路由':''}}</template></el-table-column>
   <el-table-column label="链路" width="78"><template #default="{row}">{{row.up?'已连接':'断开'}}</template></el-table-column>
   <el-table-column v-for="col in columns" :key="col.key" :label="col.label" min-width="130" align="right"><template #default="{row}">{{bytes(row[col.key],col.rate)}}</template></el-table-column>
   <el-table-column label="操作" width="115"><template #default="{row}"><el-button link type="primary" :disabled="disabled||stale||!row.up||row.name==='any'||!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/.test(row.name)" @click="choose(row.name)">填入接口</el-button></template></el-table-column>
  </el-table>
  <p v-if="selected" role="status">已填入 {{selected}}，尚未保存或启动采集。</p>
 </section>
</template>
<style scoped>
.ids-interfaces{margin:12px 0;font-variant-numeric:tabular-nums}
.ids-interfaces>span{margin-left:10px;color:var(--el-text-color-secondary)}
.ids-interfaces :deep(.el-table){margin-top:10px}
</style>
