<script setup lang="ts">
import {computed,onMounted,onUnmounted,ref} from 'vue'
import {hostBytes} from './hostDisk'
import {formatPanelDateTime} from './panelTime'
type Row={protocol?:string;port:number;active?:number;received:number;sent:number;domain:string;address:string;revision:number;node_id:string;check:boolean;enabled:boolean;live?:number;policy:string;requests:number;errors:number;samples:number;total_ms:number;peak:number;last:number}
type Snapshot={state?:string;since:number;rows:Row[]}
const props=defineProps<{api:<T>(path:string,method?:string,body?:unknown)=>Promise<T>;alerts:boolean;stream?:boolean}>()
const emit=defineEmits<{channels:[]}>()
const snapshot=ref<Snapshot>(), query=ref(''), error=ref(''), busy=ref(false), auto=ref(!props.alerts), nodes=ref(false)
const protocol=ref('all'),sampled=ref('')
const filtered=computed(()=>snapshot.value?.rows.filter(r=>(protocol.value==="all"||r.protocol===protocol.value)&&Boolean(r.address)===(props.alerts||nodes.value) &&
  [r.domain,r.address,r.protocol,r.port].join(' ').toLowerCase().includes(query.value.trim().toLowerCase()))??[])
const policies=[['all','故障及恢复'],['failure','仅故障'],['mute','静默']]
let timer:ReturnType<typeof setInterval>
async function refresh(row?:Row,policy?:string){
  if(busy.value)return
  busy.value=true
  error.value=''
  try{
    const reply=await props.api<Snapshot>(props.stream?'/app-modules/load-balance/stream-metrics':'/app-modules/load-balance/monitor',row?'PUT':'GET',row?{node_id:row.node_id,revision:row.revision,previous:row.policy,policy}:undefined)
    if(!Array.isArray(reply.rows)||!Number.isSafeInteger(reply.since))throw Error('监控数据格式无效')
    sampled.value=new Date().toLocaleTimeString()
    snapshot.value=reply
  }catch(e){snapshot.value=undefined;error.value=(e as Error).message}
  finally{busy.value=false}
}
onMounted(()=>{void refresh();timer=setInterval(()=>{if(auto.value&&!document.hidden)void refresh()},2000)})
onUnmounted(()=>clearInterval(timer))
</script>
<template>
  <section class="balance-monitor" :aria-label="alerts?'节点告警设置':'业务统计'">
    <div class="tools">
      <el-radio-group v-if="!alerts" v-model="nodes"><el-radio-button :value="false">{{stream?'监听入口':'网站入口'}}</el-radio-button><el-radio-button :value="true">上游节点</el-radio-button></el-radio-group>
      <el-select v-if="stream" v-model="protocol" aria-label="统计协议" style="width:118px">
        <el-option label="全部协议" value="all"/><el-option label="TCP" value="tcp"/><el-option label="UDP" value="udp"/>
      </el-select>
      <el-input v-model="query" :placeholder="stream ? '搜索协议、端口或节点' : '搜索域名或节点'" clearable aria-label="搜索域名或节点"/>
      <el-checkbox v-if="!alerts" v-model="auto">每 2 秒刷新</el-checkbox>
      <el-button :loading="busy" @click="refresh()">刷新</el-button>
      <el-button v-if="alerts" @click="emit('channels')">配置推送通道</el-button>
    </div>
    <el-alert v-if="error" :title="error" type="error" :closable="false"/>
    <template v-if="snapshot">
      <p v-if="!alerts">采样时间 {{sampled}} <span v-if="stream"> · {{snapshot.state==='running'?'运行中':snapshot.state==='stopped'?'已停止':'暂无入口'}}</span></p>
      <p v-if="alerts">按入口域名和节点地址保存。触发阈值沿用入口健康检查，静默不改变流量分配。外部推送需订阅负载均衡健康变化。</p>
      <template v-else>
        <p v-if="snapshot.since">采集启动于 {{formatPanelDateTime(new Date(snapshot.since*1000).toISOString())}}，统计当前修订。<template v-if="stream">按结束的 TCP 连接或 UDP 会话计数，错误按 4xx、5xx 会话状态统计。收发方向以入口为准。</template><template v-else>错误包括 499 和 5xx。{{nodes?'重试按每次回源分别计数。':'重试按一次请求计数，回源耗时包含重试。'}}</template></p>
        <el-alert v-else title="采集器不可用" type="warning" :closable="false"/>
      </template>
      <el-table :data="filtered" max-height="480" empty-text="暂无匹配记录">
        <el-table-column label="入口 / 节点" min-width="168"><template #default="{row}"><strong>{{row.domain}}</strong><br><code v-if="stream">{{row.protocol.toUpperCase()}} :{{row.port}}</code> <code>{{row.address}}</code></template></el-table-column>
        <template v-if="alerts">
          <el-table-column label="健康检查" min-width="104"><template #default="{row}">{{row.check?'已开启':'未开启'}}</template></el-table-column>
          <el-table-column label="通知条件" min-width="160"><template #default="{row}">
            <el-select :model-value="row.policy" :disabled="busy||!row.check" :aria-label="row.address+' 通知条件'" @change="refresh(row,$event)">
              <el-option v-for="[value,label] in policies" :key="value" :label="label" :value="value"/>
            </el-select>
          </template></el-table-column>
        </template>
        <template v-else>
          <el-table-column label="实时并发" width="94"><template #default="{row}"><strong>{{row.active??'—'}}</strong></template></el-table-column>
          <el-table-column :label="stream?'会话数':'请求数'" width="90"><template #default="{row}">{{row.enabled?row.requests:'—'}}</template></el-table-column>
          <el-table-column label="错误数" width="82"><template #default="{row}">{{row.enabled?row.errors:'—'}}</template></el-table-column>
          <el-table-column v-if="!nodes&&!stream" label="当前连接" width="92"><template #default="{row}">{{row.live??'—'}}</template></el-table-column>
          <el-table-column label="并发峰值" width="94"><template #default="{row}">{{row.enabled&&row.requests?row.peak:'—'}}</template></el-table-column>
          <el-table-column v-if="stream" label="接收 / 发送" min-width="128"><template #default="{row}">{{row.enabled?hostBytes(String(row.received))+' / '+hostBytes(String(row.sent)):'—'}}</template></el-table-column>
          <el-table-column :label="stream?'平均连接耗时':'平均回源'" min-width="110"><template #default="{row}">{{row.enabled&&row.samples?(row.total_ms/row.samples).toFixed(1)+' ms':'—'}}</template></el-table-column>
          <el-table-column label="上次访问" min-width="150"><template #default="{row}">{{row.enabled?row.last?formatPanelDateTime(new Date(row.last).toISOString()):'暂无记录':'未采集'}}</template></el-table-column>
        </template>
      </el-table>
      <p v-if="!alerts">实时并发按 Nginx 已连接的回源套接字采样，共用节点无法区分或采样不可用时显示“—”。<span v-if="!stream">当前连接含入口空闲连接。</span>峰值按最近 512 条完成记录估算。执行器重启后重新计数，日志丢失可能导致少计。旧入口需核对配置并重新保存，TCP/UDP 需勾选采集业务统计。</p>
    </template>
  </section>
</template>
<style scoped>
.tools{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.tools .el-input{width:min(210px,100%)}
.tools .el-button{margin:0}
.balance-monitor{font-variant-numeric:tabular-nums}
p{font-size:13px;line-height:1.6;color:var(--el-text-color-secondary)}
</style>
