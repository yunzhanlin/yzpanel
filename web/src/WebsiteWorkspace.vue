<script setup lang="ts">
import SiteTrafficChart from './SiteTrafficChart.vue'
import {readSiteTrafficDays,type SiteTrafficSummary} from './siteTrafficChart'
import {airy} from './appearance'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { Search, Refresh, Setting, ArrowDown, VideoPlay, Sort } from '@element-plus/icons-vue';
import SoftwareLogo from './SoftwareLogo.vue';
import { websiteCapabilities, type AccessPlan } from './menuPermissions';
import { publicSiteURL, siteAddressHint } from './siteAddress';
import { sortWebsiteRows, websiteProjectMatches, websiteRootPath, type WebsiteProject, type WebsiteRow, type WebsiteSort } from './websiteWorkspace';
const props = defineProps<{
  access: AccessPlan | null; sites: WebsiteRow[]; selected: string[]; busy: (s: WebsiteRow) => boolean;
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  nginx: string; trafficSummary?:SiteTrafficSummary|null; trafficStale?:string; traffic: (s: WebsiteRow) => string;
  state: (s: WebsiteRow) => string; stateClass: (s: WebsiteRow) => string;
  tls: (s: WebsiteRow) => { label: string; kind: string };
}>();
const emit = defineEmits<{
  'update:selected': [ids: string[]]; create: []; refresh: [];
  settings: [id: string, tab?: string]; files: [site: WebsiteRow]; php: [site: WebsiteRow];
  backup: [id?: string]; toggle: [site: WebsiteRow]; archive: [site: WebsiteRow];
  overview: []; security: []; runtimes: []; archives: []; jobs: []; certificates: []; node: [];
}>();
const detailID=ref('')
const detail=computed(()=>props.sites.find(site=>site.id===detailID.value))
const detailDays=computed(()=>{
 const site=props.trafficSummary?.sites.find(s=>s.id===detailID.value)
 if(!site?.log_available||!site.days)return []
 try{return readSiteTrafficDays(site.days)}catch{return []}
})
const project = ref<WebsiteProject>('php'), query = ref(''), status = ref('all'), php = ref('all');
const page = ref(1), size = ref(10), jump = ref('1');
const sort = ref<WebsiteSort>('created'), direction = ref(-1), bulk = ref('');
const columns = ref(airy.value?['status','php','tls']:['status', 'backup', 'root', 'traffic', 'created', 'remark', 'php', 'tls']);
const columnOptions = [{id:'status',label:'状态'},{id:'backup',label:'备份'},{id:'root',label:'根目录'},{id:'traffic',label:'日流量'},{id:'created',label:'添加时间'},{id:'remark',label:'备注'},{id:'php',label:'PHP'},{id:'tls',label:'SSL证书'}];
const capabilities = computed(() => websiteCapabilities(props.access));
const visibleColumns = computed(() => columns.value.filter(id => (id !== 'backup' || capabilities.value.backups) && (id !== 'traffic' || capabilities.value.overview)));
const availableColumnOptions = computed(() => columnOptions.filter(item => (item.id !== 'backup' || capabilities.value.backups) && (item.id !== 'traffic' || capabilities.value.overview)));
const advancedAvailable = computed(() => ['certificates','backups','archive','runtimes','jobs'].some(key => capabilities.value[key as keyof typeof capabilities.value]));
const operationsAvailable = computed(() => capabilities.value.settings || capabilities.value.overview || capabilities.value.waf || capabilities.value.archive);
const backups = ref<{kind:string;target_id:string;id:string}[]>([]), backupError=ref(''), readingBackups=ref(false);
let readEpoch=0;
async function loadBackups() {
  const epoch=++readEpoch;
  if (!capabilities.value.backups) { backups.value=[];backupError.value='';readingBackups.value=false;return; }
  readingBackups.value=true; backupError.value='';
  try { const result=await props.api<{backups:typeof backups.value}>('/backups'); if(epoch===readEpoch && capabilities.value.backups) backups.value=result.backups; }
  catch(e) { if(epoch===readEpoch && capabilities.value.backups){backups.value=[];backupError.value=e instanceof Error?e.message:'备份列表读取失败';} }
  finally { if(epoch===readEpoch) readingBackups.value=false; }
}
const backupCount=(id:string)=>backups.value.filter(x=>x.kind==='site'&&x.target_id===id).length;
const filtered=computed(()=>sortWebsiteRows(props.sites.filter(s=>websiteProjectMatches(s,project.value)&&
  `${s.domain} ${s.name} ${(s.settings.domains||[]).join(' ')}`.toLowerCase().includes(query.value.trim().toLowerCase())&&
  (status.value==='all'||(s.runtime?.state||s.status)===status.value)&&
  (php.value==='all'||(php.value==='static'?!s.php_version_id:s.php_version_id===php.value))),sort.value,direction.value));
const pages=computed(()=>Math.max(1,Math.ceil(filtered.value.length/size.value)));
const rows=computed(()=>filtered.value.slice((page.value-1)*size.value,page.value*size.value));
const selectedCount=computed(()=>rows.value.filter(s=>props.selected.includes(s.id)).length);
const versions=computed(()=>[...new Set(props.sites.map(s=>s.php_version_id).filter(Boolean))].sort());
const selectedSites=computed(()=>props.sites.filter(s=>props.selected.includes(s.id)));
const bulkDisabled=computed(()=>!selectedSites.value.length||selectedSites.value.some(s=>props.busy(s))||!bulk.value);
watch([project,query,status,php,size,sort,direction],()=>{page.value=1;});
watch(pages,n=>{page.value=Math.min(page.value,n);});
watch(page,n=>{jump.value=String(n);});
watch(()=>props.sites.map(s=>s.id).join(','),()=>{emit('update:selected',props.selected.filter(id=>props.sites.some(s=>s.id===id)));void loadBackups();});
watch(() => props.access, () => { readEpoch++;backups.value=[];backupError.value='';readingBackups.value=false;bulk.value='';emit('update:selected',[]);void loadBackups(); }, {deep:true});
onMounted(loadBackups);
onUnmounted(()=>{readEpoch++;});
function selectPage(checked:boolean){if(!capabilities.value.certificates)return;const ids=new Set(props.selected);for(const row of rows.value)checked?ids.add(row.id):ids.delete(row.id);emit('update:selected',[...ids]);}
function select(id:string,checked:boolean){if(!capabilities.value.certificates)return;emit('update:selected',checked?[...new Set([...props.selected,id])]:props.selected.filter(x=>x!==id));}
function order(key:WebsiteSort){direction.value=sort.value===key?-direction.value:1;sort.value=key;}
function jumpPage(){page.value=/^\d+$/.test(jump.value)?Math.min(pages.value,Math.max(1,Number(jump.value))):page.value;jump.value=String(page.value);}
function refresh(){emit('refresh');void loadBackups();}
function advanced(command:string){const gates:Record<string,keyof typeof capabilities.value>={archives:'archive',jobs:'jobs',certificates:'certificates',runtimes:'runtimes',backup:'backups'};if(!Object.hasOwn(gates,command)||!capabilities.value[gates[command]])return;if(command==='archives')emit('archives');else if(command==='jobs')emit('jobs');else if(command==='certificates')emit('certificates');else if(command==='runtimes')emit('runtimes');else if(command==='backup')emit('backup');}
function bulkAction(){if(!capabilities.value.certificates||bulkDisabled.value)return;if(bulk.value==='ssl')emit('certificates');}
</script>
<template>
  <section class="website-workspace" aria-label="网站管理工作区">
    <div class="website-project-tabs" role="tablist" aria-label="网站项目类型">
      <button type="button" role="tab" :aria-selected="project==='php'" :class="{active:project==='php'}" @click="project='php'">PHP项目</button>
      <button v-if="!airy" type="button" role="tab" disabled title="Java 进程管理尚未接入">Java项目</button>
      <button v-if="capabilities.node" type="button" @click="emit('node')">Node项目</button>
      <button v-if="!airy" type="button" role="tab" disabled title="Go 进程管理尚未接入">Go项目</button>
      <button v-if="!airy" type="button" role="tab" disabled title="Python 进程管理尚未接入">Python项目</button>
      <button v-if="!airy" type="button" role="tab" disabled title=".NET 进程管理尚未接入">.Net项目</button>
      <button type="button" role="tab" :aria-selected="project==='proxy'" :class="{active:project==='proxy'}" @click="project='proxy'">反向代理</button>
      <button type="button" role="tab" :aria-selected="project==='html'" :class="{active:project==='html'}" @click="project='html'">HTML项目</button>
      <button v-if="!airy" type="button" role="tab" disabled title="自定义进程管理尚未接入">其他项目</button>
    </div>
    <section class="website-list-panel">
      <div class="website-toolbar">
        <div class="website-toolbar-main">
          <el-button v-if="capabilities.create&&!airy" type="primary" @click="emit('create')">添加站点</el-button>
          <el-dropdown v-if="advancedAvailable" trigger="click" @command="advanced"><el-button>高级设置<el-icon><ArrowDown/></el-icon></el-button><template #dropdown><el-dropdown-menu>
            <el-dropdown-item v-if="capabilities.certificates" command="certificates">批量部署 SSL</el-dropdown-item>
            <el-dropdown-item v-if="capabilities.backups" command="backup">网站备份</el-dropdown-item>
            <el-dropdown-item v-if="capabilities.archive" command="archives">已归档网站</el-dropdown-item>
            <el-dropdown-item v-if="capabilities.runtimes" command="runtimes">Web 服务与 PHP 版本</el-dropdown-item>
            <el-dropdown-item v-if="capabilities.jobs" command="jobs">站点任务</el-dropdown-item>
          </el-dropdown-menu></template></el-dropdown>
          <el-button v-if="capabilities.overview" @click="emit('overview')">网站统计总览</el-button>
          <el-button v-if="capabilities.security" @click="emit('security')">漏洞扫描</el-button>
          <el-button v-if="capabilities.security" @click="emit('security')">网站安全</el-button>
          <el-button v-if="capabilities.runtimes" class="website-nginx" @click="emit('runtimes')"><SoftwareLogo family="nginx"/><span>Nginx {{ nginx.match(/(?:nginx\/)?(\d+\.\d+\.\d+)/)?.[1] || nginx || '—' }}</span><el-icon><VideoPlay/></el-icon></el-button>
        </div>
        <div class="website-toolbar-search">
          <el-select v-model="status" aria-label="网站状态筛选"><el-option label="全部状态" value="all"/><el-option label="运行中" value="running"/><el-option label="已暂停" value="paused"/><el-option label="服务停止" value="service_stopped"/><el-option label="待检查" value="unknown"/><el-option label="配置中" value="provisioning"/><el-option label="需处理" value="needs_attention"/></el-select>
          <el-input v-model="query" aria-label="搜索网站" placeholder="搜索域名或备注" clearable @keyup.enter="page=1"><template #append><el-button :icon="Search" aria-label="搜索网站列表" @click="page=1"/></template></el-input>
          <el-button :icon="Refresh" aria-label="刷新网站列表" @click="refresh"/>
          <el-popover placement="bottom-end" trigger="click" :width="220"><template #reference><el-button :icon="Setting" aria-label="设置网站列表字段"/></template><div class="website-column-options"><strong>设置列表字段</strong><el-checkbox-group v-model="columns"><el-checkbox v-for="column in availableColumnOptions" :key="column.id" :value="column.id">{{column.label}}</el-checkbox></el-checkbox-group><el-select v-model="php" aria-label="PHP 版本筛选"><el-option label="全部 PHP 版本" value="all"/><el-option label="静态站点" value="static"/><el-option v-for="id in versions" :key="id" :label="id.replace('php-','PHP ')" :value="id"/></el-select></div></el-popover>
        </div>
      </div>
      <p v-if="capabilities.backups && backupError" class="website-data-warning" role="status">备份状态读取失败：{{backupError}} <button type="button" @click="loadBackups">重试</button></p>
      <div class="site-split" :class="{'site-split-open':airy&&detail}">
      <div class="website-table-scroll" role="region" aria-label="网站列表" tabindex="0"><table class="website-table">
        <thead><tr>
          <th v-if="capabilities.certificates" class="website-check"><input type="checkbox" class="list-selection-checkbox" aria-label="选择当前页网站" :disabled="!rows.length" :checked="!!rows.length&&selectedCount===rows.length" :indeterminate.prop="selectedCount>0&&selectedCount<rows.length" @change="selectPage(($event.target as HTMLInputElement).checked)"/></th>
          <th :aria-sort="sort==='domain'?(direction===1?'ascending':'descending'):'none'"><button class="website-sort" @click="order('domain')">网站名<el-icon><Sort/></el-icon></button></th>
          <th v-if="visibleColumns.includes('status')"><button class="website-sort" @click="order('status')">状态<el-icon><Sort/></el-icon></button></th>
          <th v-if="visibleColumns.includes('backup')">备份</th><th v-if="visibleColumns.includes('root')">根目录</th><th v-if="visibleColumns.includes('traffic')">日流量</th>
          <th v-if="visibleColumns.includes('created')"><button class="website-sort" @click="order('created')">添加时间<el-icon><Sort/></el-icon></button></th>
          <th v-if="visibleColumns.includes('remark')">备注</th><th v-if="visibleColumns.includes('php')">PHP</th><th v-if="visibleColumns.includes('tls')"><button class="website-sort" @click="order('tls')">SSL证书<el-icon><Sort/></el-icon></button></th><th v-if="operationsAvailable" class="website-operations">操作</th>
        </tr></thead>
        <tbody><tr v-for="site in rows" :key="site.id">
          <td v-if="capabilities.certificates" class="website-check"><input type="checkbox" class="list-selection-checkbox" :checked="selected.includes(site.id)" :aria-label="'选择 '+site.domain" @change="select(site.id,($event.target as HTMLInputElement).checked)"/></td>
          <td><button v-if="airy" class="website-link" :aria-expanded="detailID===site.id" @click="detailID=detailID===site.id?'':site.id">{{site.domain}}</button><a v-else-if="publicSiteURL(site)" class="website-link" :title="siteAddressHint(site)" :href="publicSiteURL(site)" target="_blank" rel="noopener noreferrer">{{site.domain}}</a><span v-else-if="!capabilities.settings" :title="siteAddressHint(site)">{{site.domain}}</span><button v-else type="button" class="website-link" :disabled="busy(site)||site.status==='provisioning'" :title="siteAddressHint(site)" @click="emit('settings',site.id)">{{site.domain}}</button></td>
          <td v-if="visibleColumns.includes('status')"><span v-if="!capabilities.toggle" :class="stateClass(site)" :title="site.runtime?.detail">{{state(site)}}</span><button v-else class="website-link website-state" :class="stateClass(site)" :title="site.runtime?.detail||'网站服务状态未确认'" :disabled="busy(site)||!['running','stopped'].includes(site.status)" @click="emit('toggle',site)">{{state(site)}}<el-icon v-if="state(site)==='运行中'"><VideoPlay/></el-icon></button></td>
          <td v-if="visibleColumns.includes('backup')"><button class="website-link" :class="{'website-orange':!backupCount(site.id)}" :disabled="busy(site)||site.status==='provisioning'" @click="emit('backup',site.id)">{{readingBackups?'读取中':backupError?'待核对':backupCount(site.id)?backupCount(site.id)+' 份':'无备份'}}</button></td>
          <td v-if="visibleColumns.includes('root')" class="website-root"><span v-if="!capabilities.files" :title="websiteRootPath(site)">{{websiteRootPath(site)}}</span><button v-else class="website-link" :title="websiteRootPath(site)" :disabled="site.status==='provisioning'" @click="emit('files',site)">{{websiteRootPath(site)}}</button></td>
          <td v-if="visibleColumns.includes('traffic')" class="website-numeric">{{traffic(site)}}</td>
          <td v-if="visibleColumns.includes('created')">{{new Date(site.created_at).toLocaleDateString('zh-CN')}}</td>
          <td v-if="visibleColumns.includes('remark')" class="website-remark" :title="site.name">{{site.name}}</td>
          <td v-if="visibleColumns.includes('php')"><span v-if="!capabilities.php">{{site.php_version_id?site.php_version_id.replace('php-',''):'静态'}}</span><button v-else class="website-link" :disabled="busy(site)||site.status==='provisioning'" @click="emit('php',site)">{{site.php_version_id?site.php_version_id.replace('php-',''):'静态'}}</button></td>
          <td v-if="visibleColumns.includes('tls')"><span v-if="!capabilities.settings" :class="tls(site).kind">{{tls(site).label}}</span><button v-else class="website-link" :class="tls(site).kind" :disabled="busy(site)||site.status==='provisioning'" @click="emit('settings',site.id,'tls')">{{tls(site).label}}</button></td>
          <td v-if="operationsAvailable" class="website-operations"><div class="website-row-operations"><button v-if="capabilities.overview" @click="emit('overview')">统计</button><button v-if="capabilities.waf" :disabled="busy(site)||site.status==='provisioning'" @click="emit('settings',site.id,'waf')">WAF</button><button v-if="capabilities.settings" :disabled="busy(site)||site.status==='provisioning'" @click="emit('settings',site.id)">设置</button><button v-if="capabilities.archive" :disabled="busy(site)||site.status==='provisioning'" title="归档网站，可从高级设置恢复" @click="emit('archive',site)">删除</button></div></td>
        </tr><tr v-if="!rows.length"><td :colspan="visibleColumns.length+1+Number(capabilities.certificates)+Number(operationsAvailable)" class="website-empty">{{sites.length ? '没有匹配的网站' : capabilities.create ? '暂无网站' : '暂无可管理的网站'}}</td></tr></tbody>
      </table></div>
      <aside v-if="airy&&detail" class="site-inspect"><header><h2>{{detail.domain}}</h2><el-button @click="detailID=''">关闭</el-button></header>
        <p>{{detail.name}} · {{state(detail)}}</p>
        <p>SSL 证书 · {{tls(detail).label}}</p>
        <p v-if="capabilities.overview">今日流量 · {{traffic(detail)}}</p>
        <template v-if="capabilities.overview"><h3>近 7 日流量与请求 · UTC+8</h3>
        <SiteTrafficChart v-if="detailDays.length===7" :days="detailDays" :partial="trafficSummary?.partial" :stale-label="trafficStale"/>
        <small v-else>暂无可用的站点日志统计</small></template>
        <a v-if="publicSiteURL(detail)" :href="publicSiteURL(detail)" target="_blank" rel="noopener noreferrer">访问网站</a>
        <button v-if="capabilities.settings" @click="emit('settings',detail.id)">网站设置</button>
        <button v-if="capabilities.files" @click="emit('files',detail)">根目录</button>
        <button v-if="capabilities.settings&&capabilities.jobs" @click="emit('settings',detail.id,'logs')">访问日志</button>
        <button v-if="capabilities.waf" @click="emit('settings',detail.id,'waf')">WAF 防护</button>
        <button v-if="capabilities.overview" @click="emit('overview')">全部网站近 7 日流量</button>
      </aside></div>
      <footer class="website-list-footer">
        <div v-if="capabilities.certificates" class="website-bulk"><input type="checkbox" class="list-selection-checkbox" aria-label="选择本页网站进行批量操作" :checked="!!rows.length&&selectedCount===rows.length" :disabled="!rows.length" @change="selectPage(($event.target as HTMLInputElement).checked)"/><el-select v-model="bulk" placeholder="选择批量操作" aria-label="网站批量操作" :disabled="!selectedSites.length"><el-option label="部署 SSL 证书" value="ssl"/></el-select><el-button type="primary" :disabled="bulkDisabled" @click="bulkAction">批量操作</el-button><span v-if="selectedSites.length">已选 {{selectedSites.length}} 项</span></div>
        <div class="website-pagination"><el-pagination v-model:current-page="page" :page-size="size" :total="filtered.length" :pager-count="5" layout="prev,pager,next" background/><select v-model.number="size" aria-label="网站每页数量"><option v-for="n in [10,20,50,100]" :key="n" :value="n">{{n}}条/页</option></select><span>共 {{filtered.length}} 条</span><form @submit.prevent="jumpPage"><button type="submit">前往</button><input v-model="jump" aria-label="前往网站页码" inputmode="numeric" maxlength="8"/><span>页</span></form></div>
      </footer>
    </section>
  </section>
</template>
<style scoped>
.website-workspace{--website-green:#20a53a;color:#606266;font:12px/1.5 'PingFang SC','Microsoft YaHei',sans-serif;min-width:0}.website-project-tabs{display:flex;align-items:stretch;gap:25px;background:var(--card,#fff);padding:0 22px;min-height:58px;border-radius:6px;overflow:auto;margin-bottom:12px}.website-project-tabs button{flex-shrink:0;border:0;background:none;color:inherit;padding:16px 0;position:relative;font:inherit;font-size:14px;cursor:pointer;white-space:nowrap}.website-project-tabs button.active{color:var(--website-green)}.website-project-tabs button.active:after{content:'';position:absolute;bottom:0;left:25%;right:25%;height:2px;background:var(--website-green)}.website-project-tabs button:disabled{cursor:not-allowed;color:#94979d}.website-list-panel{background:var(--card,#fff);border-radius:6px;padding:24px;box-shadow:0 2px 10px #1e293b03}.website-toolbar{display:flex;justify-content:space-between;gap:14px;flex-wrap:wrap;margin-bottom:12px}.website-toolbar-main,.website-toolbar-search{display:flex;align-items:center;gap:10px}.website-toolbar :deep(.el-button){font-size:12px;border-radius:2px;height:32px;min-height:32px;padding:8px 12px;color:inherit}.website-toolbar :deep(.el-button+.el-button){margin-left:0}.website-toolbar :deep(.el-button--primary){background:var(--website-green);border-color:var(--website-green);color:white}.website-toolbar :deep(.el-icon){margin-left:4px}.website-toolbar-search{margin-left:auto}.website-toolbar-search>.el-select{width:135px}.website-toolbar-search>.el-input{width:245px}.website-toolbar-search :deep(.el-input-group__append){padding:0 15px}.website-nginx :deep(.software-logo){height:20px;width:20px;margin-right:5px}.website-nginx :deep(svg){width:20px;height:20px}.website-column-options{display:grid;gap:12px}.website-column-options .el-checkbox-group{display:grid;grid-template-columns:1fr 1fr}.website-column-options .el-checkbox{margin:0}.website-table-scroll{overflow:auto;max-height:calc(100vh - 330px);min-height:110px;scrollbar-gutter:stable}.website-table{width:100%;border-collapse:collapse;white-space:nowrap;text-align:left;font-size:12px}.website-table th{background:#f6f6f6;color:#606266;font-weight:400;height:36px;padding:0 10px;border-bottom:1px solid #ebeef5;position:sticky;top:0;z-index:1}.website-table td{height:38px;padding:0 10px;border-bottom:1px solid #ebeef5;vertical-align:middle}.website-table tr:hover td{background:#fafafa}.website-check{width:25px;padding-left:8px!important}.website-sort{background:none;border:0;font:inherit;color:inherit;cursor:pointer;padding:0;display:inline-flex;align-items:center;gap:5px}.website-sort .el-icon{color:#a8abb2}.website-link{background:none;border:0;padding:0;font:inherit;text-decoration:none;color:var(--website-green);cursor:pointer;text-align:left}.website-link:disabled,.website-row-operations button:disabled{cursor:not-allowed;opacity:.5}.website-link:hover{text-decoration:underline}.website-root{max-width:255px}.website-root button{display:block;max-width:255px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.website-remark{max-width:220px;overflow:hidden;text-overflow:ellipsis}.website-state{display:flex;align-items:center;gap:4px}.website-orange,.website-link.site-alert,.website-link.site-warn{color:#ff7b19}.website-row-operations{display:flex;gap:8px;align-items:center;justify-content:flex-end}.website-row-operations button{font:inherit;border:0;background:none;color:var(--website-green);padding:0;cursor:pointer}.website-row-operations span{color:#ddd}.website-operations{text-align:right!important}.website-empty{height:130px!important;text-align:center;color:#909399}.website-list-footer{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-top:14px;flex-wrap:wrap;min-height:32px}.website-bulk{display:flex;align-items:center;gap:10px}.website-bulk>.el-select{width:150px}.website-pagination{display:flex;gap:12px;align-items:center;margin-left:auto}.website-pagination select,.website-pagination input{height:32px;border:1px solid #dcdfe6;border-radius:2px;background:var(--card,#fff);color:inherit;padding:0 10px;font:inherit}.website-pagination input{width:46px;text-align:center;padding:0 3px}.website-pagination form{display:flex;align-items:center;gap:8px}.website-pagination form button{border:0;background:none;font:inherit;color:inherit;padding:0;cursor:pointer}.website-pagination :deep(.el-pager li.is-active){background:var(--website-green)}.website-data-warning{margin:0 0 12px;color:#c75c14}.website-data-warning button{border:0;background:none;color:var(--website-green);cursor:pointer}.website-bulk :deep(.el-button--primary){background:var(--website-green);border-color:var(--website-green)}
@media(max-width:1400px){.website-toolbar-search{margin-left:0}.website-list-panel{padding:18px}.website-project-tabs{gap:24px}.website-table{min-width:1130px}}
@media(max-width:700px){.website-project-tabs{padding:0 14px;gap:24px;min-height:50px}.website-project-tabs button{font-size:14px;padding:14px 0}.website-list-panel{padding:14px}.website-toolbar-main{flex-wrap:wrap;gap:8px}.website-toolbar-search{flex-wrap:wrap;gap:8px;width:100%}.website-toolbar-search>.el-input{flex:1;min-width:150px}.website-toolbar-search>.el-select{width:110px}.website-table-scroll{max-height:60vh}.website-bulk{flex-wrap:wrap}.website-pagination{flex-wrap:wrap;margin-left:0;gap:10px}.website-pagination :deep(.el-pagination){width:100%}.website-toolbar :deep(.el-button){padding:8px;font-size:12px}}
</style>
