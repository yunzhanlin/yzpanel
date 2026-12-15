import {resourcePercent} from './resourceMetrics';
const object=(v:unknown):Record<string,unknown>|undefined=>v!==null&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,unknown>:undefined;
const count=(v:unknown):number|null=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0&&v<=1e9?v:null;
const validDay=(v:unknown):v is string=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)&&!Number.isNaN(Date.parse(v+'T00:00:00Z'))&&new Date(v+'T00:00:00Z').toISOString().slice(0,10)===v;
export function dailySnapshot(value:unknown):boolean {
 const r=object(value);return !!r&&!Array.isArray(r.reports)&&!Array.isArray(r.history);
}
export function dailyFindings(summary: ReturnType<typeof dailySummary>) {
 const items: string[] = [];
 for (const row of summary.counts) {
  if (["failed_site_jobs","failed_runtime_jobs","certificates_due_14_days"].includes(row.key) && row.value !== null && row.value > 0)
   items.push(row.label + " " + row.value);
 }
 for (const row of summary.metrics) {
  if (row.value !== null && row.value >= 90) items.push(row.label + " " + row.value.toFixed(1) + "%");
 }
 if (!summary.securityFailed) {
  for (const row of summary.security ?? []) {
   if (row.state === "状态异常") items.push(row.id + " 状态异常");
  }
 }
 return items;
}
export function dailySummary(value:unknown) {
 const r=object(value)||{},resources=object(r.resources)||{};
 const counts=[['sites','网站总数'],['running_sites','运行网站'],['failed_site_jobs','失败网站任务'],['failed_runtime_jobs','失败运行时任务'],['certificates_due_14_days','14 天内到期证书'],['audit_events_24h','24 小时审计事件']].map(([key,label])=>({key,label,value:count(r[key])}));
 const operations = [
  ["panel_login_denied_24h", "已记录的面板登录拒绝及限速"],
  ["registered_backups_24h", "已登记且仍保留的备份"],
 ].filter(([key]) => key in r || typeof r[key+"_error"] === "string")
  .map(([key,label])=>({key,label,value:count(r[key])}));
 const metrics=[['cpu_percent','cpu_available','CPU 使用率'],['memory_percent','memory_available','内存使用率'],['disk_percent','disk_percent_available','磁盘使用率']].map(([key,flag,label])=>{
  return {key,label,value:resourcePercent(resources[key],resources[flag],key==='cpu_percent')};
 });
 const traffic=object(r.traffic),days=traffic?.days;
 const seen=new Set<string>();
 const trafficValid=Array.isArray(days)&&days.length<=31&&days.every(day=>{const d=object(day);if(!d||typeof d.date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(d.date)||Number.isNaN(Date.parse(d.date+'T00:00:00Z'))||new Date(d.date+'T00:00:00Z').toISOString().slice(0,10)!==d.date||seen.has(d.date)||count(d.requests)===null||typeof d.bytes!=='number'||!Number.isSafeInteger(d.bytes)||d.bytes<0)return false;seen.add(d.date);return true;});
 return {counts,operations,metrics,organizationHeading:typeof r.organization_heading==='string'?r.organization_heading:undefined,createdAt:typeof r.created_at==='string'&&!Number.isNaN(Date.parse(r.created_at))?r.created_at:undefined,trafficDays:trafficValid?days as {date:string;bytes:number;requests:number}[]:undefined,trafficPartial:traffic?.partial===true,trafficFailed:typeof r.traffic_error==='string',securityFailed:typeof r.security_error==='string',security:Array.isArray(r.security)&&r.security.length<=128?r.security.map(v=>{const row=object(v)||{};return {id:typeof row.id==='string'?row.id:'身份待核对',state:row.state_unknown===true||typeof row.installed!=='boolean'||typeof row.healthy!=='boolean'?'待核对':!row.installed?'未安装':row.healthy?'状态检查通过':'状态异常'};}):undefined};
}

export function dailyWorkerMessage(value:unknown,now=Date.now()):{message:string;observed:boolean} {
 const r=object(value);
 if(!r)return {message:'后台生成状态尚未核对；打开此页不会生成或改写日报。',observed:false};
 if(r.running!==true)return {message:'后台生成进程尚未启动或已停止；原报告仍可读取，不据此认定自动生成正在运行。',observed:false};
 const checked=typeof r.checked_at==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(r.checked_at)?Date.parse(r.checked_at):NaN;
 if(r.fresh!==true||!Number.isFinite(now)||!Number.isFinite(checked)||new Date(checked).toISOString().replace(/\.000Z$/,'Z')!==r.checked_at||checked>now||now-checked>130000)return {message:'后台生成状态尚未核对或已过期；保留原报告，不以旧状态认定正常。',observed:false};
 if(r.state==='saved'&&validDay(r.report_day))return {message:`后台已核对 ${r.report_day} 的保存日报；不代表邮件或 Webhook 已送达。`,observed:true};
 if(r.state==='waiting_schedule'&&validDay(r.report_day))return {message:`后台正等待 ${r.report_day} 的当地生成时间。`,observed:true};
 const messages:Record<string,string>={starting:'后台生成进程正在准备，尚未完成核对。',status_unknown:'应用身份或运行状态待核对；后台未生成或覆盖日报。',schedule_unknown:'已保存的生成时间无法核对。',schedule_changed:'生成时间刚刚更新，后台将在下次检查时读取。',inactive:'应用未安装或未启用；后台不生成日报。',blocked_original:'今日原日报无法核对；已保留原记录，后台未重新生成或覆盖。',generation_failed:'后台生成失败：资源、业务读取或原子保存未完成；没有据此认定日报已生成。',saved_partial:'日报已保存，但部分来源采集失败；查看保存报告，不能据此认定全量采集正常。'};
 return {message:messages[String(r.state)]||'后台生成状态无法核对；不据此认定成功。',observed:false};
}

export type DailyArchiveRow = {day:string;created_at:string;bytes:number;record_size_valid:boolean};
export type DailyArchivePage = {reports:DailyArchiveRow[];total:number;offset:number;limit:number};
const archiveLimitBytes=4*1024*1024;
function reportTime(value:unknown):value is string {
 if(typeof value!=='string' || !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) return false;
 return validDay(value.slice(0,10)) && Number.isFinite(Date.parse(value));
}
export type DailyArchiveRange = {from_day:string;to_day:string};
export function dailyArchiveRangeProblem({from_day,to_day}:DailyArchiveRange):string {
 if ((from_day && !validDay(from_day)) || (to_day && !validDay(to_day))) return '请选择有效日期。';
 if (from_day && to_day && from_day > to_day) return '结束日期须等于或晚于开始日期。';
 return '';
}
export function dailyArchivePage(value:unknown,offset:number,limit:number,range:DailyArchiveRange={from_day:'',to_day:''}):DailyArchivePage|undefined {
 const page=object(value);
 if(!page || page.read_only!==true || page.report_contents_verified!==false
   || !Number.isSafeInteger(offset) || offset<0 || offset>100000
   || !Number.isSafeInteger(limit) || limit<1 || limit>100
   || page.offset!==offset || page.limit!==limit || count(page.total)===null || !Array.isArray(page.reports)) return;
 if (dailyArchiveRangeProblem(range)) return;
 if (range.from_day || range.to_day) {
  if (page.from_day !== range.from_day || page.to_day !== range.to_day) return;
 } else if (page.from_day !== undefined || page.to_day !== undefined) return;
 const total=page.total as number;
 if(page.reports.length!==Math.min(limit,Math.max(0,total-offset)))return;
 let last='';
 const reports:DailyArchiveRow[]=[];
 for(const v of page.reports){
  const row=object(v);
  if(!row || !validDay(row.day) || row.resource_id!==row.day || last && last<=row.day ||
    !reportTime(row.created_at) || typeof row.bytes!=='number' || !Number.isSafeInteger(row.bytes) || row.bytes<0 ||
    row.record_size_valid!==(row.bytes>0 && row.bytes<=archiveLimitBytes)) return;
  if ((range.from_day && row.day < range.from_day) || (range.to_day && row.day > range.to_day)) return;
  last=row.day;
  reports.push({day:row.day,created_at:row.created_at,bytes:row.bytes,record_size_valid:row.record_size_valid as boolean});
 }
 return {reports,total,offset,limit};
}
export function dailyArchiveDetail(value:unknown,original:DailyArchiveRow):Record<string,unknown>|undefined {
 const reply=object(value), report=object(reply?.report);
 if(!reply || !report || !original.record_size_valid || reply.report_contents_verified!==true
   || reply.day!==original.day || reply.saved_at!==original.created_at || reply.bytes!==original.bytes
   || Array.isArray(report.reports) || Array.isArray(report.history))return;
 return report;
}

// The archive contains snapshots of differing ages. Missing categories must
// not silently reduce the denominator or yield an apparent zero score.
export function dailyRisk(report: unknown) {
  const summary = dailySummary(report);
  const counters = summary.counts.filter(row =>
    ["failed_site_jobs", "failed_runtime_jobs", "certificates_due_14_days"].includes(row.key));
  const checks = summary.security;
  const unknown = counters.some(row => row.value === null) || summary.metrics.some(row => row.value === null) ||
    summary.securityFailed || !checks?.length || checks.some(row => row.state === "待核对" || row.id === "身份待核对");
  const findings = dailyFindings(summary);
  const affected = counters.filter(row => (row.value ?? 0) > 0).length +
    summary.metrics.filter(row => (row.value ?? 0) >= 90).length +
    Number(!summary.securityFailed && !!checks?.some(row => row.state === "状态异常"));
  return {
    findings, affected, score: unknown ? null : Math.round(100 * affected / 7),
    status: unknown ? "采集不完整" : affected === 0 ? "未见异常" : affected === 1 ? "单项异常" : "多项异常",
  };
}
