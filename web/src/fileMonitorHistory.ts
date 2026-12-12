export interface MonitorHistoryEvent {id:string;time:string;action:string;trigger:string;outcome:string;site_id?:string;changes_count?:number;error?:string}
interface MonitorPHPScan {state:"checked"|"limited"|"unverified";rules?:string[]}
export interface MonitorHistoryChange {site_id:string;path:string;kind:'created'|'deleted'|'modified'|'permission';before?:string;after?:string;php_scan?:MonitorPHPScan}
export interface MonitorHistoryDetail {format:1;event_id:string;time:string;total:number;limited:boolean;rows:MonitorHistoryChange[]}
export interface MonitorHistoryReply {event:MonitorHistoryEvent;state:'available'|'legacy'|'expired';detail:MonitorHistoryDetail|null;read_only:true}
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const id=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const digest=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const count=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0&&v<=1000000;
const phpRules:Record<string,string> = {
  'dynamic-evaluation':'动态执行',
  'encoded-code':'编码解码',
  'command-execution':'系统命令调用',
  'unsafe-deserialization':'外部输入反序列化',
  'untrusted-file-write':'文件写入',
};
function validPHPScan(value:unknown,kind:unknown,path:string):boolean {
  if (value === undefined) return true;
  if (!object(value) || !['created','modified'].includes(String(kind)) || !/\.(?:php|phtml|inc)$/i.test(path)) return false;
  const {state,rules} = value;
  if (state === 'unverified' || state === 'limited') return rules === undefined;
  return state === 'checked' && (rules === undefined || Array.isArray(rules) &&
    rules.length <= Object.keys(phpRules).length && new Set(rules).size === rules.length &&
    rules.every(rule => typeof rule === 'string' && Object.hasOwn(phpRules, rule)));
}
export function monitorPHPScanText(scan?:MonitorPHPScan):string {
  if (scan?.state === 'checked') return scan.rules?.length ? scan.rules.map(rule=>phpRules[rule]).join('、') : '未命中当前规则';
  if (scan?.state === 'unverified') return '文件已变化或无法核对';
  if (scan?.state === 'limited') return '超过本次检测上限';
  return '—';
}
export function monitorHistoryEvent(v:unknown):v is MonitorHistoryEvent {
 return object(v)&&id(v.id)&&typeof v.time==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v.time)&&Number.isFinite(Date.parse(v.time))&&new Date(v.time).toISOString().replace('.000Z','Z')===v.time&&typeof v.action==='string'&&v.action.length>0&&v.action.length<=80&&typeof v.trigger==='string'&&v.trigger.length>0&&v.trigger.length<=40&&['succeeded','failed','conflicts'].includes(v.outcome as string)&&(v.site_id===undefined||id(v.site_id))&&(v.changes_count===undefined||count(v.changes_count))&&(v.error===undefined||typeof v.error==='string');
}
export function monitorHistoryRows(value:unknown):MonitorHistoryEvent[]|undefined {
 if(!object(value)||!Array.isArray(value.history)||value.history.length>100||!value.history.every(monitorHistoryEvent)||new Set(value.history.map(v=>v.id)).size!==value.history.length)return;
 return value.history;
}
export function monitorHistoryReply(value:unknown,expected:MonitorHistoryEvent):MonitorHistoryReply|undefined {
 if(!object(value)||!monitorHistoryEvent(value.event)||!monitorHistoryEvent(expected)||value.read_only!==true||!['available','legacy','expired'].includes(value.state as string))return;
 const event=value.event;
 if(['id','time','action','trigger','outcome','site_id','changes_count'].some(k=>(event as unknown as Record<string,unknown>)[k] !== (expected as unknown as Record<string,unknown>)[k]))return;
 if(value.state!=='available')return value.detail===null?value as unknown as MonitorHistoryReply:undefined;
 const d=value.detail;
 if(event.action!=='check'||event.outcome!=='succeeded'||!object(d)||d.format!==1||d.event_id!==event.id||d.time!==event.time||!count(d.total)||d.total!==(event.changes_count??0)||!Array.isArray(d.rows)||d.rows.length>200||d.rows.length>d.total||d.limited!==(d.rows.length!==d.total))return;
 const seen=new Set<string>();
 for(const row of d.rows){
  if(!object(row)||!id(row.site_id)||event.site_id!==undefined&&row.site_id!==event.site_id||typeof row.path!=='string'||new TextEncoder().encode(row.path).length>1024||!row.path||row.path.startsWith('/')||/[\x00-\x1f\x7f\\]/.test(row.path)||row.path.split('/').some(p=>!p||p==='.'||p==='..'||p.startsWith('.panel-'))||seen.has(row.site_id+'/'+row.path))return;
  seen.add(row.site_id+'/'+row.path);
  if(row.kind==='created'){if(row.before!==undefined||!digest(row.after))return;}
  else if(row.kind==='deleted'){if(!digest(row.before)||row.after!==undefined)return;}
  else if(row.kind==='modified'){if(!digest(row.before)||!digest(row.after)||row.before===row.after)return;}
  else if(row.kind==='permission'){if(!digest(row.before)||row.before!==row.after)return;}
  else return;
  if (!validPHPScan(row.php_scan,row.kind,row.path)) return;
 }
 return value as unknown as MonitorHistoryReply;
}
export const monitorChangeName=(kind:string)=>({created:'新增',deleted:'删除',modified:'内容修改',permission:'权限变化'}[kind]??'待核对');
export const monitorTriggerName=(trigger:string)=>({manual:'手动核查',scheduled:'定时补查',inotify:'实时触发核查','inotify-reconcile':'启动或恢复补查','inotify-overflow':'事件溢出后补查'}[trigger]??trigger);
