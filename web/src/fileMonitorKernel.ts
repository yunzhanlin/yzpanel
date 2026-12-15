export interface KernelEvent {path:string;kind:'created'|'deleted'|'modified'|'permission'|'moved-from'|'moved-to';directory:boolean;cookie?:number}
export interface KernelBatch {format:1;id:string;site_id:string;policy_revision:number;observed_at:string;source:'linux-inotify';total:number;limited:boolean;kernel_overflow:boolean;directory_reconcile:boolean;events:KernelEvent[]}
export interface KernelPage {source:'linux-inotify';read_only:true;available:boolean;batches:KernelBatch[];total:number;offset:number;requested_limit:number;next_offset:number;has_more:boolean;snapshot?:string}
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const integer=(v:unknown,max:number,min=0):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=min&&v<=max;
const id=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const timestamp=(v:unknown):v is string=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString().replace('.000Z','Z')===v;
const relative=(v:unknown):v is string=>typeof v==='string'&&!!v&&new TextEncoder().encode(v).length<=1024&&!v.startsWith('/')&&!/[\x00-\x1f\x7f\\]/.test(v)&&!v.split('/').some(p=>!p||p==='.'||p==='..'||p.startsWith('.panel-'));
export function kernelBatch(v:unknown):v is KernelBatch {
 if(!object(v)||Object.keys(v).some(k=>!['format','id','site_id','policy_revision','observed_at','source','total','limited','kernel_overflow','directory_reconcile','events'].includes(k))||v.format!==1||!id(v.id)||!id(v.site_id)||!integer(v.policy_revision,Number.MAX_SAFE_INTEGER,1)||!timestamp(v.observed_at)||v.source!=='linux-inotify'||!integer(v.total,1000000)||typeof v.kernel_overflow!=='boolean'||typeof v.directory_reconcile!=='boolean'||!Array.isArray(v.events)||v.events.length>200||v.events.length>v.total||v.limited!==(v.kernel_overflow||v.events.length!==v.total))return false;
 for(const row of v.events){
  if(!object(row)||Object.keys(row).some(k=>!['path','kind','directory','cookie'].includes(k))||!relative(row.path)||typeof row.directory!=='boolean')return false;
  if(['moved-from','moved-to'].includes(row.kind as string)){if(!integer(row.cookie,4294967295,1))return false;}
  else if(!['created','deleted','modified','permission'].includes(row.kind as string)||row.cookie!==undefined)return false;
 }
 return true;
}
export function kernelPage(value:unknown,offset:number,limit:number,site:string,requestedSnapshot?:string):KernelPage|undefined {
 if(!object(value)||value.source!=='linux-inotify'||value.read_only!==true||typeof value.available!=='boolean'||!integer(value.total,8192)||value.offset!==offset||value.requested_limit!==limit||!Array.isArray(value.batches)||value.batches.length>limit||!value.batches.every(kernelBatch)||new Set(value.batches.map(v=>v.id)).size!==value.batches.length||site&&value.batches.some(v=>v.site_id!==site)||value.next_offset!==offset+value.batches.length||value.has_more!==(offset+value.batches.length<value.total)||value.batches.length>Math.max(0,value.total-offset)||!value.available&&(value.total!==0||value.batches.length!==0)||value.has_more&&value.batches.length===0)return;
 const snapshot=typeof value.snapshot==='string'?value.snapshot:undefined;
 if(requestedSnapshot){
  const parsed=/^(?:0|[1-9]\d{0,18})\.(0|[1-9]\d{0,3})\.[a-f0-9]{64}$/.exec(snapshot??'');
  if(!parsed||Number(parsed[1])!==value.total||requestedSnapshot!=='new'&&snapshot!==requestedSnapshot)return;
 }
 return {source:'linux-inotify',read_only:true,available:value.available,batches:value.batches,total:value.total,offset,requested_limit:limit,next_offset:value.next_offset as number,has_more:value.has_more as boolean,...(snapshot&&requestedSnapshot?{snapshot}:{})};
}
export const kernelEventLabel=(kind:string)=>({'created':'新增','deleted':'删除','modified':'写入完成','permission':'属性变化','moved-from':'移出','moved-to':'移入'}[kind]??'待核对');
export function kernelMoves(batch:KernelBatch):{cookie:number;from:string;to:string}[]{
 const groups=new Map<number,{from:KernelEvent[];to:KernelEvent[]}>();
 for(const row of batch.events){if(!row.cookie)continue;const v=groups.get(row.cookie)??{from:[],to:[]};if(row.kind==='moved-from')v.from.push(row);if(row.kind==='moved-to')v.to.push(row);groups.set(row.cookie,v);}
 return [...groups].filter(([,v])=>v.from.length===1&&v.to.length===1&&v.from[0].directory===v.to[0].directory).map(([cookie,v])=>({cookie,from:v.from[0].path,to:v.to[0].path}));
}
export function kernelTimeRange(from:string,to:string):{from_time:string;to_time:string}{
 const parse=(value:string)=>{
  if(!value)return '';
  const parts=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(value);
  if(!parts)throw Error('请输入完整、有效的本地日期时间。');
  const [year,month,day,hour,minute,second]=parts.slice(1).map(v=>Number(v??0));
  const d=new Date(year,month-1,day,hour,minute,second);
  if(!Number.isFinite(d.getTime())||d.getFullYear()!==year||d.getMonth()!==month-1||d.getDate()!==day||d.getHours()!==hour||d.getMinutes()!==minute||d.getSeconds()!==second)throw Error('所选日期时间不存在，请重新选择。');
  return d.toISOString();
 };
 const from_time=parse(from),to_time=parse(to);if(from_time&&to_time&&Date.parse(to_time)<Date.parse(from_time))throw Error('结束时间不能早于开始时间。');return {from_time,to_time};
}

export type KernelFilter = "" | KernelEvent["kind"] | "move";
export function kernelFilteredEvents(batch: KernelBatch, kind: KernelFilter, directories: boolean) {
  return batch.events.filter(event => (!directories || event.directory) &&
    (!kind || (kind === "move" ? event.kind === "moved-from" || event.kind === "moved-to" : event.kind === kind)));
}

export const monitorEvents = [
  {bit: 1, label: "创建"}, {bit: 2, label: "删除"}, {bit: 4, label: "修改"},
  {bit: 8, label: "移动"}, {bit: 16, label: "属性变化"},
] as const;
export function monitorEventText(mask: unknown): string {
  if (!integer(mask, 31, 1)) return "待核对";
  return mask === 31 ? "全部" : monitorEvents.filter(item => mask & item.bit).map(item => item.label).join("、");
}
