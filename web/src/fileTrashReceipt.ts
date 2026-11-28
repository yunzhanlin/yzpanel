export interface FileRevision {
  id: string; path: string; kind: string; reason: string; deleted_at: string; mode: string;
}
export function validRestorePath(value: unknown): value is string {
  return typeof value === 'string' && !!value && new TextEncoder().encode(value).byteLength <= 1024
    && !/[\\\u0000-\u001f\u007f\ud800-\udfff]/u.test(value)
    && value.split('/').every(part => !!part && part !== '.' && part !== '..' && !part.startsWith('.panel-'));
}
function revision(value: unknown): FileRevision {
  const v = value as FileRevision;
  if (!v || Array.isArray(v) || typeof v.id !== 'string' || !/^[a-f0-9]{32}$/.test(v.id) || !validRestorePath(v.path)
    || !['file','directory','link','special'].includes(v.kind) || !['delete','edit'].includes(v.reason)
    || typeof v.mode !== 'string' || !/^0[0-7]{3}$/.test(v.mode)
    || typeof v.deleted_at !== 'string' || !/^\d{4}-\d\d-\d\dT/.test(v.deleted_at) || !Number.isFinite(Date.parse(v.deleted_at))) {
    throw Error('回收项回复格式无效，请重新读取原站点回收站。');
  }
  return {id:v.id,path:v.path,kind:v.kind,reason:v.reason,deleted_at:v.deleted_at,mode:v.mode};
}
export function readTrashPage(value: unknown, requestedPage: number): {entries:FileRevision[];total:number;page:number} {
  const v = value as {entries:unknown;total:number;page:number};
  if (!v || Array.isArray(v) || !Number.isSafeInteger(v.total) || v.total<0 || v.total>2000
    || !Number.isSafeInteger(requestedPage) || requestedPage<1
    || v.page !== Math.min(requestedPage,Math.max(1,Math.ceil(v.total/20)))
    || v.entries !== null && !Array.isArray(v.entries)) throw Error('回收站分页回复无效，请重新读取。');
  const entries = ((v.entries || []) as unknown[]).map(revision);
  if (entries.length>20 || entries.length>v.total || new Set(entries.map(x=>x.id)).size!==entries.length) throw Error('回收站分页回复无效，请重新读取。');
  return {entries,total:v.total,page:v.page};
}
export function checkedTrashMutation(value:unknown, action:'trash'|'restore'|'purge', original:{path:string;kind:string;reason?:string}, destination=''):void {
  if (action==='trash') {
    const item=revision(value);
    if(item.path!==original.path || item.kind!==original.kind || item.reason!=='delete') throw Error('回收回复与原文件不符，结果未确认。');
    return;
  }
  const v=value as {ok?:unknown;path?:unknown;bytes?:unknown;sha256?:unknown};
  if(action==='restore' && original.reason==='edit') {
    if(!v || !validRestorePath(destination) || v.path!==destination || !Number.isSafeInteger(v.bytes) || (v.bytes as number)<0 || (v.bytes as number)>512*1024*1024
      || typeof v.sha256!=='string' || !/^[a-f0-9]{64}$/.test(v.sha256)) throw Error('编辑副本恢复回复未确认，请核对原目标路径。');
  } else if(!v || Array.isArray(v) || v.ok!==true) throw Error('原回收操作结果未确认，请核对回收站和目标目录。');
}
