export type WAFFilters={site_id:string;ip:string;rule:string;action:string;keyword?:string};
export type WAFRange={from:string;to:string};
export type WAFDraft=WAFFilters & Partial<WAFRange>;
const fields=['site_id','ip','rule','action'] as const;
const hour=3600_000;
export const wafReportShortcuts = [1, 7, 30].map(days => ({
 text: days === 1 ? "最近 24 小时" : `最近 ${days} 天`,
 value: () => {
  const end = new Date();
  return [new Date(end.getTime() - days * 24 * hour), end];
 },
}));
export type WAFReportPeriod = "last-24-hours" | "today" | "yesterday";

export function wafReportPeriod(period: WAFReportPeriod, timeZone: string, now = new Date()): [Date, Date] {
  const daySeconds = 86400;
  const end = Math.floor(now.getTime() / 1000);
  if (period === "last-24-hours") return [new Date((end - daySeconds) * 1000), new Date(end * 1000)];

  const calendar = new Intl.DateTimeFormat("en", { timeZone, year: "numeric", month: "numeric", day: "numeric" });
  function startOfDay(at: number): number {
    const date = calendar.format(new Date(at * 1000));
    let before = at - 2 * daySeconds;
    let within = at;
    // Locate the local calendar boundary without assuming a 24-hour day.
    while (within - before > 1) {
      const middle = Math.floor((before + within) / 2);
      if (calendar.format(new Date(middle * 1000)) === date) within = middle;
      else before = middle;
    }
    return within;
  }

  const today = startOfDay(end);
  if (period === "yesterday") {
    // The report includes both endpoints at second precision.
    const endOfYesterday = today - 1;
    return [new Date(startOfDay(endOfYesterday) * 1000), new Date(endOfYesterday * 1000)];
  }
  return [new Date(today * 1000), new Date(Math.max(end, today + 1) * 1000)];
}
function seconds(value: Date):string {
 return value.toISOString().replace(/\.\d{3}Z$/,'Z');
}
export function wafDraft(filters: WAFFilters,range?:[Date,Date]|null):WAFDraft {
 const draft={...filters,ip:filters.ip.trim()};
 const keyword=filters.keyword?.trim() || "";
 if (new TextEncoder().encode(keyword).length > 256 || /[\x00-\x1f\x7f-\x9f]/u.test(keyword))
  throw Error('关键词最多 256 字节，且须为单行。');
 if (keyword) draft.keyword=keyword;
 else delete draft.keyword;
 if(!range)return draft;
 if(range.length!==2 || !range.every(value=>value instanceof Date && Number.isFinite(value.getTime())))throw Error('请选择有效的起止时间。');
 const from=seconds(range[0]),to=seconds(range[1]);
 if(from>=to || Date.parse(to)-Date.parse(from)>90*24*hour)throw Error('日志查询的开始时间必须早于结束时间，范围最多 90 天。');
 return {...draft,from,to};
}
export function wafReportSearch(draft:WAFDraft,page:number,limit:number,window?:WAFRange):string {
 const q=new URLSearchParams({page:String(page),limit:String(limit)});
 for(const key of fields)if(draft[key])q.set(key,draft[key]);
 if (draft.keyword) q.set("keyword", draft.keyword);
 const actual=window||draft;
 if(actual.from&&actual.to){q.set('from',actual.from);q.set('to',actual.to);}
 return q.toString();
}
const nonnegative=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
const utc=(v:unknown):v is string=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v)&&Number.isFinite(Date.parse(v))&&seconds(new Date(v))===v;
export function wafReportScope(reply:unknown,draft:WAFDraft,page:number,limit:number,window?:WAFRange):WAFRange|undefined {
 if(!reply||typeof reply!=='object'||Array.isArray(reply))return;
 const r=reply as Record<string,unknown>,f=r.filters as Record<string,unknown>|undefined;
 if(!f||typeof f!=='object'||Array.isArray(f)||!fields.every(k=>f[k]===draft[k])||
  (f.keyword === undefined ? '' : f.keyword) !== (draft.keyword || ''))return;
 const {from,to}=r;
 if(!utc(from)||!utc(to)||from>=to||Date.parse(to)-Date.parse(from)>90*24*hour||r.page!==page||r.limit!==limit)return;
 const requested=window||draft;
 if(requested.from&&requested.to&&(from!==requested.from||to!==requested.to))return;
 if(!requested.from && Date.parse(to)-Date.parse(from)!==24*hour)return;
 const {total,scanned,blocked,observed,sources,events}=r;
 if(!nonnegative(total)||!nonnegative(scanned)||!nonnegative(blocked)||!nonnegative(observed)||!nonnegative(sources)||
  blocked+observed!==total||total>scanned||sources>total||typeof r.partial!=='boolean'||!Array.isArray(events)||
  events.length!==Math.min(limit,Math.max(0,total-(page-1)*limit)))return;
 return {from,to};
}
