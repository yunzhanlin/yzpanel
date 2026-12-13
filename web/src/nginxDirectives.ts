import { parseWorkerDraft } from "./serviceMetrics.ts";

export const httpFields=[
 ["keepalive_timeout","长连接超时","秒，如 60",/^(?:0|[1-9]\d{0,3})s?$/],
 ["gzip","压缩传输","on / off",/^(?:on|off)$/],
 ["gzip_min_length","最小压缩长度","如 1k",/^(?:0|[1-9]\d*)[kKmM]?$/],
 ["gzip_comp_level","压缩等级","1–9",/^[1-9]$/],
 ["client_max_body_size","请求体大小上限","如 50m",/^[1-9]\d*[kKmM]?$/],
 ["server_names_hash_bucket_size","域名哈希桶大小","32–8192 字节",/^[1-9]\d*$/],
 ["client_header_buffer_size","请求头缓冲区","如 4k",/^[1-9]\d*[kKmM]?$/],
 ["client_body_buffer_size","请求体缓冲区","如 16k",/^[1-9]\d*[kKmM]?$/]
] as const

export function httpProblem(field: typeof httpFields[number], v: string) {
  const [key, label,, pattern] = field;
  if(!v||!pattern.test(v)||v.length>12)return label+" 格式不正确。"
  const n=parseInt(v,10)*(/m$/i.test(v)?1048576:/k$/i.test(v)?1024:1)
  if(key==="keepalive_timeout"&&n>3600 ||key==="gzip_min_length"&&n>16777216||key==="client_max_body_size"&&n>1073741824||key==="server_names_hash_bucket_size"&&(n<32||n>8192)||key.endsWith("_buffer_size")&&(n<512||n>1048576))return label+" 超出允许范围。"
  return "";
}

// 指令文本只生成表单草稿，未列出的值沿用当前草稿，不向执行器传递原文。
export function parseTuningText(text: string, http: Record<string, string> | undefined, locked: readonly string[]) {
  const lines = text.split(/\r?\n/);
  const seen = new Set<string>();
  const next = {...http};
  const workers: string[] = [];
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const at = "第 " + (index + 1) + " 行";
    const match = /^([a-z_]+)[ \t]+([a-zA-Z0-9]+)\s*;$/.exec(line);
    if (!match) return {error: at + "应为单条指令，以分号结束。"};
    const [,key,value] = match;
    if (seen.has(key)) return {error: at + "重复指定 " + key};
    seen.add(key);
    if (key === "worker_processes" || key === "worker_connections") {
      workers.push(line);
      continue;
    }
    const field = httpFields.find(f => f[0] === key);
    if (!field || !http || !Object.hasOwn(http,key)) return {error: at + "不支持此指令。"};
    if (locked.includes(key)) return {error: at + "为只读指令。"};
    const reason = httpProblem(field, value);
    if (reason) return {error: at + " · " + reason};
    next[key] = value;
  }
  const params = parseWorkerDraft(workers.join("\n"));
  if (!params) return {error:"请依次保留 worker_processes（auto 或 1–32）和 worker_connections（16–65536）。"};
  return {settings: {...params, http: next}};
}
