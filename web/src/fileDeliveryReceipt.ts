export interface DeliveryFile { site: string; path: string; name: string; bytes: number }
export interface ShareSnapshot { id: string; site_id: string; path: string; name: string; bytes: number; sha256: string; expires_at: number; created_at: string; revoked_at: number; downloads: number }
const record = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const integer = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const digest = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const id = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{32}$/.test(v);
function httpURL(value: unknown): URL {
  if (typeof value !== 'string' || value.length > 16384) throw Error('文件回执中的地址无效');
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw Error('文件回执中的地址无效');
  return url;
}
export function checkedCloudFile(value: unknown, file: DeliveryFile, remote: { base_url: string; path_prefix?: string }) {
  if (!record(value) || !integer(value.bytes) || value.bytes !== file.bytes || !digest(value.sha256) || !id(file.site)) throw Error('远端回执与原文件不符，保存结果未确认，请检查原目标。');
  const url = httpURL(value.remote_path);
  const base = httpURL(remote.base_url);
  if (remote.path_prefix !== undefined && typeof remote.path_prefix !== 'string') throw Error('原远端目录无效');
  const parts: string[] = [];
  for (const part of [decodeURIComponent(base.pathname), remote.path_prefix || '', 'files', file.site, file.path].join('/').split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') parts.pop(); else parts.push(part);
  }
  if (url.origin !== base.origin || decodeURIComponent(url.pathname) !== '/' + parts.join('/')) throw Error('远端回执的地址或路径与原目标不符');
  return { remote_path: value.remote_path as string, bytes: value.bytes, sha256: value.sha256 as string };
}
function snapshot(value: unknown, site: string): ShareSnapshot {
  if (!record(value) || !id(value.id) || value.site_id !== site || typeof value.path !== 'string'
    || typeof value.name !== 'string' || !integer(value.bytes) || !digest(value.sha256) || !integer(value.expires_at)
    || typeof value.created_at !== 'string' || !Number.isFinite(Date.parse(value.created_at)) || !integer(value.revoked_at) || !integer(value.downloads)) throw Error('分享回执与原网站不符');
  return value as unknown as ShareSnapshot;
}
export function checkedCreatedShare(value: unknown, file: DeliveryFile) {
  if (!record(value)) throw Error('分享创建回执未确认');
  const share = snapshot(value.share, file.site);
  if (share.path !== file.path || share.name !== file.name || share.bytes !== file.bytes || share.revoked_at !== 0
    || typeof value.url_path !== 'string' || !/^\/share\/[A-Za-z0-9_-]{43}$/.test(value.url_path)) throw Error('分享创建回执与原文件不符');
  const url = httpURL(value.public_url);
  if (url.pathname !== value.url_path || url.search || url.hash) throw Error('分享链接与原回执令牌不符');
  return { share, url_path: value.url_path, public_url: value.public_url as string };
}
export function checkedShareHistory(value: unknown, site: string): ShareSnapshot[] {
  if (value === null) return [];
  if (!Array.isArray(value)) throw Error('分享记录格式无效');
  return value.map(item => snapshot(item, site));
}
