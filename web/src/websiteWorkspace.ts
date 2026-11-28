export interface WebsiteRow {
  id: string; name: string; domain: string; status: string; php_version_id: string;
  slug: string; runtime_instance_id: string; settings_revision: number;
  created_at: string; runtime?: { state: string; detail: string };
  settings: { domains: string[]; document_root?: string; mode?: string; public_ingress?: boolean; tls?: { certificate_id?: string } };
}
export type WebsiteProject = 'php' | 'proxy' | 'html';
export function websiteProjectMatches(site: WebsiteRow, project: WebsiteProject) {
  // BaoTa's PHP list also contains static sites. Do not infer a language from
  // its name, port or upstream URL.
  return project === 'proxy' ? site.settings.mode === 'proxy' :
    project === 'html' ? !site.php_version_id && (!site.settings.mode || site.settings.mode === 'files') :
    site.settings.mode !== 'proxy';
}
export function websiteRootPath(site: WebsiteRow) {
  return `/srv/panel/sites/${site.id}/public${site.settings.document_root ? '/' + site.settings.document_root : ''}`;
}
export type WebsiteSort = 'domain' | 'status' | 'created' | 'php' | 'tls';
export function sortWebsiteRows(rows: WebsiteRow[], sort: WebsiteSort, direction: number) {
  const value = (s: WebsiteRow) => sort === 'status' ? s.runtime?.state || s.status :
    sort === 'created' ? s.created_at : sort === 'php' ? s.php_version_id :
    sort === 'tls' ? s.settings.tls?.certificate_id ? '1' : '0' : s.domain;
  return [...rows].sort((a, b) => direction * (value(a).localeCompare(value(b), 'zh-CN', { numeric: true }) || a.id.localeCompare(b.id)));
}
