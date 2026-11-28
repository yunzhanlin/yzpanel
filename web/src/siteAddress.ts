export interface SiteAddressSource {
  domain: string;
  settings?: {public_ingress?: boolean; tls?: {certificate_id?: string}|null};
}
// A configured endpoint is not proof of DNS, certificate trust or availability.
// Never turn the server's loopback-only health port into a remote browser URL.
export function publicSiteURL(site:SiteAddressSource):string {
  const domain=site.domain;
  if(site.settings?.public_ingress!==true||typeof domain!=='string'||domain.length>253||domain!==domain.toLowerCase()||
     !domain.includes('.')||domain.endsWith('.localhost')||!domain.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))return '';
  let protocol='http';
  const tls=site.settings.tls;
  if(tls!=null){
    if(typeof tls.certificate_id!=='string'||!/^[a-f0-9]{32}$/.test(tls.certificate_id))return '';
    protocol='https';
  }
  try{
    const url=new URL(`${protocol}://${domain}`);
    // Browsers reinterpret numeric/hexadecimal hostnames as IPs. They would no
    // longer send the configured server_name, so do not offer those as links.
    if(url.hostname!==domain||/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname))return '';
    return `${protocol}://${domain}`;
  }catch{return '';}
}
export function siteAddressHint(site:SiteAddressSource):string {
  const address=publicSiteURL(site);
  if(address)return `访问 ${address}；这是配置地址，域名解析和实际可达性需另行确认`;
  if(typeof site.domain==='string'&&site.domain.endsWith('.localhost'))return '本地域名仅供本机测试；打开网站设置核对访问方式';
  return site.settings?.public_ingress===true?'访问地址需核对，打开网站设置':'未开启公网访问，打开网站设置';
}
