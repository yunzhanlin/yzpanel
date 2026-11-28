import { acmeDomainIntent, type ACMEOrderPayload } from './acmeOrderRequest.ts';
export interface WebsiteACMESite {
 id:string;name:string;domain:string;status:string;
 settings:{domains:string[];public_ingress?:boolean};
}
export interface WebsiteCA {id:string;name:string;test:boolean;terms?:string;directory?:string;eab_required?:boolean}
export function websiteACMEAdmission(site:WebsiteACMESite,provider:string,dirty:boolean):string {
 if(dirty)return '请先保存网站设置';
 if(site.status!=='running')return '请先启动网站';
 try{acmeDomainIntent([site.domain,...site.settings.domains]);}catch(e){return (e as Error).message;}
 if(provider!=='pebble'){
  if([site.domain,...site.settings.domains].some(d=>/\.(localhost|test|invalid|example|local)$/.test(d)))return '当前域名不能申请公网证书';
  if(!site.settings.public_ingress)return '请先开启标准网站端口（80 / 443）';
 }
 return '';
}
export function websiteACMEPayload(site:WebsiteACMESite,form:{provider:string;email:string;accepted:boolean;autoRenew:boolean;redirect:boolean},info:WebsiteCA|null,account:{provider:string;terms_url:string;terms_accepted_at:string}|undefined,dirty:boolean,eabReady=false):ACMEOrderPayload {
 const error=websiteACMEAdmission(site,form.provider,dirty);if(error)throw Error(error);
 if(!info||info.id!==form.provider)throw Error('请先读取当前 CA 条款');
 if(info.eab_required&&!eabReady)throw Error('请先配置当前 CA 的 EAB 账户绑定');
 const terms=info.terms||'';
 if(info.id!=='pebble'&&!/^https:\/\//.test(terms))throw Error('CA 条款不可核对');
 if(terms&&!form.accepted&&!(account?.provider===info.id&&account.terms_url===terms&&account.terms_accepted_at))throw Error('请确认当前 CA 服务条款');
 if(!form.email||form.email.length>254||!/^\S+@[^\s@]+\.[^\s@]+$/.test(form.email))throw Error('请填写有效的联系邮箱');
 return {site_id:site.id,provider:info.id,email:form.email,terms_url:terms,accept_terms:true,auto_renew:form.autoRenew,redirect:form.redirect,expected_domains:acmeDomainIntent([site.domain,...site.settings.domains])};
}
