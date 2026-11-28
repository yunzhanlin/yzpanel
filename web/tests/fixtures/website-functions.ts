import {createApp,defineComponent,h,ref} from 'vue';
import ElementPlus from 'element-plus';
import zhCn from 'element-plus/es/locale/lang/zh-cn';
import 'element-plus/dist/index.css';
import '../../src/style.css';
import SiteSettingsManager from '../../src/SiteSettingsManager.vue';
// Only constructed data. This page has no fetch, Core, Root or credentials.
const scenario=new URL(location.href).searchParams.get('case')||'ready',calls:unknown[]=[],id='b'.repeat(32),job='c'.repeat(32);
const site={id,name:'网站功能验收',domain:scenario==='invalid'?'site.invalid':'site.example.org',status:'running',created_at:'2026-11-28T08:00:00Z',php_version_id:'',settings_revision:3,settings:{domains:['www.example.org'],document_root:'',index_files:['index.html'],mode:'files',rewrite:'none',rules:[],proxy_url:'',redirect_url:'',redirect_code:302,preserve_uri:false,web_server:'nginx',public_ingress:true,tls:null as null|{certificate_id:string;redirect:boolean}}};
const orders:{id:string;site_id:string;state:string;phase:string;error:string;created_at:string;certificate_id:string}[]=[];
let eabConfigured=false;
const output=document.createElement('output');output.setAttribute('aria-label','构造请求记录');output.style.cssText='display:block;overflow-wrap:anywhere';document.body.append(output);
const publish=()=>output.textContent=JSON.stringify(calls);
const api=async<T>(path:string,method='GET',body?:unknown,key?:string):Promise<T>=>{
 calls.push({path,method,body:path.endsWith('/eab')&&method==='POST'?{credentials:'redacted'}:body,key});publish();
 if(path===`/sites/${id}/settings`&&method==='GET')return structuredClone(site) as T;
 if(path==='/certificates'||path.startsWith('/php/extensions/'))return [] as T;
 if(scenario==='zerossl'){
  if(path==='/acme/providers')return [{id:'letsencrypt',name:"Let's Encrypt",test:false},{id:'zerossl',name:'ZeroSSL',test:false,eab_required:true}] as T;
  if(path==='/acme/providers/zerossl/eab'){if(method==='POST')eabConfigured=true;return {configured:eabConfigured,registered:false,revision:eabConfigured?'a'.repeat(64):''} as T;}
  if(path.startsWith('/acme/providers/'))return {id:path.split('/').pop(),name:path.endsWith('zerossl')?'ZeroSSL':"Let's Encrypt",test:false,eab_required:path.endsWith('zerossl'),terms:'https://ca.example.test/terms'} as T;
 }
 if(path==='/acme/providers')return [{id:scenario==='invalid'?'letsencrypt':'pebble',name:scenario==='invalid'?"Let's Encrypt":'本地测试 CA',test:scenario!=='invalid'}] as T;
 if(path.startsWith('/acme/providers/'))return {id:scenario==='invalid'?'letsencrypt':'pebble',name:'本地测试 CA',test:scenario!=='invalid',terms:scenario==='invalid'?'https://letsencrypt.org/terms':''} as T;
 if(path==='/acme/accounts')return [] as T;
 if(path==='/acme/renewals')return [] as T;
 if(path===`/acme/orders?site_id=${id}`)return structuredClone(orders) as T;
 if(path==='/acme/orders'&&method==='POST'){
  const b=body as {site_id:string};if(!orders.length)orders.push({id:job,site_id:b.site_id,state:'running',phase:'challenge',error:'',created_at:new Date().toISOString(),certificate_id:''});
  return {job_id:job} as T;
 }
 if(path.endsWith('/settings/preview')&&method==='POST')return {revision:site.settings_revision,config_sha:'d'.repeat(64),current:'current fixture',candidate:'candidate fixture'} as T;
 if(path.endsWith('/settings')&&method==='POST')return {job_id:job} as T;
 throw Error('构造接口拒绝未知请求 '+method+' '+path);
};
createApp(defineComponent({setup(){const open=ref(true);return()=>h('main',[h('p','仅本地构造界面验收，不代表实际 CA 签发'),h('button',{onClick:()=>open.value=true},'打开网站设置'),h(SiteSettingsManager,{modelValue:open.value,'onUpdate:modelValue':(value:boolean)=>open.value=value,siteId:id,actor:'m748-fixture',csrf:'local-only',initialTab:'tls',api,onJob:async(value:string)=>{calls.push({view_job:value});publish();}})])}})).use(ElementPlus,{locale:zhCn}).mount('#app');
