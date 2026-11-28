import {createApp,h} from 'vue';import ElementPlus from 'element-plus';import 'element-plus/dist/index.css';import PanelUpdateManager from '../../src/PanelUpdateManager.vue';
const mode=new URLSearchParams(location.search).get('case')||'normal';const store='fixture-update-'+mode;const state=JSON.parse(localStorage.getItem(store)||'{"posts":0,"reads":0}');
const persist=()=>localStorage.setItem(store,JSON.stringify(state));const output=document.createElement('output');output.setAttribute('aria-label','请求记录');document.body.append(output);const show=()=>{output.textContent=JSON.stringify(state)};show();
const api=async<T>(path:string,method='GET',body?:unknown):Promise<T>=>{
 if(path.endsWith('/check'))return {current:'0.1.0-dev.717-m750',version:'0.1.0-dev.718-m751',repository:'yunzhanlin/yzpanel',update_available:true,preview:true,blocked_reason:mode==='busy'?'有安装或维护任务尚未完成，请完成原任务后更新':''}as T;
 if(method==='POST'){state.posts++;state.body=body;state.phase='installing';persist();show();if(mode==='lost')throw Error('connection lost');return {job:{id:'a'.repeat(32),phase:'accepted',release:{version:'0.1.0-dev.718-m751'}}}as T;}
 if(state.phase){state.reads++;if(state.reads>=3)state.phase='succeeded';persist();show();return {current:state.phase==='succeeded'?'0.1.0-dev.718-m751':'0.1.0-dev.717-m750',job:{id:'a'.repeat(32),phase:state.phase,release:{version:'0.1.0-dev.718-m751'}}}as T;}
 return {current:'0.1.0-dev.717-m750',job:null}as T;
};
const style=document.createElement('style');style.textContent='body{margin:0;background:#f2f6f8;font:14px sans-serif;color:#172d45}main{box-sizing:border-box;max-width:420px;margin:24px auto;padding:20px;background:white;border-radius:6px}h2{font-size:16px;margin-top:0}output{display:block;overflow-wrap:anywhere;font-size:12px;margin:20px}';document.head.append(style);
createApp({render:()=>h('main',[h('h2','系统信息'),h(PanelUpdateManager,{api,version:state.phase==='succeeded'?'0.1.0-dev.718-m751':'0.1.0-dev.717-m750'})])}).use(ElementPlus).mount('#app');
