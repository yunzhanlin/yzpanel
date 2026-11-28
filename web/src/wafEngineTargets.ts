export interface NginxTarget { id:string; version:string; status:string; label:string }
export interface EngineStatus {
  job_id:string; state:string; error?:string; architecture?:string; engine_version?:string; crs_version?:string;
  nginx_version?:string; nginx_release_id?:string; nginx_program_id?:string;
  integrity_verified:boolean; module_abi_validated:boolean; build_only:boolean; steps:{time:string;message:string}[];
}
export interface RuntimeInventory {
  installed:{id:string;family:string;version:string;status:string}[];
  catalog:{family:string;releases?:{id:string}[]}[];
  active_nginx?:string; nginx_selection_state?:string;
}
export const nginxTargetID = (id:unknown):id is string => typeof id === "string" && (id === "nginx-system" || /^nginx-\d+\.\d+\.\d+$/.test(id));
export function installedNginxTargets(input:RuntimeInventory):NginxTarget[] {
  if(!Array.isArray(input?.installed)||!Array.isArray(input?.catalog))throw new Error("Nginx 版本清单无法核验");
  const allowed=new Set(["nginx-system",...input.catalog.filter(x=>x.family==="nginx").flatMap(x=>x.releases||[]).map(x=>x.id)]);
  const seen=new Set<string>();
  return input.installed.filter(x=>x.family==="nginx"&&nginxTargetID(x.id)&&allowed.has(x.id)&&["installed","verified_base"].includes(x.status)).map(x=>{
    if(seen.has(x.id)||typeof x.version!=="string"||!x.version.trim())throw new Error("Nginx 版本清单重复或缺少版本");
    seen.add(x.id);return {...x,label:x.id==="nginx-system"?`系统 Nginx · ${x.version.replace(/^nginx version:\s*nginx\//,"")}`:`Nginx ${x.version}`};
  });
}
export function boundNginxProgram(e:EngineStatus):string {
  const program=e.nginx_program_id||e.nginx_release_id||"";
  if(!nginxTargetID(program)||e.nginx_program_id&&e.nginx_release_id&&e.nginx_program_id!==e.nginx_release_id)return "";
  return program;
}
export const verifiedEngine = (e:EngineStatus) => e.state==="ready"&&e.integrity_verified===true&&e.module_abi_validated===true&&e.build_only===true;
export function engineCompatibility(e:EngineStatus,targets:NginxTarget[],active:string,known:boolean) {
  const program=boundNginxProgram(e);
  if(!known)return {selectable:false,label:"状态待核对",kind:"warning" as const};
  if(!verifiedEngine(e))return {selectable:false,label:e.state==="ready"?"完整性待核对":"尚未完成验证",kind:"warning" as const};
  if(!program)return {selectable:false,label:"程序绑定未核对",kind:"warning" as const};
  if(!targets.some(x=>x.id===program))return {selectable:false,label:"目标版本未安装",kind:"warning" as const};
  if(!active)return {selectable:false,label:"当前入口待核对",kind:"warning" as const};
  if(program!==active)return {selectable:false,label:`为 ${program} 预构建`,kind:"info" as const};
  return {selectable:true,label:"兼容当前入口",kind:"success" as const};
}
export interface WafBuildIntent { key:string; target:string }
export function parseWafBuildIntent(raw:string|null):WafBuildIntent|undefined {
  if(!raw)return;
  try {const v=JSON.parse(raw);if(Object.keys(v).length===2&&/^[a-f0-9]{32}$/.test(v.key)&&nginxTargetID(v.target))return {key:v.key,target:v.target};}catch{/* Only a closed request identity is restored. */}
}
type API=<T>(path:string,method?:string,body?:unknown,key?:string)=>Promise<T>;
export async function submitWafBuild(api:API,intent:WafBuildIntent):Promise<string> {
  if(!parseWafBuildIntent(JSON.stringify(intent)))throw new Error("构建请求身份或目标无效");
  const out=await api<{job_id:string}>("/software/nginx-waf/engine/build","POST",{nginx_release_id:intent.target},intent.key);
  if(!/^[a-f0-9]{32}$/.test(out.job_id))throw new Error("构建任务标识无法核验，请核对原请求");
  return out.job_id;
}
export async function lookupWafBuild(api:API,intent:WafBuildIntent):Promise<string|undefined> {
  if(!parseWafBuildIntent(JSON.stringify(intent)))throw new Error("构建请求身份或目标无效");
  const out=await api<{found:boolean;job_id?:string;nginx_release_id:string}>(`/software/nginx-waf/engine/requests/${intent.key}?nginx_release_id=${encodeURIComponent(intent.target)}`);
  if(typeof out.found!=="boolean"||out.nginx_release_id!==intent.target||out.found&&!/^[a-f0-9]{32}$/.test(out.job_id||"")||!out.found&&!!out.job_id)throw new Error("原构建请求的目标或任务响应不符");
  return out.found?out.job_id:undefined;
}
