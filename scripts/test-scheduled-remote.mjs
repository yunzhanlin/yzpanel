#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
const dev="/Volumes/MacSSD/MacData/PanelDev",base="http://127.0.0.1:19100";
const access=JSON.parse(fs.readFileSync(path.join(dev,"private/access.json"),"utf8"));let cookie="",csrf="",remote,schedule;
async function api(endpoint,body,method=body===undefined?"GET":"POST"){const headers={"Content-Type":"application/json",Origin:base};if(cookie)headers.Cookie=cookie;if(csrf)headers["X-CSRF-Token"]=csrf;const response=await fetch(base+"/api"+endpoint,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});const text=await response.text();if(!response.ok)throw new Error(`${endpoint}: ${response.status}: ${text}`);return text?JSON.parse(text):{}}
function vm(...args){return execFileSync(path.join(dev,"tools/lima/bin/limactl"),["shell","--workdir=/workspace","panel-dev",...args],{encoding:"utf8",env:{...process.env,LIMA_HOME:path.join(dev,"lima")}})}
const sleep=(ms)=>new Promise(resolve=>setTimeout(resolve,ms));
const login=await fetch(base+"/api/login",{method:"POST",headers:{"Content-Type":"application/json",Origin:base},body:JSON.stringify({username:access.username,password:access.password})});cookie=login.headers.get("set-cookie").split(";",1)[0];csrf=(await login.json()).csrf;
const report={checks:[]};
try{
 remote=(await api("/backups/remotes")).remotes.at(-1);if(!remote)throw new Error("no WebDAV acceptance remote");
 await api(`/backups/remotes/${remote.id}`,{name:remote.name,base_url:remote.base_url,username:remote.username,password:"",path_prefix:remote.path_prefix,enabled:true},"PUT");
 try{vm("sudo","systemctl","stop","panel-test-webdav.service")}catch{}
 vm("sudo","systemd-run","--unit=panel-test-webdav.service","--property=Restart=on-failure","/usr/bin/python3","/workspace/scripts/test-webdav-server.py","--root","/var/lib/panel-webdav-test","--username","panel-test","--password","dav-test-secret");await sleep(300);
 const site=(await api("/sites")).find(value=>!["provisioning","needs_attention"].includes(value.status));if(!site)throw new Error("no ready site");
 schedule=await api("/schedules",{name:`计划自动远传验收 ${Date.now()}`,kind:"site_backup",target_id:site.id,remote_id:remote.id,schedule_type:"daily",timezone:"Asia/Shanghai",minute:23,hour:5,weekday:1,retention_count:2,enabled:false});
 if(schedule.remote_name!==remote.name)throw new Error("remote name missing from schedule");
 await api(`/schedules/${schedule.id}/run`,{});let run,copy,deadline=Date.now()+45000;
 while(Date.now()<deadline){run=(await api("/schedules/runs?limit=100")).runs.find(value=>value.schedule_id===schedule.id);if(run?.state==="failed")throw new Error(JSON.stringify(run));if(run?.state==="succeeded"){copy=(await api("/backups/remote-copies")).copies.find(value=>value.remote_id===remote.id&&value.artifact_id===run.artifact_id);if(copy?.state==="succeeded")break;if(copy?.state==="failed")throw new Error(JSON.stringify(copy));}await sleep(500)}
 if(!run||run.state!=="succeeded"||!copy||copy.state!=="succeeded")throw new Error("scheduled remote timeout");
 const remoteFile=`/var/lib/panel-webdav-test/dav${copy.remote_path}`;const sha=vm("sudo","sha256sum",remoteFile).trim().split(/\s+/,1)[0];if(sha!==copy.sha256)throw new Error("scheduled remote hash mismatch");
 report.checks.push("schedule persisted remote selection","local backup succeeded","remote copy auto queued","remote copy readback verified");report.schedule_id=schedule.id;report.copy_id=copy.id;
}finally{
 if(schedule){try{const current=(await api("/schedules")).schedules.find(value=>value.id===schedule.id);if(current)await api(`/schedules/${schedule.id}`,{revision:current.revision,confirm_name:current.name},"DELETE")}catch(error){report.cleanup_error=String(error)}}
 if(remote){try{remote=(await api("/backups/remotes")).remotes.find(value=>value.id===remote.id)||remote;await api(`/backups/remotes/${remote.id}`,{name:remote.name,base_url:remote.base_url,username:remote.username,password:"",path_prefix:remote.path_prefix,enabled:false},"PUT")}catch(error){report.cleanup_error=String(error)}}
 try{vm("sudo","systemctl","stop","panel-test-webdav.service")}catch{};try{await api("/logout",{})}catch{}
}
fs.writeFileSync(path.join(process.cwd(),".local/m13-scheduled-remote.json"),JSON.stringify(report,null,2)+"\n",{mode:0o600});console.log(JSON.stringify({ok:!report.cleanup_error,checks:report.checks.length}));
