#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
const dev="/Volumes/MacSSD/MacData/PanelDev";
const access=JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE||path.join(dev,"private/access.json"),"utf8"));
const base=process.env.PANEL_BASE||"http://127.0.0.1:19100";
const instance=process.env.PANEL_VM||"panel-dev";
const workdir=process.env.PANEL_VM_WORKDIR||"/workspace";
let cookie="",csrf="";
const report={checks:[]};
function vm(...args){return execFileSync(path.join(dev,"tools/lima/bin/limactl"),["shell",`--workdir=${workdir}`,instance,...args],{encoding:"utf8",env:{...process.env,LIMA_HOME:path.join(dev,"lima")}})}
async function api(endpoint,body,method=body===undefined?"GET":"POST",expected=200){const headers={"Content-Type":"application/json",Origin:base};if(cookie)headers.Cookie=cookie;if(csrf)headers["X-CSRF-Token"]=csrf;headers["Idempotency-Key"]=crypto.randomUUID();const response=await fetch(base+"/api"+endpoint,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});const text=await response.text();if(response.status!==expected)throw new Error(`${endpoint}: expected ${expected}, got ${response.status}: ${text}`);return text?JSON.parse(text):{}}
const login=await fetch(base+"/api/login",{method:"POST",headers:{"Content-Type":"application/json",Origin:base},body:JSON.stringify({username:access.username,password:access.password})});
if(!login.ok)throw new Error(`login failed: ${login.status}`);cookie=login.headers.get("set-cookie").split(";",1)[0];csrf=(await login.json()).csrf;
const sleep=(ms)=>new Promise(resolve=>setTimeout(resolve,ms));
try{
  let page=await api("/security/firewall");
  const baseline={...page.config,rules:[...page.config.rules]};
  if(!page.status.available||!page.status.active)throw new Error(`firewall unavailable: ${JSON.stringify(page.status)}`);
  const candidate={...baseline,enabled:true,default_action:"drop",rules:[{id:"",name:"验收 TCP 端口",protocol:"tcp",source:"192.168.50.17/24",port_from:18080,port_to:18081,action:"accept",enabled:true},{id:"",name:"验收 IPv6 拒绝",protocol:"udp",source:"2001:db8::1/64",port_from:5353,port_to:5353,action:"drop",enabled:true}]};
  const preview=await api("/security/firewall/preview",candidate);
  for(const text of ["policy drop","192.168.50.0/24 tcp dport 18080-18081 accept","2001:db8::/64 udp dport 5353 drop","tcp dport { 22, 80, 443, 19443 } accept"]){if(!preview.config.includes(text))throw new Error(`preview missing ${text}`)}
  report.checks.push("structured IPv4/IPv6 rules normalized and nft -c preview passed");
  const beforeHash=vm("sudo","sha256sum","/etc/panel/firewall.nft").trim().split(/\s+/,1)[0];
  const first=await api("/security/firewall",candidate,"PUT",202);
  if(first.status!=="pending_confirmation")throw new Error("first apply did not enter pending state");
  const live=vm("sudo","nft","list","table","inet","panel");
  if(!live.includes("policy drop")||!live.includes("18080-18081"))throw new Error("candidate not loaded into kernel");
  const pendingDB=vm("sudo","sqlite3","/var/lib/panel/panel.db","select (select revision from security_firewall where id=1),count(*) from security_firewall_pending;").trim();
  if(pendingDB!==`${baseline.revision}|1`)throw new Error(`database committed before confirmation: ${pendingDB}`);
  report.checks.push("candidate loaded while persisted revision remained unchanged");
  await sleep(48000);
  const afterHash=vm("sudo","sha256sum","/etc/panel/firewall.nft").trim().split(/\s+/,1)[0];
  if(afterHash!==beforeHash)throw new Error("timeout did not restore byte-identical firewall config");
  page=await api("/security/firewall");
  if(page.config.revision!==baseline.revision||page.status.pending)throw new Error("expired pending state remained visible");
  report.checks.push("45-second systemd deadline restored old rules and pending database state was pruned");
  const second=await api("/security/firewall",candidate,"PUT",202);
  const committed=await api("/security/firewall/confirm",{change_id:second.change_id});
  if(!committed.enabled||committed.revision!==baseline.revision+1||committed.rules[0].source!=="192.168.50.0/24")throw new Error(`confirmed config mismatch: ${JSON.stringify(committed)}`);
  const timer=vm("sudo","systemctl","show","-p","ActiveState","--value",`panel-firewall-rollback@${second.change_id}.timer`).trim();
  if(timer!=="inactive")throw new Error(`confirmation timer still ${timer}`);
  report.checks.push("new connection confirmation committed revision and cancelled rollback timer");
  const restore={...committed,enabled:false,default_action:"accept",rules:[]};
  const third=await api("/security/firewall",restore,"PUT",202);
  const restored=await api("/security/firewall/confirm",{change_id:third.change_id});
  if(restored.enabled||restored.default_action!=="accept")throw new Error("safe allow mode not restored");
  const ssh=await api("/security/ssh");
  if(!ssh.available||!ssh.active||!ssh.enabled||!ssh.ports.includes(22)||ssh.password_authentication!=="no"||ssh.pubkey_authentication!=="yes")throw new Error(`SSH status mismatch: ${JSON.stringify(ssh)}`);
  if(!ssh.warnings.some(x=>x.includes("X11"))||!ssh.warnings.some(x=>x.includes("尝试次数")))throw new Error("expected SSH warnings missing");
  report.checks.push("safe allow mode restored","sshd -T and systemd state parsed with expected warnings");
  const audit=Number(vm("sudo","sqlite3","/var/lib/panel/panel.db","select count(*) from audit_logs where action='security.firewall.update' and result='success';").trim());
  if(audit<2)throw new Error("firewall audit records missing");
  report.checks.push("confirmed changes audited");report.revision=restored.revision;report.ssh_warnings=ssh.warnings.length;
}finally{try{await api("/logout",{})}catch{}}
fs.mkdirSync(path.join(root,".local"),{recursive:true});fs.writeFileSync(process.env.PANEL_SECURITY_REPORT||path.join(root,".local/m15-security-acceptance.json"),JSON.stringify(report,null,2)+"\n",{mode:0o600});
console.log(JSON.stringify({ok:true,checks:report.checks.length,revision:report.revision,ssh_warnings:report.ssh_warnings}));
