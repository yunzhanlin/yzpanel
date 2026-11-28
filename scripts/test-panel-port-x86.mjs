#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";

const base = process.env.PANEL_BASE || "http://127.0.0.1:19129";
const origin = process.env.PANEL_ORIGIN || "http://127.0.0.1:19100";
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(fs.readFileSync(process.env.PANEL_ACCESS_FILE || path.join(dev, "private/x86-access.json"), "utf8"));
const material = path.resolve(".local/panel-access-tls");
const lima = path.join(dev, "tools/lima/bin/limactl");
const limaEnv = { ...process.env, LIMA_HOME: path.join(dev, "lima") };
let cookie = "", csrf = "", initial, changed = false, holder, stage = "login";
async function api(endpoint, body, method = body === undefined ? "GET" : "POST", expected = 200) {
  const response = await fetch(base + "/api" + endpoint, { method, headers: { "Content-Type": "application/json", Cookie: cookie, Origin: origin, "X-CSRF-Token": csrf, ...(method === "POST" ? { "Idempotency-Key": randomUUID() } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (response.status !== expected) throw new Error(`${method} ${endpoint}: HTTP ${response.status}, expected ${expected}`);
  return response.json();
}
function vm(...args) {
  return execFileSync(lima, ["shell", "--workdir=/workspace", "panel-install-x86", ...args], { env: limaEnv, encoding: "utf8", timeout: 20000 }).trim();
}
try {
  const login = await fetch(base + "/api/login", { method: "POST", headers: { "Content-Type": "application/json", Origin: origin }, body: JSON.stringify({ username: access.username, password: access.password }) });
  if (!login.ok) throw new Error(`login HTTP ${login.status}`);
  cookie = login.headers.get("set-cookie").split(";", 1)[0];
  csrf = (await login.json()).csrf;
  initial = await api("/panel-access");
  if (initial.port !== 19443) throw new Error(`unexpected initial port ${initial.port}`);
  stage = "certificate and preview";
  const list = await api("/certificates");
  let cert = list.find(item => item.status === "valid" && item.domains.includes("panel.localhost"));
  if (!cert) cert = await api("/certificates", { name: "本机面板 TLS 验收", certificate_pem: fs.readFileSync(path.join(material, "browser.pem"), "utf8"), private_key_pem: fs.readFileSync(path.join(material, "browser.key"), "utf8") }, "POST", 201);
  const candidate = { ...initial, port: 19444, domain: "panel.localhost", certificate_id: cert.id, https_enabled: true };
  const preview = await api("/panel-access/preview", candidate, "POST");
  if (!preview.config.includes("listen 127.0.0.1:19444 ssl;") || preview.config.includes("listen 127.0.0.1:19443 ssl;")) throw new Error("preview did not isolate alternate port");
  stage = "apply alternate HTTPS port";
  const updated = await api("/panel-access", candidate, "PUT");
  changed = true;
  if (updated.port !== 19444 || !updated.https_enabled || updated.revision !== initial.revision + 1) throw new Error("alternate port not committed");
  stage = "real TLS and rollback boundary";
  const health = vm("bash", "-lc", "curl --noproxy '*' --fail --silent --show-error --cacert /workspace/.local/panel-access-tls/ca.pem --resolve panel.localhost:19444:127.0.0.1 https://panel.localhost:19444/api/health");
  if (JSON.parse(health).status !== "ok") throw new Error("alternate HTTPS health failed");
  stage = "occupied-port rollback";
  holder = spawn(lima, ["shell", "--workdir=/workspace", "panel-install-x86", "timeout", "15s", "python3", "-u", "-c", "import socket,time;s=socket.socket();s.bind(('127.0.0.1',19445));s.listen();print('READY',flush=True);time.sleep(14)"], { env: limaEnv, stdio: ["ignore", "pipe", "ignore"] });
  await new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error("occupied-port fixture did not bind")), 5000);
    holder.stdout.on("data", chunk => { if (String(chunk).includes("READY")) { clearTimeout(deadline); resolve(); } });
    holder.once("exit", code => { clearTimeout(deadline); reject(new Error(`occupied-port fixture exited ${code}`)); });
  });
  await api("/panel-access", { ...updated, port: 19445 }, "PUT", 409);
  const afterConflict = await api("/panel-access");
  if (afterConflict.port !== 19444 || !afterConflict.https_enabled) throw new Error("occupied-port attempt changed live entry");
  const healthAfterConflict = vm("bash", "-lc", "curl --noproxy '*' --fail --silent --show-error --cacert /workspace/.local/panel-access-tls/ca.pem --resolve panel.localhost:19444:127.0.0.1 https://panel.localhost:19444/api/health");
  if (JSON.parse(healthAfterConflict).status !== "ok") throw new Error("existing TLS entry failed after occupied-port rollback");
  holder.kill();
  holder = null;
  await api("/panel-access", { ...updated, port: 19100 }, "PUT", 409);
  const afterRejected = await api("/panel-access");
  if (afterRejected.port !== 19444) throw new Error("reserved-port rejection changed live config");
  stage = "restore original entry";
  const restored = await api("/panel-access", { ...initial, revision: afterRejected.revision }, "PUT");
  changed = false;
  if (restored.port !== initial.port || restored.https_enabled !== initial.https_enabled) throw new Error("original entry not restored");
  const rescue = await fetch(base + "/api/ready");
  if (!rescue.ok) throw new Error("rescue entry unhealthy after port change");
  console.log(JSON.stringify({ ok: true, migratedPort: initial.port, testedPort: updated.port, tlsVerified: true, occupiedPortRolledBack: true, reservedPortRejected: true, rescueReady: true }));
} catch (error) {
  console.error(`panel port x86 check failed at ${stage}: ${String(error).split("\n")[0]}`);
  process.exitCode = 1;
} finally {
  holder?.kill();
  if (changed && initial) {
    try { const current = await api("/panel-access"); await api("/panel-access", { ...initial, revision: current.revision }, "PUT"); }
    catch (error) { console.error(`panel port cleanup failed: ${String(error).split("\n")[0]}`); process.exitCode = 1; }
  }
}
