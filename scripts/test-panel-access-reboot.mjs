#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const base = "http://127.0.0.1:19100";
const access = JSON.parse(
  fs.readFileSync(path.join(dev, "private/access.json"), "utf8"),
);
const ca = fs.readFileSync(path.join(root, ".local/panel-access-tls/ca.pem"));
const lima = path.join(dev, "tools/lima/bin/limactl");
const env = { ...process.env, LIMA_HOME: path.join(dev, "lima") };
let cookie = "";
let csrf = "";

async function login() {
  const response = await fetch(base + "/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: base },
    body: JSON.stringify({
      username: access.username,
      password: access.password,
    }),
  });
  if (!response.ok) throw new Error(`login failed: ${response.status}`);
  cookie = response.headers.get("set-cookie").split(";", 1)[0];
  csrf = (await response.json()).csrf;
}
async function api(endpoint) {
  const response = await fetch(base + "/api" + endpoint, {
    headers: { Cookie: cookie, "X-CSRF-Token": csrf },
  });
  if (!response.ok) throw new Error(`${endpoint}: HTTP ${response.status}`);
  return response.json();
}
function vm(...args) {
  return execFileSync(
    lima,
    ["shell", "--workdir=/workspace", "panel-dev", ...args],
    {
      encoding: "utf8",
      env,
    },
  );
}
function snapshot(name) {
  const value = JSON.parse(
    vm("sudo", "python3", "/workspace/scripts/snapshot-runtime-state.py"),
  );
  fs.writeFileSync(
    path.join(root, `.local/${name}.json`),
    JSON.stringify(value),
    { mode: 0o600 },
  );
  return value;
}
function httpsHealth() {
  return new Promise((resolve, reject) => {
    const request = https.get(
      {
        hostname: "127.0.0.1",
        port: 19443,
        path: "/api/health",
        servername: "panel.localhost",
        headers: { Host: "panel.localhost:19443" },
        ca,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
      },
      (response) => {
        const cert = response.socket.getPeerCertificate();
        const protocol = response.socket.getProtocol();
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () =>
          resolve({
            status: response.statusCode,
            protocol,
            fingerprint: cert.fingerprint256.replaceAll(":", "").toLowerCase(),
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    request.on("error", reject);
    request.setTimeout(8000, () => request.destroy(new Error("HTTPS timeout")));
  });
}
async function waitReady() {
  const deadline = Date.now() + 65000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(base + "/api/ready");
      if (response.ok) return;
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error("panel did not become ready after reboot");
}

await login();
const pending = (await api("/jobs")).filter((job) =>
  ["queued", "running", "needs_attention"].includes(job.state),
);
if (pending.length)
  throw new Error(`pending jobs prevent reboot: ${pending.length}`);
const settingBefore = await api("/panel-access");
if (!settingBefore.https_enabled) throw new Error("panel HTTPS is disabled");
const before = snapshot("m14-before-reboot-state");
const tlsBefore = await httpsHealth();
if (tlsBefore.status !== 200 || JSON.parse(tlsBefore.body).status !== "ok") {
  throw new Error("pre-reboot HTTPS health failed");
}

for (const args of [
  ["stop", "panel-dev"],
  ["start", "--tty=false", "panel-dev"],
]) {
  const result = spawnSync(lima, args, {
    env,
    encoding: "utf8",
    timeout: 90000,
  });
  if (result.status !== 0)
    throw new Error(
      result.stderr || result.stdout || `limactl ${args[0]} failed`,
    );
}
await waitReady();
await login();
const after = snapshot("m14-after-reboot-state");
if (JSON.stringify(after) !== JSON.stringify(before))
  throw new Error("resource snapshot changed after reboot");
const settingAfter = await api("/panel-access");
if (JSON.stringify(settingAfter) !== JSON.stringify(settingBefore))
  throw new Error("panel access state changed after reboot");
const tlsAfter = await httpsHealth();
if (
  tlsAfter.status !== 200 ||
  tlsAfter.fingerprint !== tlsBefore.fingerprint ||
  JSON.parse(tlsAfter.body).status !== "ok"
) {
  throw new Error("post-reboot HTTPS identity or health changed");
}
const services = vm(
  "sudo",
  "systemctl",
  "is-active",
  "nginx",
  "panel",
  "panel-executor",
)
  .trim()
  .split(/\s+/);
if (services.some((value) => value !== "active"))
  throw new Error(`services not active: ${services.join(",")}`);
const integrity = vm(
  "sudo",
  "sqlite3",
  "/var/lib/panel/panel.db",
  "PRAGMA integrity_check;",
).trim();
if (integrity !== "ok" || after.schema_version !== 19)
  throw new Error("database integrity or schema mismatch");

const report = {
  checks: [
    "entire VM reboot preserved panel access row and Nginx config checksum",
    "certificate identity and CA-verified HTTPS health persisted",
    "Nginx, panel API and executor returned active",
    "SQLite integrity and schema 19 verified",
    "all existing resource snapshots remained identical",
  ],
  revision: settingAfter.revision,
  certificate_id: settingAfter.certificate_id,
  protocol: tlsAfter.protocol,
  fingerprint: tlsAfter.fingerprint,
  schema: after.schema_version,
};
fs.writeFileSync(
  path.join(root, ".local/m14-panel-access-reboot-acceptance.json"),
  JSON.stringify(report, null, 2) + "\n",
  { mode: 0o600 },
);
console.log(
  JSON.stringify({
    ok: true,
    checks: report.checks.length,
    revision: report.revision,
  }),
);
