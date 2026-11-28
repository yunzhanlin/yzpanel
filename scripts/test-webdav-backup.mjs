#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(fs.readFileSync(path.join(dev, "private/access.json"), "utf8"));
const base = "http://127.0.0.1:19100";
const nonce = crypto.randomBytes(5).toString("hex");
let cookie = "", csrf = "", remote;
const report = { checks: [] };

async function api(endpoint, body, method = body === undefined ? "GET" : "POST") {
  const headers = { "Content-Type": "application/json", Origin: base };
  if (cookie) headers.Cookie = cookie;
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const response = await fetch(base + "/api" + endpoint, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await response.text();
  if (!response.ok) throw new Error(`${endpoint}: HTTP ${response.status}: ${text}`);
  return text ? JSON.parse(text) : {};
}
function vm(...args) {
  return execFileSync(path.join(dev, "tools/lima/bin/limactl"), ["shell", "--workdir=/workspace", "panel-dev", ...args], { encoding: "utf8", env: { ...process.env, LIMA_HOME: path.join(dev, "lima") } });
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitCopy(remoteID, item, expected, timeout = 45000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const row = (await api("/backups/remote-copies")).copies.find((value) => value.remote_id === remoteID && value.artifact_kind === item.kind && value.artifact_id === item.id);
    if (row && ["succeeded", "failed"].includes(row.state)) {
      if (row.state !== expected) throw new Error(`unexpected remote copy: ${JSON.stringify(row)}`);
      return row;
    }
    await sleep(500);
  }
  throw new Error("remote copy timeout");
}
function startDAV() {
  try { vm("sudo", "systemctl", "stop", "panel-test-webdav.service"); } catch {}
  vm("sudo", "systemd-run", "--unit=panel-test-webdav.service", "--property=Restart=on-failure", "/usr/bin/python3", "/workspace/scripts/test-webdav-server.py", "--root", "/var/lib/panel-webdav-test", "--username", "panel-test", "--password", "dav-test-secret");
}

const login = await fetch(base + "/api/login", { method: "POST", headers: { "Content-Type": "application/json", Origin: base }, body: JSON.stringify({ username: access.username, password: access.password }) });
if (!login.ok) throw new Error(`login failed: ${login.status}`);
cookie = login.headers.get("set-cookie").split(";", 1)[0]; csrf = (await login.json()).csrf;
try {
  vm("sudo", "install", "-d", "-m", "0700", "/var/lib/panel-webdav-test/dav");
  startDAV();
  await sleep(300);
  for (const old of (await api("/backups/remotes")).remotes.filter((item) => item.name.startsWith("M13 本地隔离 WebDAV"))) {
    try {
      if (!old.last_test_at) await api(`/backups/remotes/${old.id}`, {}, "DELETE");
      else if (old.enabled) await api(`/backups/remotes/${old.id}`, { name: old.name, base_url: old.base_url, username: old.username, password: "", path_prefix: old.path_prefix, enabled: false }, "PUT");
    } catch {}
  }
  remote = await api("/backups/remotes", { name: `M13 本地隔离 WebDAV ${nonce}`, base_url: "http://127.0.0.1:19091/dav", username: "panel-test", password: "dav-test-secret", path_prefix: `m13-${nonce}`, enabled: true });
  await api(`/backups/remotes/${remote.id}/test`, {});
  const stored = vm("sudo", "sqlite3", "/var/lib/panel/panel.db", `select instr(CAST(password_cipher AS TEXT),'dav-test-secret') from backup_remotes where id='${remote.id}';`).trim();
  if (stored !== "0") throw new Error("WebDAV password stored as plaintext");
  report.checks.push("encrypted credential", "authenticated PROPFIND");

  const backups = (await api("/backups")).backups.sort((a, b) => a.bytes - b.bytes);
  if (backups.length < 2) throw new Error("need two local backups for outage acceptance");
  const first = backups[0], second = backups.find((item) => item.id !== first.id);
  await api(`/backups/${first.kind}/${first.id}/remotes/${remote.id}`, {});
  const copied = await waitCopy(remote.id, first, "succeeded");
  const remoteFile = `/var/lib/panel-webdav-test/dav${copied.remote_path}`;
  const actualSHA = vm("sudo", "sha256sum", remoteFile).trim().split(/\s+/, 1)[0];
  if (actualSHA !== first.sha256) throw new Error(`remote sha mismatch: ${actualSHA}`);
  JSON.parse(vm("sudo", "cat", remoteFile + ".manifest.json"));
  report.checks.push("temporary upload and MOVE", "remote readback SHA-256", "recovery manifest");

  vm("sudo", "systemctl", "stop", "panel-test-webdav.service");
  await api(`/backups/${second.kind}/${second.id}/remotes/${remote.id}`, {});
  const failed = await waitCopy(remote.id, second, "failed");
  if (failed.attempts !== 3 || !failed.error) throw new Error(`outage retry evidence missing: ${JSON.stringify(failed)}`);
  report.checks.push("disconnect retried three times", "failure persisted without false success");

  startDAV();
  await api(`/backups/${second.kind}/${second.id}/remotes/${remote.id}`, {});
  const recovered = await waitCopy(remote.id, second, "succeeded");
  const recoveredFile = `/var/lib/panel-webdav-test/dav${recovered.remote_path}`;
  const recoveredSHA = vm("sudo", "sha256sum", recoveredFile).trim().split(/\s+/, 1)[0];
  if (recoveredSHA !== second.sha256) throw new Error("recovered remote SHA mismatch");
  report.checks.push("manual retry after outage", "recovered object verified");
  report.remote_id = remote.id; report.success_copy = copied.id; report.recovered_copy = recovered.id;
} finally {
  if (remote) {
    try {
      remote = (await api("/backups/remotes")).remotes.find((item) => item.id === remote.id) || remote;
      await api(`/backups/remotes/${remote.id}`, { name: remote.name, base_url: remote.base_url, username: remote.username, password: "", path_prefix: remote.path_prefix, enabled: false }, "PUT");
    } catch (error) { report.cleanup_error = String(error); }
  }
  try { vm("sudo", "systemctl", "stop", "panel-test-webdav.service"); } catch {}
  try { await api("/logout", {}); } catch {}
}
fs.writeFileSync(path.join(root, ".local/m13-webdav-acceptance.json"), JSON.stringify(report, null, 2) + "\n", { mode: 0o600 });
console.log(JSON.stringify({ ok: !report.cleanup_error, checks: report.checks.length }));
