#!/usr/bin/env node
// Real VM acceptance for the scheduled, sandboxed Shell task.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const access = JSON.parse(fs.readFileSync(path.join(dev, "private/access.json"), "utf8"));
const base = "http://127.0.0.1:19100";
const nonce = crypto.randomBytes(6).toString("hex");
const marker = `admin-script-${nonce}.txt`;
let cookie = "", csrf = "";
const created = [];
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
function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
async function schedule(name, script, timeout = 12) {
  return api("/schedules", { name, kind: "admin_script", target_id: "0".repeat(32), schedule_type: "daily", timezone: "Asia/Shanghai", minute: 17, hour: 4, weekday: 1, retention_count: 1, enabled: false, script, timeout_seconds: timeout });
}
async function waitRun(scheduleId, expected, timeoutMs = 35000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const rows = (await api("/schedules/runs?limit=100")).runs;
    const row = rows.find((value) => value.schedule_id === scheduleId);
    if (row && ["succeeded", "failed", "skipped"].includes(row.state)) {
      if (row.state !== expected) throw new Error(`unexpected run state: ${JSON.stringify(row)}`);
      return row;
    }
    await sleep(500);
  }
  throw new Error("schedule run timeout");
}

const login = await fetch(base + "/api/login", { method: "POST", headers: { "Content-Type": "application/json", Origin: base }, body: JSON.stringify({ username: access.username, password: access.password }) });
if (!login.ok) throw new Error(`login failed: ${login.status}`);
cookie = login.headers.get("set-cookie").split(";", 1)[0];
csrf = (await login.json()).csrf;
try {
  const success = await schedule(`受限脚本真实验收 ${nonce}`, `#!/bin/bash
set -euo pipefail
test "$(id -u)" -ne 0
printf 'owned-by=%s\\n' "$(id -un)" > /var/lib/panel-tasks/work/${marker}
if touch /etc/panel-script-escape 2>/dev/null; then exit 31; fi
if curl --silent --max-time 1 http://127.0.0.1:19100/api/health >/dev/null 2>&1; then exit 32; fi
printf 'isolation-ok uid=%s user=%s\\n' "$(id -u)" "$(id -un)"
`);
  created.push(success);
  await api(`/schedules/${success.id}/run`, {});
  const good = await waitRun(success.id, "succeeded");
  if (!good.log.includes("isolation-ok") || !good.log.includes("user=panel-task")) throw new Error(`identity evidence missing: ${JSON.stringify(good)}`);
  const owner = vm("sudo", "stat", "-c", "%U:%G:%a", `/var/lib/panel-tasks/work/${marker}`).trim();
  if (!owner.startsWith("panel-task:panel-task:")) throw new Error(`unexpected marker owner: ${owner}`);
  report.checks.push("non-root identity", "network namespace denied", "read-only system denied", "work directory write allowed");

  const failed = await schedule(`失败脚本单次执行 ${nonce}`, "echo expected-failure\nexit 7\n", 5);
  created.push(failed);
  await api(`/schedules/${failed.id}/run`, {});
  const bad = await waitRun(failed.id, "failed");
  if (!bad.error.includes("expected-failure")) throw new Error(`failure output missing: ${JSON.stringify(bad)}`);
  const direct = vm("sudo", "sqlite3", "/var/lib/panel/panel.db", `select attempts||':'||state from schedule_direct_jobs where run_id='${bad.id}';`).trim();
  if (direct !== "1:failed") throw new Error(`failure replay state invalid: ${direct}`);
  const receipt = JSON.parse(vm("sudo", "cat", `/var/lib/panel-executor/admin-scripts/${bad.id}.json`));
  if (receipt.state !== "failed") throw new Error(`receipt state invalid: ${receipt.state}`);
  report.checks.push("failure persisted", "failed side effect not retried", "durable executor receipt");
  report.success_run = good.id;
  report.failed_run = bad.id;
} finally {
  for (const item of created) {
    try {
      const current = (await api("/schedules")).schedules.find((value) => value.id === item.id);
      if (current) await api(`/schedules/${item.id}`, { revision: current.revision, confirm_name: current.name }, "DELETE");
    } catch (error) {
      (report.cleanup_errors ||= []).push(String(error));
    }
  }
  try { vm("sudo", "rm", "-f", `/var/lib/panel-tasks/work/${marker}`); } catch {}
  try { await api("/logout", {}); } catch {}
}
fs.writeFileSync(path.join(root, ".local/m13-admin-script-acceptance.json"), JSON.stringify(report, null, 2) + "\n", { mode: 0o600 });
console.log(JSON.stringify({ ok: !report.cleanup_errors, checks: report.checks.length }));
