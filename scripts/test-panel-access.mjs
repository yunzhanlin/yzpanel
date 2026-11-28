#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import https from "node:https";
import tls from "node:tls";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dev = "/Volumes/MacSSD/MacData/PanelDev";
const material = path.join(root, ".local/panel-access-tls");
const access = JSON.parse(
  fs.readFileSync(path.join(dev, "private/access.json"), "utf8"),
);
const base = "http://127.0.0.1:19100";
const secureOrigin = "https://panel.localhost:19443";
const ca = fs.readFileSync(path.join(material, "ca.pem"));
let cookie = "";
let csrf = "";
const report = { checks: [], domain: "panel.localhost", port: 19443 };

async function api(
  endpoint,
  body,
  method = body === undefined ? "GET" : "POST",
  expected = 200,
) {
  const headers = { "Content-Type": "application/json", Origin: base };
  if (cookie) headers.Cookie = cookie;
  if (csrf) headers["X-CSRF-Token"] = csrf;
  if (method === "POST") headers["Idempotency-Key"] = crypto.randomUUID();
  const response = await fetch(base + "/api" + endpoint, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  if (response.status !== expected) {
    throw new Error(
      `${endpoint}: expected HTTP ${expected}, got ${response.status}: ${text}`,
    );
  }
  return text ? JSON.parse(text) : {};
}

function vm(...args) {
  return execFileSync(
    path.join(dev, "tools/lima/bin/limactl"),
    ["shell", "--workdir=/workspace", "panel-dev", ...args],
    {
      encoding: "utf8",
      env: { ...process.env, LIMA_HOME: path.join(dev, "lima") },
    },
  );
}

function secureRequest({
  method = "GET",
  pathName = "/api/health",
  origin,
  body,
  servername = "panel.localhost",
  minVersion = "TLSv1.2",
  maxVersion,
}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers = { Host: "panel.localhost:19443" };
    if (origin) headers.Origin = origin;
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = Buffer.byteLength(payload);
    }
    const request = https.request(
      {
        hostname: "127.0.0.1",
        port: 19443,
        path: pathName,
        method,
        servername,
        ca,
        rejectUnauthorized: true,
        minVersion,
        ...(maxVersion ? { maxVersion } : {}),
        headers,
      },
      (response) => {
        const chunks = [];
        const protocol = response.socket?.getProtocol() || "";
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () =>
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            protocol,
          }),
        );
      },
    );
    request.on("error", reject);
    request.setTimeout(8000, () =>
      request.destroy(new Error("HTTPS request timed out")),
    );
    if (payload !== undefined) request.write(payload);
    request.end();
  });
}

const login = await fetch(base + "/api/login", {
  method: "POST",
  headers: { "Content-Type": "application/json", Origin: base },
  body: JSON.stringify({
    username: access.username,
    password: access.password,
  }),
});
if (!login.ok) throw new Error(`HTTP login failed: ${login.status}`);
cookie = login.headers.get("set-cookie").split(";", 1)[0];
csrf = (await login.json()).csrf;

try {
  const certificate = await api(
    "/certificates",
    {
      name: `M14 面板入口 ${Date.now()}`,
      certificate_pem: fs.readFileSync(
        path.join(material, "browser.pem"),
        "utf8",
      ),
      private_key_pem: fs.readFileSync(
        path.join(material, "browser.key"),
        "utf8",
      ),
    },
    "POST",
    201,
  );
  if (JSON.stringify(certificate).includes("BEGIN "))
    throw new Error("certificate API leaked material");
  let current = await api("/panel-access");
  const candidate = {
    ...current,
    domain: "panel.localhost",
    certificate_id: certificate.id,
    allowed_cidrs: ["10.0.0.1/8", "10.0.0.0/8"],
    https_enabled: true,
  };
  const preview = await api("/panel-access/preview", candidate);
  for (const directive of [
    "listen 127.0.0.1:19443 ssl;",
    "ssl_protocols TLSv1.2 TLSv1.3;",
    "allow 10.0.0.0/8;",
    "deny all;",
  ]) {
    if (!preview.config.includes(directive))
      throw new Error(`preview missing ${directive}`);
  }
  report.checks.push("validated Nginx preview");

  current = await api("/panel-access", candidate, "PUT");
  if (
    !current.https_enabled ||
    current.allowed_cidrs.join(",") !== "10.0.0.0/8"
  ) {
    throw new Error(`panel access not normalized: ${JSON.stringify(current)}`);
  }
  report.revision = current.revision;
  report.certificate_id = certificate.id;
  report.checks.push("certificate deployed and HTTPS entry committed");

  const health12 = await secureRequest({
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.2",
  });
  if (
    health12.status !== 200 ||
    health12.protocol !== "TLSv1.2" ||
    JSON.parse(health12.body).status !== "ok"
  ) {
    throw new Error(`TLS 1.2 health failed: ${JSON.stringify(health12)}`);
  }
  const health13 = await secureRequest({
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
  });
  if (health13.status !== 200 || health13.protocol !== "TLSv1.3") {
    throw new Error(`TLS 1.3 health failed: ${JSON.stringify(health13)}`);
  }
  report.checks.push(
    "CA and hostname verified over TLS 1.2",
    "CA and hostname verified over TLS 1.3",
  );

  let legacyRejected = false;
  try {
    await secureRequest({ minVersion: "TLSv1.1", maxVersion: "TLSv1.1" });
  } catch {
    legacyRejected = true;
  }
  if (!legacyRejected) throw new Error("TLS 1.1 was accepted");
  let wrongNameRejected = false;
  try {
    await secureRequest({ servername: "wrong.localhost" });
  } catch {
    wrongNameRejected = true;
  }
  if (!wrongNameRejected) throw new Error("wrong TLS server name was accepted");
  report.checks.push("TLS 1.1 rejected", "wrong certificate hostname rejected");

  const secureLogin = await secureRequest({
    method: "POST",
    pathName: "/api/login",
    origin: secureOrigin,
    body: { username: access.username, password: access.password },
  });
  const setCookie = (secureLogin.headers["set-cookie"] || []).join(";");
  if (
    secureLogin.status !== 200 ||
    !/;\s*Secure/i.test(setCookie) ||
    !/;\s*HttpOnly/i.test(setCookie) ||
    !/SameSite=Strict/i.test(setCookie)
  ) {
    throw new Error("HTTPS login cookie flags missing");
  }
  const foreign = await secureRequest({
    method: "POST",
    pathName: "/api/login",
    origin: "https://attacker.invalid",
    body: { username: access.username, password: access.password },
  });
  if (foreign.status !== 403 || !foreign.body.includes("请求来源不被允许")) {
    throw new Error(
      `foreign origin was not rejected: ${foreign.status} ${foreign.body}`,
    );
  }
  report.checks.push(
    "Secure HttpOnly SameSite cookie",
    "foreign Origin rejected",
  );

  const beforeStale = vm("sudo", "sha256sum", "/etc/panel/panel-access.conf")
    .trim()
    .split(/\s+/, 1)[0];
  await api(
    "/panel-access",
    {
      ...candidate,
      revision: current.revision - 1,
      allowed_cidrs: ["172.16.0.0/12"],
    },
    "PUT",
    409,
  );
  const afterStale = vm("sudo", "sha256sum", "/etc/panel/panel-access.conf")
    .trim()
    .split(/\s+/, 1)[0];
  if (beforeStale !== afterStale)
    throw new Error("stale revision rollback changed active Nginx config");
  const persisted = await api("/panel-access");
  if (
    persisted.revision !== current.revision ||
    persisted.allowed_cidrs.join(",") !== "10.0.0.0/8"
  ) {
    throw new Error("stale revision changed database state");
  }
  report.checks.push(
    "stale revision rolled back active config and database remained unchanged",
  );

  const conf = vm("sudo", "cat", "/etc/panel/panel-access.conf");
  if (!conf.includes("allow 10.0.0.0/8;") || !conf.includes("deny all;")) {
    throw new Error("active allowlist missing");
  }
  const audit = vm(
    "sudo",
    "sqlite3",
    "/var/lib/panel/panel.db",
    "SELECT count(*) FROM audit_logs WHERE action='panel.access.update' AND result='success';",
  ).trim();
  if (Number(audit) < 1) throw new Error("panel access audit missing");
  report.checks.push(
    "active CIDR allowlist verified",
    "successful change audited",
  );
} finally {
  try {
    await api("/logout", {});
  } catch {}
}

fs.writeFileSync(
  path.join(root, ".local/m14-panel-access-acceptance.json"),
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
