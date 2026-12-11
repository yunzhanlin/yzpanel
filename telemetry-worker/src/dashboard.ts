import { loadRecentInstances, loadStats, recentInstanceLimit, type InstanceSummary } from "./stats.js";

const sessionCookie = "__Host-yzpanel-stats";
const sessionSeconds = 8 * 60 * 60;
const maxLoginBytes = 1024;
const encoder = new TextEncoder();
const integer = new Intl.NumberFormat("zh-CN");
const decimal = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 1 });
const regions = new Intl.DisplayNames("zh-CN", { type: "region", style: "short" });
const instanceTime = new Intl.DateTimeFormat("zh-CN", {
  timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});

type Stats = Awaited<ReturnType<typeof loadStats>>;

function escapeHtml(value: string | number): string {
  return String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function randomHex(size: number): string {
  return hex(crypto.getRandomValues(new Uint8Array(size)));
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

function digest(value: string): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", encoder.encode(value));
}

async function sessionHash(password: string, token: string): Promise<string> {
  return hex(new Uint8Array(await digest(JSON.stringify([password, token]))));
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function cookieValue(request: Request): string | undefined {
  const token = request.headers.get("Cookie")?.split(";")
    .map(item => item.trim()).find(item => item.startsWith(sessionCookie + "="))
    ?.slice(sessionCookie.length + 1);
  return token && /^[a-f0-9]{64}$/.test(token) ? token : undefined;
}

function cookie(token: string, lifetime: number): string {
  return `${sessionCookie}=${token}; Path=/; Max-Age=${lifetime}; Secure; HttpOnly; SameSite=Lax`;
}

function sameOrigin(request: Request): boolean {
  return request.headers.get("Origin") === new URL(request.url).origin;
}

async function passwordFrom(request: Request): Promise<string | undefined> {
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !==
      "application/x-www-form-urlencoded" || !request.body ||
      Number(request.headers.get("Content-Length")) > maxLoginBytes) return;
  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxLoginBytes);
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.byteLength > maxLoginBytes) {
        await reader.cancel();
        return;
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
    const body = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes.subarray(0, size));
    const passwords = new URLSearchParams(body).getAll("password");
    return passwords.length === 1 && passwords[0].length <= 128 ? passwords[0] : undefined;
  } catch {
    return;
  } finally {
    reader.releaseLock();
  }
}

function redirect(token: string, lifetime: number): Response {
  return new Response(null, { status: 303, headers: {
    "Location": "/", "Set-Cookie": cookie(token, lifetime), "Cache-Control": "no-store",
  } });
}

export async function dashboardHome(request: Request, env: Env): Promise<Response> {
  const token = cookieValue(request);
  if (!token || !env.DASHBOARD_LOGIN_PASSWORD) return loginPage();
  const hash = await sessionHash(env.DASHBOARD_LOGIN_PASSWORD, token);
  const session = await env.DB.prepare("SELECT 1 FROM dashboard_sessions WHERE session_hash = ? AND expires_at > ?")
    .bind(hash, nowSeconds()).first();
  if (!session) return loginPage();
  try {
    const [stats, instances] = await Promise.all([loadStats(env), loadRecentInstances(env)]);
    return page("统计报表", reportPage(stats, instances), "report-body");
  } catch {
    return page("统计暂不可用", `${header()}<main class="wrap"><section class="panel notice">
      <h1>暂时无法读取统计</h1><a class="button" href="/">重试</a>
    </section></main>`, "report-body", 503);
  }
}

export async function dashboardLogin(request: Request, env: Env): Promise<Response> {
  if (!sameOrigin(request)) return loginPage("请从统计首页重新登录。", 403);
  const { success } = await env.LOGIN_LIMIT.limit({ key: request.headers.get("CF-Connecting-IP") ?? "unknown" });
  if (!success) return loginPage("尝试次数过多，请稍后再试。", 429, { "Retry-After": "60" });
  if (!env.DASHBOARD_LOGIN_PASSWORD) return loginPage("网页登录暂不可用。", 503);

  const password = await passwordFrom(request);
  const [actual, expected] = await Promise.all([digest(password ?? ""), digest(env.DASHBOARD_LOGIN_PASSWORD)]);
  if (!crypto.subtle.timingSafeEqual(actual, expected)) return loginPage("登录密码不正确。", 401);

  const token = randomHex(32);
  const hash = await sessionHash(env.DASHBOARD_LOGIN_PASSWORD, token);
  const now = nowSeconds();
  const statements = [env.DB.prepare("DELETE FROM dashboard_sessions WHERE expires_at <= ?").bind(now)];
  const previous = cookieValue(request);
  if (previous) {
    const oldHash = await sessionHash(env.DASHBOARD_LOGIN_PASSWORD, previous);
    statements.push(env.DB.prepare("DELETE FROM dashboard_sessions WHERE session_hash = ?").bind(oldHash));
  }
  statements.push(env.DB.prepare("INSERT INTO dashboard_sessions (session_hash, expires_at) VALUES (?, ?)")
    .bind(hash, now + sessionSeconds));
  await env.DB.batch(statements);
  return redirect(token, sessionSeconds);
}

export async function dashboardLogout(request: Request, env: Env): Promise<Response> {
  if (!sameOrigin(request)) return page("请求来源无效", '<main class="wrap"><h1>请求来源无效</h1><a href="/">返回首页</a></main>', "", 403);
  const token = cookieValue(request);
  if (token && env.DASHBOARD_LOGIN_PASSWORD) {
    const hash = await sessionHash(env.DASHBOARD_LOGIN_PASSWORD, token);
    await env.DB.prepare("DELETE FROM dashboard_sessions WHERE session_hash = ?").bind(hash).run();
  }
  return redirect("", 0);
}

function page(title: string, body: string, className: string, status = 200, extra?: HeadersInit): Response {
  const nonce = randomHex(16);
  const headers = new Headers(extra);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`);
  // Browsers must retain Origin on same-origin form POSTs for CSRF checks.
  headers.set("Referrer-Policy", "same-origin");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  return new Response(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${title} · YZPanel</title><style nonce="${nonce}">${styles}</style></head>
    <body class="${className}">${body}</body></html>`, { status, headers });
}

const brand = '<span class="mark" aria-hidden="true">YZ</span><span>YZPanel</span>';

function loginPage(message?: string, status = 200, headers?: HeadersInit): Response {
  return page("登录统计报表", `<main class="login">
    <div class="brand">${brand}</div>
    <section class="panel login-panel" aria-labelledby="login-title">
      <h1 id="login-title">登录统计报表</h1>
      ${message ? `<p class="login-error" role="alert">${escapeHtml(message)}</p>` : ""}
      <form method="post" action="/login">
        <label for="password">登录密码</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required maxlength="128">
        <button class="button primary" type="submit">登录</button>
      </form>
    </section>
  </main>`, "login-body", status, headers);
}

function header(): string {
  return `<header class="topbar"><div class="wrap topbar-inner">
    <a class="brand" href="/" aria-label="YZPanel 统计首页">${brand}</a>
    <form method="post" action="/logout"><button class="button" type="submit">退出登录</button></form>
  </div></header>`;
}

function reportPage(stats: Stats, instances: InstanceSummary[]): string {
  const cards = [
    { title: "总安装数", value: stats.total_instances },
    { title: "今日新增", value: stats.today_new_installs },
    { title: "近 7 天活跃", value: stats.active_7d },
    { title: "近 30 天活跃", value: stats.active_30d },
  ];
  return `${header()}<main class="wrap report">
    <div class="page-heading"><h1>安装与活跃统计</h1>
      <span class="date-note">每日统计按 UTC 计算</span></div>
    <section class="metrics" aria-label="核心指标">${cards.map(({ title, value }) =>
      `<div class="panel metric"><h2>${title}</h2><strong>${integer.format(value)}</strong></div>`).join("")}</section>
    <div class="report-grid">
      <section class="panel chart-panel" aria-labelledby="trend-title">
        <h2 id="trend-title">近 30 天趋势</h2>
        <div class="legend"><span><i class="new"></i>新增安装</span><span><i class="active"></i>活跃实例</span></div>
        ${trendChart(stats.daily_trend)}
        ${trendDetails(stats.daily_trend)}
      </section>
      <div class="distribution-stack">
        ${distributionPanel("versions", "版本分布", "当前版本", stats.version_distribution.map(({ version, count, percentage }) => ({
          label: version, count, percentage,
        })))}
        ${distributionPanel("countries", "地区分布", "国家或地区", stats.country_distribution.map(({ country, count, percentage }) => ({
          label: regionLabel(country), count, percentage,
        })))}
      </div>
    </div>
    ${instancePanel(instances)}
  </main>`;
}

function regionLabel(country: string | number): string {
  const code = String(country);
  if (!/^[A-Z]{2}$/.test(code) || code === "XX" || code === "ZZ") return "未知地区";
  const name = regions.of(code);
  return name && name !== code ? `${name}（${code}）` : `未知地区（${code}）`;
}

function distributionPanel(key: "versions" | "countries", title: string, column: string,
                           rows: { label: string | number; count: string | number; percentage: number }[]): string {
  return `<section class="panel distribution-panel" aria-labelledby="${key}-title">
    <h2 id="${key}-title">${title}</h2>
    ${rows.length === 0 ? '<p class="empty">暂无安装记录。</p>' :
      `<div class="table-scroll"><table class="${key}"><thead><tr><th scope="col">${column}</th><th scope="col">实例</th><th scope="col">占比</th></tr></thead>
      <tbody>${rows.map(row => `<tr><th scope="row">${escapeHtml(row.label)}</th>
        <td>${integer.format(Number(row.count))}</td><td>${decimal.format(row.percentage)}%</td></tr>`).join("")}</tbody>
      </table></div>`}
  </section>`;
}

function instancePanel(rows: InstanceSummary[]): string {
  return `<section class="panel instance-panel" aria-labelledby="instance-title">
    <h2 id="instance-title">最近上报实例</h2>
    <p class="instance-note">最多显示 ${recentInstanceLimit} 条，IP 和地区取自上报连接的网络出口，时间为 UTC。</p>
    ${rows.length === 0 ? '<p class="empty">暂无实例上报。</p>' :
      `<div class="table-scroll" tabindex="0" role="region" aria-label="安装实例明细"><table class="instances">
      <thead><tr><th scope="col">实例标识</th><th scope="col">公网出口 IP</th><th scope="col">国家或地区</th><th scope="col">当前版本</th>
        <th scope="col">系统</th><th scope="col">架构</th><th scope="col">首次上报</th><th scope="col">最近活跃</th></tr></thead>
      <tbody>${rows.map(row => `<tr><th scope="row" class="instance-id">${escapeHtml(row.label)}</th>
        <td>${row.public_ip && row.ip_seen_at !== null
          ? `<span class="instance-ip" title="IP 记录时间：${instanceTime.format(row.ip_seen_at * 1000)} UTC">${escapeHtml(row.public_ip)}</span>`
          : '<span class="ip-pending">待上报</span>'}</td>
        <td>${escapeHtml(regionLabel(row.country))}</td><td class="instance-version">${escapeHtml(row.version)}</td>
        <td>${escapeHtml([row.os, row.os_version].filter(Boolean).join(" "))}</td><td>${escapeHtml(row.arch)}</td>
        <td>${instanceTime.format(row.first_seen_at * 1000)}</td><td>${instanceTime.format(row.last_seen_at * 1000)}</td></tr>`).join("")}</tbody>
      </table></div>`}
  </section>`;
}

function trendChart(rows: Stats["daily_trend"]): string {
  const width = 640, left = 52, right = 18, top = 16, bottom = 202;
  const plot = width - left - right;
  const peak = Math.max(0, ...rows.map(row => Math.max(row.new_installs, row.active_instances)));
  const tickCount = Math.min(4, Math.max(1, peak));
  const rawStep = Math.max(1, peak / tickCount);
  const power = 10 ** Math.floor(Math.log10(rawStep));
  const step = ([1, 2, 5, 10].find(n => n * power >= rawStep) ?? 10) * power;
  const max = step * tickCount;
  const x = (i: number) => left + (i + 0.5) * plot / rows.length;
  const y = (n: number) => bottom - n * (bottom - top) / max;
  const axes = Array.from({ length: tickCount + 1 }, (_, i) => {
    const level = i * step;
    return `<line x1="${left}" x2="${width - right}" y1="${y(level)}" y2="${y(level)}" class="grid-line"/>
      <text x="${left - 10}" y="${y(level) + 4}" text-anchor="end">${integer.format(level)}</text>`;
  }).join("");
  const polyline = (field: "new_installs" | "active_instances", style: string) =>
    `<polyline class="${style}" points="${rows.map((row, i) => `${x(i)},${y(row[field])}`).join(" ")}"/>`;
  const dates = rows.flatMap((row, i) => [0, 7, 14, 21, rows.length - 1].includes(i) ?
    [`<text x="${x(i)}" y="225" text-anchor="middle">${escapeHtml(row.stat_date.slice(5))}</text>`] : []);
  return `<svg class="chart" viewBox="0 0 ${width} 238" role="img" aria-label="近 30 天新增安装与活跃实例折线图">
    ${axes}${polyline("new_installs", "line-new")}${polyline("active_instances", "line-active")}${dates.join("")}
  </svg>`;
}

function trendDetails(rows: Stats["daily_trend"]): string {
  return `<details><summary>查看每日数据</summary>
    <div class="table-scroll"><table><thead><tr><th>日期（UTC）</th><th>新增安装</th><th>活跃实例</th><th>升级</th></tr></thead>
    <tbody>${[...rows].reverse().map(row => `<tr><th scope="row">${escapeHtml(row.stat_date)}</th>
      <td>${integer.format(row.new_installs)}</td><td>${integer.format(row.active_instances)}</td><td>${integer.format(row.upgrades)}</td>
    </tr>`).join("")}</tbody></table></div>
  </details>`;
}

const styles = `
  :root {
    color-scheme: light; --ink:#17253b; --muted:#50627a; --border:#dbe4ee; --paper:#fff;
    --back:#f2f6fb; --brand:#185bc7; --active:#08796d; --radius:16px;
    font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  }
  * { box-sizing:border-box }
  body { margin:0; min-width:0; background:var(--back); color:var(--ink); font-size:15px; line-height:1.55 }
  h1,h2,p { margin:0 }
  h1 { font-size:clamp(1.65rem,4vw,2.25rem); line-height:1.22; letter-spacing:-.02em }
  h2 { font-size:1.1rem; line-height:1.3 }
  a { color:var(--brand) }
  :focus-visible { outline:3px solid #306fd8; outline-offset:3px }
  .wrap { width:min(1120px,calc(100% - 40px)); margin-inline:auto }
  .topbar { background:#14243d; color:#fff }
  .topbar-inner { display:flex; justify-content:space-between; align-items:center; gap:14px; min-height:66px }
  .brand { display:inline-flex; align-items:center; gap:10px; color:inherit; text-decoration:none; font-size:1.1rem; font-weight:700 }
  .mark { display:grid; place-items:center; width:34px; height:34px; border-radius:9px; background:#265d9a; color:white; font-size:.8rem; letter-spacing:.04em }
  .button { font:inherit; cursor:pointer; display:inline-block; padding:7px 14px; border:1px solid var(--border);
    border-radius:9px; color:var(--ink); background:var(--paper); text-decoration:none; font-weight:600 }
  .button:hover { background:#eaf1fa }
  .topbar .button { color:#fff; background:#223954; border-color:#486481 }
  .topbar .button:hover { background:#304d70 }
  .panel { border:1px solid var(--border); border-radius:var(--radius); background:var(--paper); box-shadow:0 2px 4px #17253b08 }
  .report { padding-block:38px 52px }
  .page-heading { display:flex; align-items:baseline; justify-content:space-between; flex-wrap:wrap; gap:10px; margin-bottom:22px }
  .date-note,.empty { color:var(--muted); font-size:.88rem }
  .metrics { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px }
  .metric { padding:16px 19px; min-width:0 }
  .metric h2 { color:var(--muted); font-size:.88rem }
  .metric strong { display:block; margin-top:8px; font-size:clamp(1.65rem,4vw,2.3rem); line-height:1.12; font-variant-numeric:tabular-nums; overflow-wrap:anywhere }
  .report-grid { display:grid; grid-template-columns:minmax(0,1.7fr) minmax(0,1fr); gap:16px; margin-top:18px; align-items:start }
  .chart-panel,.distribution-panel,.instance-panel,.notice { padding:20px; min-width:0 }
  .notice { margin-top:32px }
  .notice a { margin-top:16px }
  .legend { display:flex; gap:18px; flex-wrap:wrap; color:var(--muted); font-size:.85rem; margin-top:10px }
  .legend span { display:flex; align-items:center; gap:6px }
  .legend i { width:12px; height:4px; border-radius:2px }
  i.new { background:var(--brand) } i.active { border-top:3px dashed var(--active) }
  .chart { display:block; width:100%; height:auto; margin-top:12px; overflow:visible }
  .chart text { fill:var(--muted); font:13px system-ui,sans-serif }
  .chart .grid-line { stroke:var(--border); stroke-width:1 }
  .chart polyline { fill:none; stroke-width:2.6; stroke-linecap:round; stroke-linejoin:round }
  .chart .line-new { stroke:var(--brand) }
  .chart .line-active { stroke:var(--active); stroke-dasharray:5 4 }
  details { border-top:1px solid var(--border); padding-top:11px }
  summary { cursor:pointer; color:var(--brand); font-weight:600; width:fit-content }
  .table-scroll { overflow-x:auto; margin-top:12px }
  table { width:100%; border-collapse:collapse; font-size:.87rem; font-variant-numeric:tabular-nums }
  th,td { padding:9px 6px; text-align:right; border-bottom:1px solid #e7edf5; white-space:nowrap }
  th:first-child { text-align:left }
  thead th { color:var(--muted); font-weight:600 }
  tbody tr:last-child>* { border-bottom:0 }
  .distribution-stack { display:grid; gap:16px; min-width:0 }
  .versions tbody th,.instance-id,.instance-version,.instance-ip { font-family:ui-monospace,Menlo,monospace; font-size:.8rem }
  .versions tbody th,.countries tbody th { white-space:normal; overflow-wrap:anywhere }
  .instance-panel { margin-top:16px }
  .ip-pending { color:var(--muted) }
  .instance-note { margin-top:6px; color:var(--muted); font-size:.88rem }
  .instances th,.instances td { text-align:left; padding-inline:10px }
  .empty { margin-top:13px }
  .login-body { min-height:100svh; display:grid; place-items:center; padding:24px;
    background:linear-gradient(145deg,#e8f0ff 0,#f2f6fb 54%,#eef6f5 100%) }
  .login { width:min(100%,420px) }
  .login .brand { margin:0 0 20px 4px }
  .login-panel { padding:29px }
  .login-panel h1 { font-size:1.7rem }
  .login-panel form { margin-top:16px }
  .login-panel label { display:block; margin-bottom:6px; font-weight:600 }
  .login-panel input { width:100%; border:1px solid #b3c3d5; border-radius:9px; padding:10px 12px; font:inherit; color:inherit }
  .login-panel .primary { width:100%; margin-top:16px; background:var(--brand); border-color:var(--brand); color:#fff }
  .login-panel .primary:hover { background:#154b9f }
  .login-panel .login-error { background:#fef1ef; color:#962b22; border-radius:8px; padding:8px 10px; margin-top:12px }
  @media (max-width:820px) { .report-grid { grid-template-columns:minmax(0,1fr) } }
  @media (max-width:580px) {
    .wrap { width:calc(100% - 24px) }
    .report { padding-top:25px }
    .metrics { grid-template-columns:repeat(2,minmax(0,1fr)); gap:9px }
    .metric { padding:13px }
    .report-grid { margin-top:12px; gap:12px }
    .chart-panel,.distribution-panel,.instance-panel { padding:13px }
    .distribution-stack { gap:12px }
    .instance-panel { margin-top:12px }
    .chart text { font-size:20px }
    .login-panel { padding:22px }
  }
`;
