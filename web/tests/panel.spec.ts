import { expect, test, type Page } from "@playwright/test";
import { menuPermissionIDs } from "../src/menuPermissions";

const current = "0.1.0-dev.874-m808";
const version = "0.1.0-dev.875-m808";
const siteID = "ab".repeat(16);
const taskID = "13".repeat(16);

async function mockPanel(page: Page, options: { signedIn?: boolean; viewer?: boolean; failFirstSites?: boolean; remindOnLogin?: boolean } = {}) {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  let signedIn = options.signedIn ?? false;
  let failSites = options.failFirstSites ?? false;
  let updateChecks = 0;
  let updateJob: { id: string; phase: string; release: typeof release } | null = null;
  const actor = {
    username: "admin", csrf: "test-session",
    role: options.viewer ? "viewer" : "admin",
    menu_ids: options.viewer ? ["overview"] : [...menuPermissionIDs],
  };
  const release = { current, version, preview: true, repository: "yunzhanlin/yzpanel", update_available: true };
  const site = {
    id: siteID, name: "产品文档", domain: "docs.example.test", slug: "docs", status: "running",
    created_at: "2026-11-27T09:00:00Z", php_version_id: "", settings_revision: 1,
    settings: { domains: [], document_root: "", mode: "static" },
    runtime: { state: "running" },
  };
  const schedule = {
    id: taskID, name: "网站备份", kind: "site_backup", enabled: true, revision: 1,
    target_id: siteID, target_name: site.domain, timezone: "Asia/Shanghai", schedule_type: "daily",
    minute: 0, hour: 2, weekday: 1, day_of_month: 1, retention_count: 7, next_run_at: 0,
  };
  const responses: Record<string, unknown> = {
    "/sites": [site],
    "/sites/traffic": { days: [], sites: [], partial: false },
    [`/sites/${siteID}/settings`]: site,
    "/certificates": [], "/jobs": [], "/audit": [],
    "/notifications": { notifications: [], unread: 0 },
    "/runtimes": { installed: [], catalog: [] },
    "/software": { catalog: [], status: [] },
    "/app-registry": { catalog: { schema_version: 1, apps: [] }, status: [], source: { source: "test", stale: false } },
    "/backups": { backups: [] }, "/backups/remotes": { remotes: [] },
    "/databases": { databases: [], servers: [], backups: [] },
    "/mariadb/databases": { databases: [] }, "/mariadb/instances": { instances: [] },
    "/schedules": { schedules: [schedule], latest_runs: { [taskID]: null } },
    "/schedules/runs": { runs: [], order: "submission_desc" },
    [`/schedules/${taskID}/runs`]: { runs: [], order: "submission_desc" },
  };

  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace(/^\/api/, "");
    const method = request.method();
    calls.push({ method, path, body: request.postDataJSON() });
    const respond = (json: unknown, status = 200) => route.fulfill({ status, json });
    if (path === "/bootstrap") return respond({ initialized: true });
    if (path === "/login" && method === "POST") {
      signedIn = true;
      return respond(actor);
    }
    if (!signedIn) return respond({ error: "请先登录" }, 401);
    if (path === "/me") return respond(actor);
    if (path === "/logout" && method === "POST") {
      signedIn = false;
      return respond({ ok: true });
    }
    if (path === "/session/activity" && method === "POST") return respond({ ok: true });
    if (path === "/software/nginx-waf/config") return respond({ error: "测试防火墙状态已从服务器读取" }, 503);
    if (path === "/panel-update/check") {
      updateChecks += 1;
      if (updateChecks === 1 && !options.signedIn && !options.remindOnLogin) {
        return respond({ ...release, version: current, update_available: false });
      }
      return respond(release);
    }
    if (path === "/panel-update" && method === "POST") {
      updateJob = { id: "5a".repeat(16), phase: "accepted", release };
      return respond({ current, job: updateJob }, 202);
    }
    if (path.startsWith("/panel-update/")) return respond({ current, job: updateJob });
    if (path === "/overview") {
      return respond({
        hostname: "debian-panel", os: "Debian GNU/Linux 12", sampled_at: new Date().toISOString(),
        cpu_cores: 2, cpu_available: true, cpu_percent: 5, memory_percent: 18, disk_percent: 23,
        nginx_active: true, uptime_seconds: 7200, counts: { sites: 1, running_sites: 1 },
      });
    }
    if (path === "/sites" && failSites) {
      failSites = false;
      return respond({ error: "暂时无法读取网站" }, 503);
    }
    if (Object.hasOwn(responses, path)) return respond(responses[path]);
    return respond({ error: "接口未配置" }, 404);
  });

  return {
    calls,
    reads: (path: string) => calls.filter(call => call.path === path && call.method === "GET").length,
    writes: (path: string) => calls.filter(call => call.path === path && call.method === "POST"),
  };
}

async function login(page: Page) {
  await page.getByLabel("用户名", { exact: true }).fill("admin");
  await page.getByLabel("密码", { exact: true }).fill("panel-browser-check");
  await page.getByLabel("动态码或恢复码").fill("123456");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
}

async function openUpdateManager(page: Page) {
  await page.getByRole("button", { name: "面板设置", exact: true }).click();
  const manager = page.getByTestId("panel-update-manager");
  await expect(manager).toBeVisible();
  return manager;
}

test("登录使用精简单栏并保留双重验证输入", async ({ page }) => {
  const api = await mockPanel(page);
  await page.goto("/");
  const loginForm = page.getByRole("region", { name: "云栈面板" });
  await expect(loginForm).toBeVisible();
  await expect(page.locator(".auth-intro")).toHaveCount(0);
  await expect(loginForm.getByRole("button", { name: "登录", exact: true })).toBeVisible();
  await login(page);
  expect(api.writes("/login")[0]?.body).toMatchObject({ code: "123456" });
});

test("防火墙在新登录和浏览器刷新恢复会话后均能读取状态", async ({ page }) => {
  const api = await mockPanel(page);
  await page.goto("/");
  await login(page);
  for (let requested = 1; requested <= 2; requested++) {
    await page.getByRole("button", { name: "网站防火墙", exact: true }).click();
    await expect.poll(() => api.reads("/software/nginx-waf/config")).toBe(requested);
    await expect(page.getByRole("alert").filter({ hasText: "HTTP 503" })).toBeVisible();
    await expect(page.getByText("账户或应用上下文已改变", { exact: false })).toHaveCount(0);
    if (requested === 1) await page.reload();
  }
});

test("管理员可从登录提醒进入原在线更新确认", async ({ page }) => {
  const api = await mockPanel(page, { remindOnLogin: true });
  await page.goto("/");
  await login(page);
  await page.getByRole("dialog", { name: "发现新版本" })
    .getByRole("button", { name: "立即更新" }).click();
  const confirmation = page.getByRole("dialog", { name: "更新面板", exact: true });
  await expect(confirmation).toContainText(version);
  expect(api.writes("/panel-update")).toHaveLength(0);
});

test("管理员在面板设置中手动检查更新", async ({ page }) => {
  const api = await mockPanel(page);
  await page.goto("/");
  await login(page);
  expect(api.writes("/login")[0]?.body).toMatchObject({ code: "123456" });
  const manager = await openUpdateManager(page);
  await expect.poll(() => api.reads("/panel-update/check")).toBe(1);
  await manager.getByRole("button", { name: "检查更新", exact: true }).click();
  await expect(manager.getByText(`新版本 ${version}`)).toBeVisible();
  expect(api.writes("/panel-update")).toHaveLength(0);
});

test("在线更新在确认后只提交一次", async ({ page }) => {
  const api = await mockPanel(page);
  await page.goto("/");
  await login(page);
  const manager = await openUpdateManager(page);
  await manager.getByRole("button", { name: "检查更新", exact: true }).click();
  await manager.getByRole("button", { name: "一键在线更新", exact: true }).click();
  const confirmation = page.getByRole("dialog", { name: "更新面板", exact: true });
  await expect(confirmation).toContainText(version);
  expect(api.writes("/panel-update")).toHaveLength(0);
  await confirmation.getByRole("button", { name: "立即更新" }).click();
  await expect(manager.getByText("等待更新", { exact: false })).toBeVisible();
  expect(api.writes("/panel-update")).toHaveLength(1);
  expect(api.writes("/panel-update")[0]?.body).toMatchObject({
    current, version, request_id: expect.stringMatching(/^[a-f0-9]{32}$/),
  });
});

test("只读用户不检查管理员更新接口", async ({ page }) => {
  const api = await mockPanel(page, { viewer: true });
  await page.goto("/");
  await login(page);
  await expect(page.getByRole("dialog", { name: "发现新版本" })).toBeHidden();
  expect(api.reads("/panel-update/check")).toBe(0);
});

test("网站读取失败后可从网站页重新读取", async ({ page }) => {
  const api = await mockPanel(page, { signedIn: true, failFirstSites: true });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await expect.poll(() => api.reads("/sites")).toBe(1);
  await page.getByRole("button", { name: "网站", exact: true }).click();
  const list = page.getByRole("region", { name: "网站列表" });
  await page.getByRole("button", { name: "刷新网站列表" }).click();
  await expect.poll(() => api.reads("/sites")).toBeGreaterThanOrEqual(2);
  await expect(list.getByText("docs.example.test")).toBeVisible();
});

test("概览按周期刷新采样且每个周期只读取一次", async ({ page }) => {
  await page.clock.install();
  const api = await mockPanel(page, { signedIn: true });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await expect.poll(() => api.reads("/overview")).toBe(1);
  for (let cycle = 1; cycle <= 4; cycle++) {
    await page.clock.runFor(5_000);
    await expect.poll(() => api.reads("/overview")).toBe(1 + cycle);
  }
});

test("网站列表的搜索、勾选和设置入口", async ({ page }) => {
  await mockPanel(page, { signedIn: true });
  await page.goto("/");
  await page.getByRole("button", { name: "网站", exact: true }).click();
  const list = page.getByRole("region", { name: "网站列表" });
  const search = page.getByRole("textbox", { name: "搜索网站", exact: true });
  await expect(list.getByText("docs.example.test")).toBeVisible();
  await search.fill("无匹配的域名");
  await expect(list.getByText("docs.example.test")).toHaveCount(0);
  await search.fill("docs");
  await list.getByRole("checkbox", { name: "选择当前页网站" }).check();
  await expect(list.getByRole("checkbox", { name: "选择 docs.example.test" })).toBeChecked();
  await list.getByRole("button", { name: "设置", exact: true }).click();
  await expect(page.getByRole("dialog").getByText("域名管理", { exact: true })).toBeVisible();
});

test("窄屏计划任务执行记录只显示一次空状态", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await mockPanel(page, { signedIn: true });
  await page.goto("/");
  await page.getByRole("button", { name: /展开导航/ }).click();
  await page.getByRole("button", { name: "计划任务", exact: true }).click();
  await page.locator(".schedule-cards").getByRole("button", { name: "日志", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: /网站备份.*执行日志/ });
  await expect(dialog.getByText("暂无执行记录", { exact: true }).filter({ visible: true })).toHaveCount(1);
});

test("清雅立即启用，慢速背景不会清除偏好，损坏背景恢复经典", async ({ page }) => {
  await mockPanel(page);
  await page.addInitScript(() => localStorage.setItem("panel-appearance", "qingya"));
  await page.route("**/api/appearance", route => route.fulfill({ json: {
    id: "qingya", tokens: { layout: "airy", accent: "jade", icons: "outline", typography: "sans", login: "mist" },
  } }));
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/api/appearance/mist.jpg", async route => {
    await held;
    await route.fulfill({ contentType: "image/jpeg", body: "broken" });
  });
  const requested = page.waitForRequest("**/api/appearance/mist.jpg");
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await requested;
  try {
    await expect(page.locator("html")).toHaveAttribute("data-appearance", "qingya");
    await page.waitForTimeout(4200);
    expect(await page.evaluate(() => localStorage.getItem("panel-appearance"))).toBe("qingya");
  } finally {
    release();
  }
  await expect(page.locator("html")).not.toHaveAttribute("data-appearance", "qingya");
  expect(await page.evaluate(() => localStorage.getItem("panel-appearance"))).toBeNull();
});

test("下载清雅背景时刷新，不清除新页面的偏好", async ({ page }) => {
  await mockPanel(page);
  await page.addInitScript(() => {
    if (!sessionStorage.getItem("first-appearance")) {
      sessionStorage.setItem("first-appearance", "1");
      localStorage.setItem("panel-appearance", "qingya");
    }
  });
  let visits = 0;
  await page.route("**/api/appearance", route => route.fulfill({ json: {
    id: "qingya", tokens: { layout: "airy", accent: "jade", icons: "outline", typography: "sans", login: ++visits === 1 ? "mist" : "plain" },
  } }));
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/api/appearance/mist.jpg", async route => {
    await held;
    await route.abort("aborted").catch(() => {});
  });
  const requested = page.waitForRequest("**/api/appearance/mist.jpg");
  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await requested;
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.locator("html")).toHaveAttribute("data-appearance", "qingya");
    expect(visits).toBe(2);
    expect(await page.evaluate(() => localStorage.getItem("panel-appearance"))).toBe("qingya");
  } finally {
    release();
  }
});

test("概览读取失败和过期时不沿用上次的连接状态", async ({ page }) => {
  await page.clock.install();
  await mockPanel(page, { signedIn: true });
  let state = "normal";
  await page.route("**/api/overview", route => state === "failed"
    ? route.fulfill({ status: 503, json: { error: "暂时无法采样" } })
    : route.fulfill({ json: {
        sampled_at: new Date(state === "stale" ? 0 : Date.now()).toISOString(),
        nginx_active: state !== "inactive", uptime_seconds: 7200, counts: { sites: 0 },
      } }));
  await page.goto("/");
  const status = (name: string) => page.locator(".service-row").filter({ hasText: name }).locator(".el-tag");
  await expect(status("面板 API")).toHaveText("已连接");
  await expect(status("Nginx")).toHaveText("运行中");
  for (const [next, api, nginx] of [
    ["failed", "读取失败", "待核对"], ["stale", "待核对", "待核对"], ["inactive", "已连接", "待检查"],
  ]) {
    state = next;
    await page.clock.runFor(5_000);
    await expect(status("面板 API")).toHaveText(api);
    await expect(status("Nginx")).toHaveText(nginx);
  }
});

test("清雅忽略异常历史数据，保留会话采样", async ({ page }) => {
  await page.clock.install();
  await mockPanel(page, { signedIn: true });
  await page.addInitScript(() => localStorage.setItem("panel-appearance", "qingya"));
  await page.route("**/api/appearance", route => route.fulfill({ json: {
    id: "qingya", tokens: { layout: "airy", accent: "jade", icons: "outline", typography: "sans", login: "plain" },
  } }));
  await page.route("**/api/monitor/history?range=1h", route => route.fulfill({ json: {
    points: [null, { sampled_at: 1, samples: 1, failures: 0, cpu_percent: 101, memory_percent: -1 }],
  } }));
  const history = page.waitForResponse("**/api/monitor/history?range=1h");
  await page.goto("/");
  await history;
  await expect(page.locator(".qy-trend")).toContainText("会话采样");
  await expect(page.locator(".services")).toContainText("已连接");
  await page.clock.runFor(5_000);
  const chart = page.locator(".qy-trend .history-canvas");
  await expect(chart).toBeVisible();
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    const axis = await page.locator(".qy-trend .history-y-axis").boundingBox();
    const plot = await chart.boundingBox();
    expect(axis?.height).toBe(plot?.height);
    expect(axis?.y).toBe(plot?.y);
  }
});

test("已安装管理区分待核对、空筛选和搜索重置", async ({ page }) => {
  await mockPanel(page, { signedIn: true });
  await page.route("**/api/runtimes", route => route.fulfill({ json: { catalog: [], installed: [
    { family: "php", id: "php-82", version: "8.2", status: "installed" },
    { family: "redis", id: "redis-7", version: "7", status: "unknown" },
  ] } }));
  await page.goto("/");
  await page.locator(".sidebar nav").getByRole("button", { name: "软件商店" }).click();
  await page.getByRole("button", { name: "已安装管理", exact: true }).click();
  const list = page.locator(".software-installed");
  await list.getByRole("button", { name: "待核对 1" }).click();
  await expect(list.locator("tbody tr")).toHaveCount(1);
  await expect(list.locator("tbody")).toContainText("redis");
  await list.locator(".software-logo.redis img").dispatchEvent("error");
  await expect(list.locator(".software-logo.redis svg")).toBeVisible();
  await page.getByRole("searchbox", { name: "搜索软件" }).fill("php");
  await expect(list).toContainText("没有符合条件的软件");
  await list.getByRole("button", { name: "重置筛选条件" }).click();
  await expect(list.locator("tbody tr")).toHaveCount(2);
});

async function balanceStore(page: Page, hostAdmin = true) {
  await mockPanel(page, { signedIn: true });
  await page.route("**/api/me", route => route.fulfill({ json: {
    username: "admin", csrf: "test-session", user_id: "a".repeat(32), role: "admin",
    permission_revision: 1, host_admin: hostAdmin, menu_ids: [...menuPermissionIDs],
  } }));
  const app = { id: "load-balance", target: "load-balance", provider: "panel-module", name: "负载均衡",
    version: "1.9.0", category: "professional", summary: "入口管理", stage: "ready", capabilities: [] };
  const receipt = { id: app.id, state_known: true, installed: true, healthy: false, health_pending: true,
    version_known: true, installed_version: app.version, supported: true };
  await page.route("**/api/app-registry*", route => route.fulfill({ json: {
    catalog: { schema_version: 1, apps: [app] }, source: { source: "test", stale: false }, status: [receipt],
  } }));
  const observation = { id: app.id, installed: true, healthy: true, enabled: true, version: app.version };
  await page.route("**/api/software", route => route.fulfill({ json: { catalog: [], status: [observation] } }));
  return observation;
}

test("负载均衡按需核对 TCP/UDP，入口状态不替代安装状态", async ({ page }) => {
  await balanceStore(page);
  const methods: string[] = [];
  await page.route("**/api/app-registry/load-balance/stream/workspace", route => {
    methods.push(route.request().method());
    return route.fulfill({ json: methods.length > 1 ? { state: "running" } : {
      format: 1, version: "1.9.0", available: true, state: "stopped", detail: "已停止",
      bind_address: "127.0.0.1", configuration_verified: true, generation: 4,
      request_id: "a".repeat(32), configuration_sha256: "b".repeat(64), entries: [],
      available_memory_bytes: 0, memory_high_bytes: 134217728, memory_max_bytes: 134217728, retiring_workers: 0,
    } });
  });
  await page.goto("/");
  await page.locator(".sidebar nav").getByRole("button", { name: "软件商店" }).click();
  const card = page.locator(".registry-runtime-card").filter({ hasText: "负载均衡" });
  await expect(card.locator(".software-state")).toHaveText("已安装");
  expect(methods).toEqual([]);
  await card.getByRole("button", { name: "核对 TCP/UDP" }).click();
  await card.getByRole("button", { name: "TCP/UDP · 已停止" }).click();
  await expect(card).toContainText("TCP/UDP · 读取失败");
  await page.getByRole("button", { name: "已安装管理", exact: true }).click();
  const row = page.locator(".software-installed tbody tr").filter({ hasText: "负载均衡" });
  await expect(row.locator(".software-state")).toHaveText("已安装");
  await expect(row.getByRole("button", { name: "核对 TCP/UDP" })).toBeVisible();
  expect(methods).toEqual(["GET", "GET"]);
});

test("状态读取失败、版本不一致和权限不足时保留核对边界", async ({ page }) => {
  const observed = await balanceStore(page, false);
  await page.goto("/");
  await page.locator(".sidebar nav").getByRole("button", { name: "软件商店" }).click();
  const card = page.locator(".registry-runtime-card").filter({ hasText: "负载均衡" });
  const state = card.locator(".software-state");
  await expect(state).toHaveText("已安装");
  await expect(card.getByRole("button", { name: "核对 TCP/UDP" })).toHaveCount(0);
  const refresh = page.locator(".software-store-tools").getByRole("button", { name: "刷新" });
  await page.route("**/api/software", route => route.fulfill({ status: 503, json: { error: "读取失败" } }));
  await refresh.click();
  await expect(state).toContainText("待核对");
  await page.route("**/api/software", route => route.fulfill({ json: { catalog: [], status: [observed] } }));
  await refresh.click();
  await expect(state).toHaveText("已安装");
  observed.version = "1.8.0";
  await refresh.click();
  await expect(state).toContainText("待核对");
});

test("网站节点监控区分探测结果和摘除状态", async ({page}) => {
  await balanceStore(page);
  const id = "load-balance";
  const report = {http_health: [
    {domain:"example.org",address:"192.0.2.1:8080",state:"healthy",stale:false,traffic_excluded:true,checked_at:"2026-12-14T08:00:00Z",latency_ms:19,http_status:200},
    {domain:"example.org",address:"192.0.2.2:8080",state:"stale",stale:true,traffic_excluded:false,checked_at:"2026-12-13T08:00:00Z"},
  ]};
  await page.route("**/api/app-modules/load-balance", route => route.fulfill({json:{
    definition:{id,name:"负载均衡",actions:["run"],fields:[]},
    status:{id,installed:true,healthy:true,version:"1.9.0"},
    workspace:[{id:"entries",label:"入口与检查报告",fields:[],actions:["run"],help:"入口"}],report
  }}));
  await page.route("**/api/app-modules/load-balance/run", route => route.fulfill({json:report}));
  await page.goto("/");
  await page.locator(".sidebar nav").getByRole("button",{name:"软件商店"}).click();
  await page.getByRole("button",{name:"已安装管理",exact:true}).click();
  await page.locator(".software-installed tbody tr").filter({hasText:"负载均衡"}).getByRole("button",{name:"设置",exact:true}).click();
  const table = page.locator(".balance-entries:visible");
  await expect(table).toContainText("已过期");
  await page.getByRole("textbox",{name:"搜索监控节点"}).fill("192.0.2.1");
  await expect(table).not.toContainText("已过期");
  for (const text of ["正常","已摘除","19 ms"]) await expect(table).toContainText(text);
});

test("业务监控和逐节点告警使用独立接口",async({page})=>{
  await balanceStore(page)
  const id="load-balance",node="a".repeat(32)
  await page.route("**/api/app-modules/load-balance",r=>r.fulfill({json:{definition:{id,name:"负载均衡",fields:[],actions:[]},status:{id,version:"1.9.0",installed:true,healthy:true},workspace:[{id:"entries",label:"入口",fields:[],actions:[],help:"入口"}]}}))
  const row={domain:"demo.example.org",address:"",enabled:true,requests:3,errors:1,total_ms:750,samples:3,peak:3,last:1797247770787,live:2,revision:1,check:true}
  let written
  await page.route("**/api/app-modules/load-balance/monitor",r=>{
    if(r.request().method()==="PUT")written=r.request().postDataJSON()
    return r.fulfill({json:{since:1797247770,rows:[row,{...row,address:"192.0.2.1:8080",node_id:node,policy:written?"failure":"all"}]}})
  })
  await page.goto("/")
  await page.locator(".sidebar nav").getByRole("button",{name:"软件商店"}).click()
  await page.getByRole("button",{name:"已安装管理",exact:true}).click()
  await page.locator(".software-installed tbody tr").filter({hasText:"负载均衡"}).getByRole("button",{name:"设置",exact:true}).click()
  await page.getByRole("tab",{name:"业务统计"}).click()
  await expect(page.locator(".balance-monitor")).toContainText("250.0 ms")
  await page.route("**/api/app-modules/load-balance/stream-metrics",r=>r.fulfill({json:{since:1797247770,state:"running",rows:[
    {...row,protocol:"tcp",port:42020,received:4096,sent:1024,active:17},
    {...row,protocol:"udp",port:42021,received:8192,sent:512,active:12}
  ]}}))
  await page.getByRole("tab",{name:"TCP/UDP 统计"}).click()
  await expect(page.locator(".balance-monitor")).toContainText("TCP :42020")
  await expect(page.locator(".balance-monitor")).toContainText("UDP :42021")
  const search = page.locator(".balance-monitor").getByLabel("搜索域名或节点")
  await search.fill("42020")
  await expect(page.locator(".balance-monitor")).not.toContainText("UDP :42021")
  await expect(page.locator(".balance-monitor")).toContainText("TCP :42020")
  await search.fill("UDP")
  await expect(page.locator(".balance-monitor")).not.toContainText("TCP :42020")
  await expect(page.locator(".balance-monitor")).toContainText("UDP :42021")
  await search.clear()
  await page.locator(".balance-monitor .el-select").click()
  await page.getByRole("option",{name:"UDP",exact:true}).click()
  await expect(page.locator(".balance-monitor")).not.toContainText("TCP :42020")
  await expect(page.locator(".balance-monitor tbody")).toContainText("12")
  await page.getByRole("tab",{name:"节点告警设置"}).click()
  await page.locator(".balance-monitor .el-select").click()
  await page.getByRole("option",{name:"仅故障"}).click()
  await expect(page.locator(".balance-monitor")).toContainText("仅故障")
  expect(written).toEqual({node_id:node,revision:1,policy:"failure",previous:"all"})
})

test("磁盘清理仅移动复核通过且主动选择的临时文件",async({page})=>{
  await balanceStore(page)
  const id="disk-analysis",app={id,target:id,name:"磁盘分析",provider:"panel-module",version:"1.4.2",category:"professional",summary:"磁盘",stage:"ready",capabilities:[]}
  await page.route("**/api/app-registry*",r=>r.fulfill({json:{catalog:{schema_version:1,apps:[app]},source:{source:"test",stale:false},status:[{id,state_known:true,installed:true,healthy:true,version_known:true,installed_version:app.version,supported:true}]}}))
  await page.route("**/api/app-modules/disk-analysis",r=>r.fulfill({json:{definition:{id,name:"磁盘分析",fields:[],actions:[]},status:{id,installed:true,healthy:true,version:"1.3.0"},workspace:[{id:"disk",label:"目录",fields:[],actions:[],help:"目录"}]}}))
  let writes=0
  await page.route("**/api/sites/*/files?*",r=>r.fulfill({json:{entries:["sample.tmp","keep.php","pinned.tmp"].map(name=>({name,path:name,pinned:name==="pinned.tmp",size:42,modified_at:"2020-01-01T00:00:00Z",kind:"file"})),page:1,total:3,path:".",truncated:false}}))
  await page.route("**/api/sites/*/files/action",r=>{
    expect(r.request().postDataJSON()).toEqual({action:"trash",path:"sample.tmp"})
    writes++
    return r.fulfill({json:{id:"a".repeat(32),reason:"delete",kind:"file",path:"sample.tmp",mode:"0600",deleted_at:"2026-12-14T08:00:00Z"}})
  })
  await page.goto("/")
  await page.locator(".sidebar nav").getByRole("button",{name:"软件商店"}).click()
  await page.getByRole("button",{name:"已安装管理",exact:true}).click()
  await page.locator(".software-installed tbody tr").filter({hasText:"磁盘分析"}).getByRole("button",{name:"设置",exact:true}).click()
  await page.getByRole("tab",{name:"垃圾清理",exact:true}).click()
  await page.locator(".cleanup .el-select").first().click()
  await page.getByRole("option",{name:"docs.example.test"}).click()
  await page.getByRole("button",{name:"扫描垃圾"}).click()
  await expect(page.locator(".cleanup tbody tr")).toHaveCount(1)
  await page.locator(".cleanup tbody .el-checkbox").click()
  await page.locator(".cleanup").getByRole("button",{name:"移入回收站"}).click()
  expect(writes).toBe(0)
  await page.locator(".cleanup-confirm").getByRole("button",{name:"移入回收站"}).click()
  await expect(page.locator(".cleanup")).toContainText("移入回收站完成")
  expect(writes).toBe(1)
  let applied=false
  await page.route("**/api/app-modules/disk-analysis/cleanup/*",r=>{
    const req=r.request().postDataJSON()
    if(r.request().url().endsWith("/apply")){
      expect(req).toEqual({category:"apt",days:30,ids:["a".repeat(32)],confirm:"DELETE"})
      applied=true
      return r.fulfill({json:{files:[],removed:1,skipped:0,bytes:4096}})
    }
    return r.fulfill({json:{files:[{id:"a".repeat(32),size:4096,path:"/var/cache/apt/archives/demo_1_amd64.deb",modified:1600000000}]}})
  })
  await page.getByRole("tab",{name:"系统垃圾清理"}).click()
  await page.getByRole("button",{name:"扫描系统垃圾"}).click()
  await page.locator(".system-cleanup tbody .el-checkbox").click()
  await page.getByRole("button",{name:"永久删除所选"}).click()
  expect(applied).toBe(false)
  await page.getByRole("button",{name:"确认永久删除"}).click()
  await expect(page.locator(".system-cleanup")).toContainText("已删除 1 项")
  expect(applied).toBe(true)
})

test("RabbitMQ 直达唯一运行项目，区分积压和未采样消费者",async({page})=>{
  await balanceStore(page)
  const id="rabbitmq",project="b".repeat(32)
  const app={id,target:"rabbitmq-440",provider:"compose",name:"RabbitMQ",version:"4.4.0-compat1",category:"database",summary:"消息队列",stage:"ready",capabilities:[]}
  await page.route("**/api/app-registry*",r=>r.fulfill({json:{catalog:{schema_version:1,apps:[app]},source:{source:"test",stale:false},status:[{id,installed:true,healthy:true,state_known:true,version_known:true,installed_version:app.version,supported:true}]}}))
  await page.route("**/api/docker/projects",r=>r.fulfill({json:{projects:[{id:project,template_id:app.target,name:"mq",services:1,containers:1,running:1,healthy:1,state:"running",created_at:"2026-12-10T12:00:00Z"}]}}))
  await page.route("**/api/docker/projects/*/rabbitmq-queues?*",r=>{
    const inventory=r.request().url().includes("vhosts_only")
    return r.fulfill({json:{project_id:project,observed_at:"2026-12-10T12:00:00Z",virtual_hosts:["/"],virtual_host:inventory?"":"/",
      queues:inventory?[]:[0,null,2].map((consumers,i)=>({name:"q"+i,state:"running",type:"classic",durable:true,messages_ready:i+3,messages_unacknowledged:1,consumers}))}})
  })
  await page.goto("/")
  await page.locator(".sidebar nav").getByRole("button",{name:"软件商店"}).click()
  await page.getByRole("button",{name:"已安装管理",exact:true}).click()
  await page.locator(".software-installed tbody tr").filter({hasText:"RabbitMQ"}).getByRole("button",{name:"设置",exact:true}).click()
  const dialog=page.getByRole("dialog",{name:/RabbitMQ 队列/})
  await expect(dialog.locator(".queue-summary")).toContainText("待核对")
  await expect(dialog.locator(".queue-summary")).toContainText("12")
  await dialog.locator(".queue-filters .el-select").last().click()
  await page.getByRole("option",{name:"积压且无消费者"}).click()
  await expect(dialog.locator("tbody tr")).toHaveCount(1)
  await expect(dialog.locator("tbody tr")).toContainText("q0")
})

test("软件详情区分仓库与实例版本，筛选功能不触发写入", async ({ page }) => {
  await balanceStore(page);
  const id = "daily-report";
  const app = { id, target: id, name: "运维日报", provider: "panel-module", version: "2.0.0",
    category: "professional", summary: "日报", stage: "ready", capabilities: ["生成日报", "历史报告"] };
  const status = { id, state_known: true, installed: true, healthy: true, version_known: true,
    installed_version: "1.0.0", supported: true, instances: [{ id: "sample", version: "1.0.1" }] };
  const writes: string[] = [];
  await page.route("**/api/app-registry**", route => {
    if (route.request().method() !== "GET") writes.push(route.request().method());
    return route.fulfill({ json: { catalog: { schema_version: 1, apps: [app] },
      source: { source: "test", stale: false }, status: [status] } });
  });
  await page.goto("/");
  await page.locator(".sidebar nav").getByRole("button", { name: "软件商店" }).click();
  await page.locator(".registry-runtime-card .registry-card-more button").click();
  await page.getByRole("menuitem", { name: "安装与兼容信息" }).click();
  const panel = page.locator(".registry-inspection");
  for (const value of ["2.0.0", "1.0.0", "1.0.1", "sample"]) await expect(panel).toContainText(value);
  const input = panel.getByLabel("筛选应用功能");
  await input.fill("历史");
  await expect(panel.locator("li")).toHaveText(["历史报告"]);
  await input.fill("不存在");
  await expect(panel).toContainText("没有匹配的功能");
  expect(writes).toEqual([]);
});

test("推送记录按事件和状态交叉筛选，重新打开时清除条件", async ({ page }) => {
  await mockPanel(page, { signedIn: true });
  const channel = { id: "a".repeat(32), name: "回环验收", endpoint_host: "localhost", enabled: true,
    kinds: ["integrity"], revision: 1, secret_set: true, type: "webhook" };
  const deliveries = ["succeeded", "failed"].map((state, i) => ({
    id: String(i + 1).repeat(32), event_id: String(i + 3).repeat(32), state, attempts: 1,
    http_status: i ? 500 : 204, error: i ? "接收端错误" : "", created_at: 1797247770, completed_at: 1797247771,
  }));
  await page.route("**/api/notification-channels", route => route.fulfill({ json: { channels: [channel] } }));
  await page.route("**/api/notification-channels/*/deliveries", route => route.fulfill({
    json: { deliveries, blocked_sources: [], blocked_source_limit: 100, blocked_source_total: 0 },
  }));
  await page.goto("/");
  await page.locator(".sidebar nav").getByRole("button", { name: "面板设置", exact: true }).click();
  await page.getByRole("button", { name: "通知设置", exact: true }).click();
  const open = page.locator("tr").filter({ hasText: channel.name }).getByText("发送记录", { exact: true });
  await open.click();
  const dialog = page.getByRole("dialog", { name: /回环验收/ });
  await dialog.getByLabel("筛选推送记录").fill(deliveries[0].event_id);
  await expect(dialog.locator("tbody tr")).toHaveCount(1);
  await expect(dialog).toContainText("完成于");
  await dialog.locator(".delivery-filter .el-select").click();
  await page.getByRole("option", { name: /失败，需处理/ }).click();
  await expect(dialog).toContainText("暂无匹配记录");
  await dialog.getByLabel("筛选推送记录").clear();
  await expect(dialog).toContainText("接收端错误");
  await dialog.locator(".el-dialog__headerbtn").click();
  await open.click();
  await expect(dialog.locator("tbody tr")).toHaveCount(2);
});
