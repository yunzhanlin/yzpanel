import { expect, test, type Page } from "@playwright/test";
import { menuPermissionIDs } from "../src/menuPermissions";

const current = "0.1.0-dev.874-m808";
const version = "0.1.0-dev.875-m808";
const siteID = "ab".repeat(16);
const taskID = "13".repeat(16);

async function mockPanel(page: Page, options: { signedIn?: boolean; viewer?: boolean; stallSites?: boolean } = {}) {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  let signedIn = options.signedIn ?? false;
  let stalled = options.stallSites ?? false;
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
    if (path === "/panel-update/check") return respond(release);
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
    if (path === "/sites" && stalled) {
      stalled = false;
      return;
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

async function logout(page: Page) {
  await page.getByRole("button", { name: "账户菜单", exact: true }).click();
  await page.getByRole("menuitem", { name: "退出登录", exact: true }).click();
  await expect(page.getByRole("button", { name: "登录", exact: true })).toBeVisible();
}

test("管理员登录后的提醒支持稍后更新和忽略单一版本", async ({ page }) => {
  const api = await mockPanel(page);
  await page.goto("/");
  await login(page);
  const reminder = page.getByRole("dialog", { name: "发现新版本" });
  await expect(reminder).toBeVisible();
  expect(api.writes("/login")[0]?.body).toMatchObject({ code: "123456" });
  await reminder.getByRole("button", { name: "稍后更新" }).click();
  await page.reload();
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await expect(reminder).toBeHidden();
  expect(api.reads("/panel-update/check")).toBe(1);
  await logout(page);
  await login(page);
  await expect(reminder).toBeVisible();
  await reminder.getByRole("button", { name: "忽略此版本" }).click();
  await logout(page);
  await login(page);
  await expect.poll(() => api.reads("/panel-update/check")).toBe(3);
  await expect(reminder).toBeHidden();
  expect(api.writes("/panel-update")).toHaveLength(0);
});

test("提醒进入原在线更新确认并只提交一次", async ({ page }) => {
  const api = await mockPanel(page);
  await page.goto("/");
  await login(page);
  await page.getByRole("dialog", { name: "发现新版本" }).getByRole("button", { name: "立即更新" }).click();
  await expect(page.getByTestId("panel-update-manager")).toBeVisible();
  const confirmation = page.getByRole("dialog", { name: "更新面板", exact: true });
  await expect(confirmation).toContainText(version);
  expect(api.writes("/panel-update")).toHaveLength(0);
  await confirmation.getByRole("button", { name: "立即更新" }).click();
  await expect.poll(() => api.writes("/panel-update").length).toBe(1);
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

test("网站读取挂起时首屏可用，超时后手动刷新接续", async ({ page }) => {
  await page.clock.install();
  const api = await mockPanel(page, { signedIn: true, stallSites: true });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await expect.poll(() => api.reads("/sites")).toBe(1);
  await expect.poll(() => api.reads("/overview")).toBe(1);
  await page.clock.runFor(5_000);
  await expect.poll(() => api.reads("/overview")).toBe(2);
  expect(api.reads("/sites")).toBe(1);
  await page.getByRole("button", { name: "网站", exact: true }).click();
  await page.getByRole("button", { name: "刷新网站列表" }).click();
  expect(api.reads("/sites")).toBe(1);
  await page.clock.runFor(7_500);
  await expect.poll(() => api.reads("/sites")).toBe(2);
  await expect(page.getByRole("region", { name: "网站列表" }).getByText("docs.example.test")).toBeVisible();
});

test("概览保留采样并降低列表轮询频率", async ({ page }) => {
  await page.clock.install();
  const api = await mockPanel(page, { signedIn: true });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "服务器总览" })).toBeVisible();
  await expect.poll(() => api.reads("/audit")).toBe(1);
  for (let tick = 0; tick < 4; tick++) {
    await page.clock.runFor(5_000);
    await expect.poll(() => api.reads("/overview")).toBeGreaterThanOrEqual(2 + tick);
  }
  expect(api.reads("/sites")).toBe(1);
  expect(api.reads("/certificates")).toBe(1);
  expect(api.reads("/audit")).toBe(1);
  expect(api.reads("/notifications")).toBe(2);
});

test("网站列表的搜索、勾选和设置入口", async ({ page }) => {
  await mockPanel(page, { signedIn: true });
  await page.goto("/");
  await page.getByRole("button", { name: "网站", exact: true }).click();
  const list = page.getByRole("region", { name: "网站列表" });
  const search = page.getByRole("textbox", { name: "搜索网站", exact: true });
  await expect(list.getByText("docs.example.test")).toBeVisible();
  await search.fill("无匹配的域名");
  await expect(list.getByText("没有匹配的网站")).toBeVisible();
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
  await expect(dialog.getByText("暂无执行记录", { exact: true })).toHaveCount(1);
  await expect(dialog.getByText("暂无执行记录", { exact: true })).toBeVisible();
});
