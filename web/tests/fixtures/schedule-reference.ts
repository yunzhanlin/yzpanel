import { createApp, h, ref } from "vue";
import ElementPlus from "element-plus";
import zhCn from "element-plus/es/locale/lang/zh-cn";
import "element-plus/dist/index.css";
import "element-plus/theme-chalk/dark/css-vars.css";
import "../../src/style.css";
import ScheduleManager from "../../src/ScheduleManager.vue";

// Development-only component data. This entry is not part of the production
// Vite index or release build. No panel/Root/server endpoints are contacted.
const now = Math.floor(Date.now() / 1000);
const kinds = ["site_backup", "database_backup", "log_cleanup", "admin_script", "admin_script"];
const names = ["网站备份", "数据库备份", "日志清理", "PHP 定时脚本", "同步任务"];
const rows = names.map((name, index) => ({
  id: String(index + 1).repeat(32), name, kind: kinds[index],
  target_id: String(index + 6).repeat(32), target_name: index === 1 ? "website_db" : "example.test",
  timezone: "Asia/Shanghai", schedule_type: index === 2 ? "weekly" : index === 3 ? "monthly" : index === 4 ? "hourly" : "daily",
  minute: 0, hour: index + 2, weekday: 1, day_of_month: 1,
  retention_count: 7, enabled: true, revision: 1,
  next_run_at: now + [9 * 3600, 10 * 3600, 3 * 86400, 19 * 86400, 36 * 60][index]!,
  script_site_id: index === 3 ? "6".repeat(32) : "",
  script: index >= 3 ? "echo fixture" : undefined,
  created_at: new Date(now * 1000).toISOString(), updated_at: new Date(now * 1000).toISOString(),
}));
const runs = rows.map((row, index) => ({
  id: String(index + 10).repeat(16).slice(0,32), schedule_id: row.id, schedule_name: row.name,
  trigger: "scheduled", state: index === 4 ? "failed" : "succeeded",
  scheduled_for: now - (index + 1) * 3600,
  started_at: now - (index + 1) * 3600, finished_at: now - (index + 1) * 3600 + 12,
  log: "组件验收构造记录", error: index === 4 ? "组件验收错误" : "",
}));
const historyMode = new URL(location.href).searchParams.get("history") === "1";
if (historyMode) {
  const quiet = Array.from({length:201}, (_,i) => ({ ...runs[0]!, id:(10000+i).toString(16).padStart(32,"0"),
    state:i===0 ? "failed" : "succeeded", scheduled_for:now-30*86400-i, started_at:now-30*86400-i, finished_at:now-30*86400-i+1,
    log:`独立任务历史第${i+1}条`,error:i===0 ? "原失败记录保留" : "" }));
  const busy = Array.from({length:130}, (_,i) => ({...runs[1]!,id:(20000+i).toString(16).padStart(32,"0"),
    scheduled_for:now-i,started_at:now-i,finished_at:now-i+1,log:`忙碌任务第${i+1}条`}));
  runs.splice(0,runs.length,...busy,...quiet,...runs.slice(2));
}
const historyReads = ref<string[]>([]);
const delayedCompletions = ref(0);
let deferNextHistory=false,failNextHistory=false,badLatest=false;
const pendingHistory:(()=>void)[]=[];
const calls = ref<string[]>([]);
let unavailable = false;
async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  if (method !== "GET") calls.value.push(`${method} ${path}`);
  if (unavailable) throw new Error("组件验收：读取失败，保留原数据");
  if (method === "GET") {
    const values: Record<string, unknown> = {
      "/schedules": { schedules: rows, latest_runs: Object.fromEntries(rows.filter(row => !badLatest || row.id !== rows[0]!.id).map(row => [row.id, runs.find(run => run.schedule_id === row.id) || null])) }, "/schedules/runs?limit=100": { runs:runs.slice(0,100), order:"submission_desc" },
      "/databases": { databases: [], servers: [], actual: { servers: [] } },
      "/sites": [], "/backups/remotes": { remotes: [] },
      "/mariadb/databases": { databases: [] }, "/mariadb/instances": { instances: [] },
    };
    if (path in values) return structuredClone(values[path]) as T;
    const url = new URL(path,"https://fixture.invalid");
    const selected = rows.find(row => url.pathname === `/schedules/${row.id}/runs`);
    if (selected) {
      historyReads.value.push(path);
      if (failNextHistory) {failNextHistory=false;throw new Error("组件夹具：该任务日志读取失败");}
      const all=runs.filter(run=>run.schedule_id===selected.id),before=url.searchParams.get("before");
      const offset=before ? all.findIndex(run=>run.id===before)+1 : 0;
      if(before && offset===0) throw new Error("组件夹具：游标不可用");
      const page=all.slice(offset,offset+100);
      const result={runs:structuredClone(page),order:"submission_desc",...(all.length>offset+100 ? {next_before:page.at(-1)!.id} : {})};
      if (deferNextHistory) {deferNextHistory=false;return await new Promise<T>(resolve=>pendingHistory.push(()=>{resolve(result as T);requestAnimationFrame(()=>requestAnimationFrame(()=>delayedCompletions.value++));}));}
      return result as T;
    }
    if (path.startsWith("/schedules/statistics?")) {
      const params = new URLSearchParams(path.split("?")[1]);
      return { period: params.get("period"), timezone: params.get("timezone"),
        from: now - 7 * 86400, to_exclusive: now + 1, as_of: now,
        total: 211, succeeded: 196, failed: 11, skipped: 4,
        today_started: 5, failed_last_7_days: 1 } as T;
    }
  }
  if (method === "PUT") {
    const row = rows.find(value => path === `/schedules/${value.id}`);
    if (row) { Object.assign(row, structuredClone(body)); return structuredClone(row) as T; }
  }
  if (method === "POST") {
    const row = rows.find(value => path === `/schedules/${value.id}/run`);
    if (row) {
      const run = { id: calls.value.length.toString(16).padStart(32,"f"), schedule_id: row.id, schedule_name: row.name,
        trigger: "manual", state: "queued", scheduled_for: Math.floor(Date.now() / 1000), started_at: 0, finished_at: 0,
        log: "组件夹具已接受排队请求，不会运行脚本或备份", error: "" };
      runs.unshift(run);
      return structuredClone(run) as T;
    }
  }
  throw new Error(`组件夹具拒绝未知请求：${method} ${path}`);
}
createApp({
  setup() {
    const manager = ref<InstanceType<typeof ScheduleManager>>();
    const refresh = () => manager.value?.refresh(true);
    const state = (value: string) => { runs[0]!.state = value; void refresh(); };
    const due = (value: number) => { rows[0]!.next_run_at = value; void refresh(); };
    return () => h("main", { style: "padding:16px;max-width:1468px;margin:auto;min-width:0" }, [
      h(ScheduleManager, { api, actor:"fixture-admin", csrf:"fixture-only", ref: manager }),
      ...(historyMode ? [h("aside", {"aria-label":"历史读取夹具控制",style:"position:fixed;right:8px;top:4px;z-index:5000;background:#fff4d9;border:1px solid #bc8c3d;padding:6px;font-size:12px"},[
        h("span","仅构造日志；"),
        h("button",{onClick:()=>deferNextHistory=true},"延迟下一次读取"),
        h("button",{onClick:()=>pendingHistory.shift()?.()},"返回延迟记录"),
        h("button",{onClick:()=>failNextHistory=true},"下一次读取失败"),
        h("button",{onClick:()=>{badLatest=true;void refresh();}},"缺少任务摘要"),
        h("output",{"aria-label":"延迟完成"},`已返回延迟记录 ${delayedCompletions.value}`),
      ])] : []),
      h("aside", { "aria-label": "组件验收数据", style: "margin-top:32px;padding:16px;border:1px solid #ccd6df" }, [
        h("p", "以下仅控制本地构造数据，不连接实际面板。"),
        ...["succeeded", "failed", "queued", "running", "skipped"].map(value => h("button", { type: "button", onClick: () => state(value) }, `模拟 ${value}`)),
        h("button", { type: "button", onClick: () => due(Math.floor(Date.now() / 1000) + 6) }, "模拟即将到期"),
        h("button", { type: "button", onClick: () => due(Math.floor(Date.now() / 1000) - 1) }, "模拟已到计划时间"),
        h("button", { type: "button", onClick: () => due(0) }, "模拟缺失计划时间"),
        h("button", { type: "button", onClick: () => { unavailable = !unavailable; void refresh(); } }, "切换读取错误"),
        h("button", { type: "button", onClick: () => document.documentElement.classList.toggle("dark") }, "切换深色"),
        h("button", { type: "button", onClick: () => { rows[0]!.name = "long-task-" + "abcdefghijklmnopqrstuvwxyz0123456789".repeat(3); rows[0]!.target_name = "/site/" + "long-directory/".repeat(12); void refresh(); } }, "模拟长任务名称"),
        h("output", { "aria-label": "组件日志读取", style: "display:block;overflow-wrap:anywhere" }, historyReads.value.join("\n") || "无日志读取"),
        h("output", { "aria-label": "组件写请求", style: "display:block;overflow-wrap:anywhere" }, calls.value.join("\n") || "无写请求"),
        h("div", { "aria-label": "截图颜色校验", style: "display:flex;flex-wrap:wrap;gap:8px;margin-top:16px" },
          ["#ff0000", "#00ff00", "#0000ff", "#08ad5b", "#f04444", "#2387eb", "#ffffff", "#000000"].map(color =>
            h("span", { "data-calibration": color, style: { display: "inline-block", width: "100px", height: "64px", backgroundColor: color, color: color === "#000000" ? "#fff" : "#000", border: "1px solid #ddd", fontSize: "12px", padding: "4px" } }, color))),
      ]),
    ]);
  },
}).use(ElementPlus, { locale: zhCn }).mount("#app");
