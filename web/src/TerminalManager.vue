<script setup lang="ts">
import { airy } from "./appearance";
import { apiURL } from "./panelBase";
import { fetchPanelResponse, readJSONResponse } from "./readJSONResponse";
import { createHostRebootAttempt, hostRebootPurpose, type RebootProof } from "./hostReboot";
import { createTerminalResizeQueue, terminalSize } from "./terminalGeometry";
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import {
  ArrowRight,
  Box,
  Connection,
  DataAnalysis,
  Delete,
  Document,
  Folder,
  FullScreen,
  Lock,
  Plus,
  Refresh,
  Setting,
  TopRight,
} from "@element-plus/icons-vue";

interface Overview {
  hostname: string;
  kernel?: string;
  network_addresses?: string[];
  os: string;
  arch: string;
  cpu_cores: number;
  cpu_percent: number;
  memory_percent: number;
  memory_used: number;
  memory_total: number;
  disk_percent: number;
  disk_used: number;
  disk_total: number;
  uptime_seconds: number;
  load: string;
}

interface TerminalSnapshot {
  id: string;
  output: string;
  base: number;
  next: number;
  truncated: boolean;
  running: boolean;
  exit_code: number;
  started_at: string;
  user: string;
  cwd?: string;
  terminal_type?: string;
  purpose?: string;
}
interface TerminalGrant {
  token: string;
  expires_at: number;
  user: string;
  elevated: boolean;
  purpose?: string;
}
interface SavedSession {
  id: string;
  user: string;
  grant: TerminalGrant;
  running: boolean;
  cwd: string;
  terminalType: string;
}

const props = defineProps<{ overview: Overview | null; csrf: string; refreshEnvironment: () => Promise<void> }>();
const emit = defineEmits<{ (event: "open", value: string): void }>();
const connected = ref(false);
const environmentRefreshing = ref(false), environmentError = ref(""),
  fullscreenActive = ref(false), workspace = ref<HTMLElement>();
const sessions = ref<SavedSession[]>([]);
interface CommonCommand { command: string; description: string }
const commandGroups: Record<string, CommonCommand[]> = {
  系统管理: [
    { command: "df -h", description: "查看磁盘空间" },
    { command: "free -m", description: "查看内存使用" },
    { command: "top -bn1", description: "即时进程快照" },
    { command: "ps -ef", description: "查看所有进程" },
    { command: "ss -tulnp", description: "查看端口监听" },
    { command: "systemctl status nginx", description: "查看服务状态" },
    { command: "journalctl -n 30 --no-pager", description: "查看系统日志" },
    { command: "uptime", description: "查看系统负载" },
    { command: "uname -a", description: "查看系统版本" },
  ],
  文件操作: [
    { command: "pwd", description: "当前工作目录" },
    { command: "ls -lah", description: "列出目录内容" },
    { command: "du -sh .", description: "当前目录大小" },
    { command: "find . -maxdepth 2 -type f | head -50", description: "查找当前目录文件" },
  ],
  服务管理: [
    { command: "systemctl --failed", description: "失败服务" },
    { command: "systemctl status nginx", description: "Nginx 状态" },
    { command: "systemctl list-units --type=service --state=running", description: "运行中的服务" },
  ],
  网络工具: [
    { command: "ip addr", description: "查看网络接口" },
    { command: "ss -tulnp", description: "查看端口监听" },
    { command: "ip route", description: "查看路由表" },
    { command: "getent hosts localhost", description: "检查本机解析" },
  ],
  软件安装: [
    { command: "nginx -v", description: "Nginx 版本" },
    { command: "php -v", description: "默认 PHP 版本" },
    { command: "mysql --version", description: "MySQL 客户端版本" },
    { command: "dpkg -l | head -30", description: "已安装软件包" },
  ],
  其他: [
    { command: "date", description: "系统日期与时间" },
    { command: "whoami", description: "当前会话用户" },
    { command: "tty", description: "终端设备" },
    { command: "getconf LONG_BIT", description: "系统位数" },
  ],
};
const activeCommandGroup = ref("系统管理"), showAllCommands = ref(false);
const commandGroupNames = Object.keys(commandGroups);
const commandPreviewLimit = 7;
const activeCommands = computed(() => commandGroups[activeCommandGroup.value]);
const visibleCommands = computed(() => showAllCommands.value ? activeCommands.value : activeCommands.value.slice(0, commandPreviewLimit));
const authOpen = ref(false),
  authorizing = ref(false),
  password = ref(""),
  code = ref(""),
  confirmation = ref(""),
  authMode = ref<"restricted" | "root">("restricted"),
  terminalHost = ref<HTMLElement>(),
  sessionID = ref(""),
  terminalUser = ref("panel-task"),
  sessionError = ref(""),
  queuedCommand = ref<string | null>(null),
  connecting = ref(false);
const terminalSettingsOpen = ref(false),
  terminalFontSize = ref(13),
  terminalCursorBlink = ref(true),
  terminalSettingsDraft = ref({ fontSize: 13, cursorBlink: true });
const rebootOpen = ref(false), rebootSubmitting = ref(false),
  rebootHostname = ref(""), rebootPassword = ref(""), rebootCode = ref(""),
  rebootConfirmation = ref(""), rebootError = ref(""),
  rebootOutcome = ref<"" | "submitted" | "uncertain">("");
let componentAlive = true, rebootIntent = 0;
let rebootAttempt: ((proof: RebootProof) => Promise<{
  state: "submitted" | "uncertain";
  session: TerminalSnapshot;
  grant: TerminalGrant;
}>) | null = null;
let grant: TerminalGrant | null = null,
  restrictedGrant: TerminalGrant | null = null,
  rootGrant: TerminalGrant | null = null,
  terminal: Terminal | null = null,
  fitAddon: FitAddon | null = null,
  resizeObserver: ResizeObserver | null = null,
  pollTimer = 0,
  outputOffset = 0,
  inputQueue = Promise.resolve();
const resizeQueue = createTerminalResizeQueue();
let activeGeneration = 0;
const decoder = new TextDecoder();

async function request<T>(
  path: string,
  method = "GET",
  body?: unknown,
  privileged = true,
  sessionGrant: TerminalGrant | null = grant,
  signal?: AbortSignal,
) {
  const scopedPath =
    privileged && sessionGrant?.elevated && path.startsWith("/sessions")
      ? "/root" + path
      : path;
  const response = await fetchPanelResponse(apiURL("/terminal" + scopedPath), {
    method,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": props.csrf,
      ...(privileged && sessionGrant ? { "X-Terminal-Token": sessionGrant.token } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  return readJSONResponse<T>(response);
}
function encode(value: string) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function decode(value: string) {
  if (!value) return "";
  const binary = atob(value),
    bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++)
    bytes[index] = binary.charCodeAt(index);
  return decoder.decode(bytes, { stream: true });
}
function dimensions() {
  return terminalSize(terminal?.cols || 100, terminal?.rows || 32);
}
const visibleGrid = ref("");
function fitTerminal() {
  // Keep the PTY's minimum 40 columns. Never overwrite a user's saved size.
  const available = terminalHost.value?.clientWidth || 0;
  if (terminal && available) {
    const compact = airy.value && available < 338 && terminalFontSize.value === 13;
    const fontSize = compact ? 11 : terminalFontSize.value;
    if (terminal.options.fontSize !== fontSize) terminal.options.fontSize = fontSize;
  }
  const proposed = fitAddon?.proposeDimensions();
  if (!terminal || !proposed || !Number.isFinite(proposed.cols) || !Number.isFinite(proposed.rows)) return false;
  const size = terminalSize(proposed.cols, proposed.rows);
  visibleGrid.value = size.cols + " × " + size.rows;
  if (terminal.cols === size.cols && terminal.rows === size.rows) return false;
  terminal.resize(size.cols, size.rows);
  return true;
}
function resizeSession() {
  const id = sessionID.value, sessionGrant = grant, generation = activeGeneration;
  const size = dimensions();
  return resizeQueue.send(
    () => request(`/sessions/${id}/resize`, "POST", size, true, sessionGrant),
    () => generation === activeGeneration && sessionID.value === id && !!id,
  );
}
async function authorize() {
  if (authorizing.value || connecting.value || !authOpen.value || !password.value) return;
  const command = authMode.value === "restricted" ? queuedCommand.value : null;
  authorizing.value = true;
  try {
    const issued = await request<TerminalGrant>(
      authMode.value === "root" ? "/elevated-grant" : "/grant",
      "POST",
      {
        password: password.value,
        code: code.value.trim(),
        ...(authMode.value === "root"
          ? { confirmation: confirmation.value.trim() }
          : {}),
      },
      false,
    );
    if (!componentAlive || !authOpen.value) return;
    if (issued.elevated) rootGrant = issued;
    else restrictedGrant = issued;
    password.value = "";
    code.value = "";
    confirmation.value = "";
    queuedCommand.value = null;
    authOpen.value = false;
    connecting.value = true;
    await openSession(issued, command);
  } catch (error) {
    ElMessage.error((error as Error).message);
  } finally {
    connecting.value = false;
    authorizing.value = false;
  }
}
async function start(mode: "restricted" | "root" = "restricted", command: string | null = null) {
  if (connecting.value || authorizing.value || rebootSubmitting.value) return;
  if (sessions.value.length >= 4) {
    ElMessage.warning("最多同时保留 4 个终端会话，请先关闭一个会话");
    return;
  }
  authMode.value = mode;
  const availableGrant = mode === "root" ? rootGrant : restrictedGrant;
  if (!availableGrant || availableGrant.expires_at <= Date.now() / 1000 + 5) {
    queuedCommand.value = mode === "restricted" ? command : null;
    authOpen.value = true;
    return;
  }
  connecting.value = true;
  try {
    await openSession(availableGrant, command);
  } finally {
    connecting.value = false;
  }
}
const startRoot = () => start("root");

function clearRebootCredentials() {
  rebootPassword.value = "";
  rebootCode.value = "";
  rebootConfirmation.value = "";
}

function openHostReboot() {
  if (connecting.value || authorizing.value || rebootSubmitting.value) return;
  if (!props.overview?.hostname) {
    ElMessage.warning("请先刷新并核对当前服务器。");
    return;
  }
  if (sessions.value.some(item => item.user === "root")) {
    ElMessage.warning("请先关闭已有 Root 终端，再重启服务器。");
    return;
  }
  if (sessions.value.length >= 4) {
    ElMessage.warning("请先关闭一个终端会话，再重启服务器。");
    return;
  }
  clearRebootCredentials();
  rebootError.value = "";
  rebootOutcome.value = "";
  rebootHostname.value = props.overview.hostname;
  const intent = ++rebootIntent;
  rebootAttempt = createHostRebootAttempt<TerminalGrant, TerminalSnapshot>(
    rebootHostname.value,
    {
      async hostname() {
        const response = await fetchPanelResponse(apiURL("/overview"), {
          credentials: "same-origin", signal: AbortSignal.timeout(15_000),
        });
        const overview = await readJSONResponse<Overview>(response);
        return typeof overview.hostname === "string" ? overview.hostname : "";
      },
      authorize: proof => request<TerminalGrant>("/elevated-grant", "POST", {
        password: proof.password, code: proof.code.trim(), confirmation: proof.confirmation,
        purpose: hostRebootPurpose,
      }, false, null, AbortSignal.timeout(15_000)),
      create: capability => request<TerminalSnapshot>("/sessions", "POST", {
        cols: 100, rows: 32,
      }, true, capability, AbortSignal.timeout(15_000)),
      input: (snapshot, capability, command) => request(
        `/sessions/${encodeURIComponent(snapshot.id)}/input`, "POST", { data: encode(command) },
        true, capability, AbortSignal.timeout(15_000),
      ),
      close: (snapshot, capability) => request(
        `/sessions/${encodeURIComponent(snapshot.id)}`, "DELETE", undefined,
        true, capability, AbortSignal.timeout(5_000),
      ),
    },
    () => componentAlive && rebootOpen.value && rebootIntent === intent,
  );
  rebootOpen.value = true;
}

async function submitHostReboot() {
  if (!rebootAttempt || rebootSubmitting.value || rebootOutcome.value) return;
  const intent = rebootIntent;
  rebootSubmitting.value = true;
  rebootError.value = "";
  // Issuing a fresh elevated proof supersedes cached grants. A purpose-bound
  // grant must never be reused by the ordinary interactive Root terminal.
  rootGrant = null;
  try {
    const result = await rebootAttempt({
      password: rebootPassword.value, code: rebootCode.value,
      confirmation: rebootConfirmation.value,
    });
    if (!componentAlive || !rebootOpen.value || intent !== rebootIntent) return;
    rebootOutcome.value = result.state;
    // Display the owned session through the existing terminal path. A submitted
    // command is not reported as a completed reboot, even when its POST succeeds.
    queuedCommand.value = null;
    teardown();
    grant = result.grant;
    sessionID.value = result.session.id;
    terminalUser.value = result.session.user;
    outputOffset = result.session.base;
    sessions.value.push({ id: result.session.id, user: result.session.user,
      grant: result.grant, running: result.session.running,
      cwd: result.session.cwd || "", terminalType: result.session.terminal_type || "" });
    await mountSession(result.session);
  } catch (error) {
    if (componentAlive && intent === rebootIntent)
      rebootError.value = (error as Error).message;
  } finally {
    clearRebootCredentials();
    rebootSubmitting.value = false;
  }
}

function hostRebootClosed() {
  rebootIntent++;
  clearRebootCredentials();
  rebootAttempt = null;
}

async function openSession(sessionGrant: TerminalGrant, command: string | null) {
  sessionError.value = "";
  let snapshot: TerminalSnapshot;
  try {
    snapshot = await request<TerminalSnapshot>("/sessions", "POST", {
      cols: 100,
      rows: 32,
    }, true, sessionGrant);
  } catch (error) {
    sessionError.value = (error as Error).message;
    ElMessage.error(sessionError.value);
    return;
  }
  teardown();
  grant = sessionGrant;
  sessionID.value = snapshot.id;
  terminalUser.value = snapshot.user;
  outputOffset = snapshot.base;
  sessions.value.push({ id: snapshot.id, user: snapshot.user, grant: sessionGrant, running: snapshot.running, cwd: snapshot.cwd || "", terminalType: snapshot.terminal_type || "" });
  await mountSession(snapshot);
  if (command && componentAlive && !sessionGrant.elevated && connected.value && sessionID.value === snapshot.id) {
    sendInput(command + "\r");
    terminal?.focus();
  }
}
async function selectSession(saved: SavedSession) {
  if (connecting.value || rebootSubmitting.value || sessionID.value === saved.id) return;
  connecting.value = true;
  teardown();
  grant = saved.grant;
  sessionID.value = saved.id;
  terminalUser.value = saved.user;
  try {
    const snapshot = await request<TerminalSnapshot>(`/sessions/${saved.id}?after=0`, "GET", undefined, true, saved.grant);
    outputOffset = snapshot.base;
    await mountSession(snapshot);
  } catch (error) {
    sessionError.value = (error as Error).message;
    teardown();
    ElMessage.error(sessionError.value);
  } finally {
    connecting.value = false;
  }
}
async function mountSession(snapshot: TerminalSnapshot) {
  const generation = ++activeGeneration;
  connected.value = true;
  await nextTick();
  if (generation !== activeGeneration) return;
  terminal = new Terminal({
    disableStdin: grant?.purpose === hostRebootPurpose,
    cursorBlink: terminalCursorBlink.value,
    screenReaderMode: true,
    convertEol: false,
    fontSize: terminalFontSize.value,
    lineHeight: 1.35,
    fontFamily:
      "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    scrollback: 5000,
    theme: {
      background: "#11191f",
      foreground: "#e7edf0",
      cursor: "#36d772",
      green: "#2bd06f",
      brightGreen: "#55e98a",
    },
  });
  fitAddon = new FitAddon();
  terminal.loadAddon(fitAddon);
  terminal.open(terminalHost.value!);
  fitTerminal();
  terminal.focus();
  terminal.onData((data) => sendInput(data));
  resizeObserver = new ResizeObserver(() => {
    if (!terminal || !fitAddon || !sessionID.value) return;
    if (fitTerminal()) void resizeSession().catch(() => undefined);
  });
  resizeObserver.observe(terminalHost.value!);
  try {
    consume(snapshot);
    await resizeSession();
    if (generation !== activeGeneration) return;
    poll();
  } catch (error) {
    sessionError.value = (error as Error).message;
    queuedCommand.value = null;
    terminal?.writeln(`\r\n\x1b[31m${sessionError.value}\x1b[0m`);
    teardown();
  }
}
function consume(snapshot: TerminalSnapshot) {
  const saved = sessions.value.find(item => item.id === snapshot.id);
  if (saved) {
    saved.running = snapshot.running;
    saved.cwd = snapshot.cwd || "";
    saved.terminalType = snapshot.terminal_type || "";
    saved.user = snapshot.user;
  }
  if (snapshot.truncated)
    terminal?.writeln("\r\n\x1b[33m[较早的终端输出已按容量上限截断]\x1b[0m");
  if (snapshot.output) terminal?.write(decode(snapshot.output));
  outputOffset = snapshot.next;
  if (!snapshot.running) {
    terminal?.writeln(
      `\r\n\x1b[33m[会话已结束，退出码 ${snapshot.exit_code}]\x1b[0m`,
    );
    connected.value = false;
    window.clearTimeout(pollTimer);
  }
}
function poll() {
  window.clearTimeout(pollTimer);
  if (!sessionID.value || !connected.value) return;
  const id = sessionID.value;
  const sessionGrant = grant;
  const generation = activeGeneration;
  pollTimer = window.setTimeout(async () => {
    try {
      const snapshot = await request<TerminalSnapshot>(`/sessions/${id}?after=${outputOffset}`, "GET", undefined, true, sessionGrant);
      if (generation !== activeGeneration) return;
      consume(snapshot);
      if (connected.value) poll();
    } catch (error) {
      if (generation !== activeGeneration) return;
      sessionError.value = (error as Error).message;
      terminal?.writeln(`\r\n\x1b[31m[${sessionError.value}]\x1b[0m`);
      connected.value = false;
    }
  }, 120);
}
function sendInput(data: string) {
  if (!sessionID.value || !connected.value) return;
  if (grant?.purpose === hostRebootPurpose) return;
  const id = sessionID.value;
  const sessionGrant = grant;
  inputQueue = inputQueue
    .then(() =>
      request(`/sessions/${id}/input`, "POST", {
        data: encode(data),
      }, true, sessionGrant),
    )
    .then(() => undefined)
    .catch((error) => {
      sessionError.value = (error as Error).message;
    });
}
async function disconnect() {
  queuedCommand.value = null;
  const id = sessionID.value;
  const sessionGrant = grant;
  window.clearTimeout(pollTimer);
  resizeObserver?.disconnect();
  resizeObserver = null;
  await resizeQueue.idle();
  if (id && sessionGrant) {
    try {
      await request(`/sessions/${id}`, "DELETE", undefined, true, sessionGrant);
    } catch (error) {
      sessionError.value = (error as Error).message;
      ElMessage.error(sessionError.value);
      return;
    }
  }
  teardown();
  sessions.value = sessions.value.filter(item => item.id !== id);
  if (sessions.value.length) await selectSession(sessions.value[0]);
}
async function closeSession(saved: SavedSession) {
  if (saved.id === sessionID.value) return disconnect();
  try {
    await request(`/sessions/${saved.id}`, "DELETE", undefined, true, saved.grant);
    sessions.value = sessions.value.filter(item => item.id !== saved.id);
  } catch (error) {
    ElMessage.error((error as Error).message);
  }
}
function teardown() {
  activeGeneration++;
  window.clearTimeout(pollTimer);
  connected.value = false;
  sessionID.value = "";
  outputOffset = 0;
  resizeObserver?.disconnect();
  resizeObserver = null;
  terminal?.dispose();
  terminal = null;
  fitAddon = null;
}
function clearTerminal() {
  terminal?.clear();
  terminal?.focus();
}
function showSettings() {
  terminalSettingsDraft.value = { fontSize: terminalFontSize.value, cursorBlink: terminalCursorBlink.value };
  terminalSettingsOpen.value = true;
}
async function saveTerminalSettings() {
  terminalFontSize.value = Math.max(11, Math.min(20, Number(terminalSettingsDraft.value.fontSize) || 13));
  terminalCursorBlink.value = !!terminalSettingsDraft.value.cursorBlink;
  localStorage.setItem("panel-terminal-display", JSON.stringify({ fontSize: terminalFontSize.value, cursorBlink: terminalCursorBlink.value }));
  if (terminal && fitAddon) {
    terminal.options.fontSize = terminalFontSize.value;
    terminal.options.cursorBlink = terminalCursorBlink.value;
    fitTerminal();
    if (sessionID.value && grant) {
      try {
        await resizeSession();
      } catch (error) {
        ElMessage.error((error as Error).message);
      }
    }
    terminal.focus();
  }
  terminalSettingsOpen.value = false;
  ElMessage.success("终端显示设置已保存");
}
function fullscreenChanged() {
  fullscreenActive.value = document.fullscreenElement === workspace.value;
}
async function fullScreen() {
  try {
    if (document.fullscreenElement === workspace.value) await document.exitFullscreen();
    else if (workspace.value && document.fullscreenEnabled) await workspace.value.requestFullscreen();
    else ElMessage.warning("当前浏览器不支持终端全屏。");
  } catch {
    ElMessage.warning("浏览器未允许终端全屏，请在当前页面重试。");
  }
}
async function refreshEnvironment() {
  if (environmentRefreshing.value) return;
  environmentRefreshing.value = true;
  environmentError.value = "";
  try { await props.refreshEnvironment(); }
  catch (error) { environmentError.value = `手动刷新失败，保留上次读取结果：${(error as Error).message}`; }
  finally { environmentRefreshing.value = false; }
}
function run(command: string) {
  if (connecting.value || authorizing.value || rebootSubmitting.value) return;
  if (connected.value && grant?.purpose === hostRebootPurpose) {
    ElMessage.warning("当前为只读重启通道，请新建普通终端执行命令。");
    return;
  }
  if (!connected.value) {
    void start("restricted", command);
    return;
  }
  sendInput(command + "\r");
  terminal?.focus();
}
function switchCommandGroup(group: string) {
  if (activeCommandGroup.value === group) return;
  activeCommandGroup.value = group;
  showAllCommands.value = false;
}
function navigateCommandGroups(event: KeyboardEvent) {
  const current = commandGroupNames.indexOf(activeCommandGroup.value);
  const last = commandGroupNames.length - 1;
  const destinations: Record<string, number> = {
    ArrowLeft: current === 0 ? last : current - 1,
    ArrowRight: current === last ? 0 : current + 1,
    Home: 0,
    End: last,
  };
  if (!Object.hasOwn(destinations, event.key)) return;
  event.preventDefault();
  const next = destinations[event.key];
  switchCommandGroup(commandGroupNames[next]);
  const tablist = event.currentTarget as HTMLElement;
  tablist.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus();
}
function authClosed() {
  if (!connecting.value && !connected.value) queuedCommand.value = null;
}
onBeforeUnmount(() => {
  componentAlive = false;
  rebootIntent++;
  clearRebootCredentials();
  document.removeEventListener("fullscreenchange", fullscreenChanged);
  for (const saved of sessions.value)
    void fetch(apiURL(`/terminal${saved.grant.elevated ? "/root" : ""}/sessions/${saved.id}`), {
      method: "DELETE",
      credentials: "same-origin",
      keepalive: true,
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": props.csrf,
        "X-Terminal-Token": saved.grant.token,
      },
    });
  teardown();
});
onMounted(() => {
  document.addEventListener("fullscreenchange", fullscreenChanged);
  try {
    const saved = JSON.parse(localStorage.getItem("panel-terminal-display") || "null");
    if (saved && Number.isInteger(saved.fontSize) && saved.fontSize >= 11 && saved.fontSize <= 20 && typeof saved.cursorBlink === "boolean") {
      terminalFontSize.value = saved.fontSize;
      terminalCursorBlink.value = saved.cursorBlink;
    }
  } catch { /* Invalid old browser preference uses defaults. */ }
});
defineExpose({ start, startRoot });
const host = computed(() => props.overview?.hostname || "panel-server");
const networkIPs = computed(() => props.overview?.network_addresses?.join("、") || "—");
const activeSession = computed(() => sessions.value.find(item => item.id === sessionID.value));
const sessionUser = computed(() => {
  if (!activeSession.value) return "尚未连接";
  if (connecting.value) return "读取会话中";
  return activeSession.value.user + (connected.value ? "" : activeSession.value.running ? "（连接中断）" : "（已结束）");
});
const sessionCWD = computed(() => {
  if (!activeSession.value) return "尚未连接";
  if (connecting.value) return "读取会话中";
  const value = activeSession.value.cwd;
  if (!value) return activeSession.value.running ? "暂不可用" : "会话已结束";
  return value + (connected.value ? "" : "（上次读取）");
});
const gb = (value = 0) => `${(value / 1024 / 1024 / 1024).toFixed(1)} GB`;
const uptime = computed(() => {
  const seconds = Math.max(0, props.overview?.uptime_seconds || 0);
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return `${days} 天 ${hours} 小时 ${minutes} 分`;
});
</script>

<template>
  <div class="terminal-page">
    <section class="panel-card terminal-session-list">
      <div class="terminal-section-title">
        <h2>会话列表</h2>
        <el-icon><Refresh /></el-icon>
      </div>
      <button v-for="(saved, index) in sessions" :key="saved.id" class="terminal-session" :class="{ active: sessionID === saved.id }" :aria-label="`切换会话 ${index + 1} ${saved.user}`" :title="`${host} · ${saved.user}`" @click="selectSession(saved)">
        <span class="terminal-online" :class="{ offline: !saved.running }"></span>
        <span><strong>{{ host }}</strong><small>{{ saved.user }} · {{ saved.running ? '已连接' : '已结束' }}</small></span>
        <b>{{ index + 1 }}</b>
      </button>
      <button v-if="!sessions.length" class="terminal-session active" :title="host" @click="start()"><span class="terminal-online offline"></span><span><strong>{{ host }}</strong><small>本机服务器</small></span><b>⋮</b></button>
      <el-button
        class="new-terminal-session"
        plain
        type="primary"
        :icon="Plus"
        @click="start()"
      >
        新建会话
      </el-button>
    </section>

    <section ref="workspace" class="terminal-workspace">
      <div class="terminal-tabs">
        <div v-for="(saved, index) in sessions" :key="saved.id" class="terminal-tab" :class="{ active: sessionID === saved.id }">
          <button type="button" :aria-label="`切换终端标签 ${index + 1} ${saved.user}`" :title="`${host} · ${saved.user}`" @click="selectSession(saved)"><span class="terminal-online" :class="{ offline: !saved.running }"></span><span class="terminal-tab-name">{{ host }}{{ sessions.length > 1 ? `-${index + 1}` : '' }}</span></button>
          <button type="button" class="terminal-tab-close" :aria-label="`关闭终端标签 ${index + 1}`" @click="closeSession(saved)">×</button>
        </div>
        <button aria-label="新增终端会话" :disabled="sessions.length >= 4" @click="start()">＋</button>
        <div class="terminal-tab-actions">
          <el-button size="small" :icon="Connection" :disabled="!sessionID" @click="disconnect"
            >断开连接</el-button
          >
          <el-button size="small" :icon="Delete" :disabled="!sessionID" @click="clearTerminal"
            >清屏</el-button
          >
          <el-button size="small" :icon="Setting" @click="showSettings"
            >设置</el-button
          >
          <el-button
            size="small"
            :icon="FullScreen"
            circle
            :aria-label="fullscreenActive ? '退出全屏' : '全屏'"
            @click="fullScreen"
          />
        </div>
      </div>
      <div class="terminal-screen" role="log" aria-label="在线终端输出">
        <div v-show="!!sessionID" ref="terminalHost" class="xterm-host"></div>
        <div v-if="!sessionID" class="terminal-connect-empty">
          <el-icon><Connection /></el-icon>
          <strong>终端会话尚未连接</strong>
          <span>普通会话使用 panel-task；Root 会话需要单独提权授权。</span>
          <small v-if="sessionError">{{ sessionError }}</small>
          <el-button type="primary" @click="start()">新建会话</el-button>
        </div>
      </div>
      <footer v-if="airy && sessionID" class="terminal-live-status">
        <strong>{{ connecting ? '连接中' : connected ? '已连接' : '已断开' }} · {{ terminalUser === 'root' ? 'Root' : '受限会话' }}</strong>
        <span>UTF-8 · {{ visibleGrid }}</span>
      </footer>
    </section>

    <aside class="terminal-side">
      <section class="panel-card environment-card">
        <div class="terminal-section-title">
          <h2>当前环境信息</h2>
          <button class="environment-refresh" type="button" aria-label="刷新环境信息" title="刷新环境信息" :aria-busy="environmentRefreshing" :disabled="environmentRefreshing" @click="refreshEnvironment"><el-icon :class="{ 'is-loading': environmentRefreshing }"><Refresh /></el-icon></button>
        </div>
        <p v-if="environmentError" class="environment-refresh-error" role="status">{{ environmentError }}</p>
        <dl>
          <dt>主机名</dt>
          <dd :title="host">{{ host }}</dd>
          <dt>IP 地址</dt>
          <dd :title="networkIPs">{{ networkIPs }}</dd>
          <dt>操作系统</dt>
          <dd :title="overview?.os">{{ overview?.os || "—" }}</dd>
          <dt>内核版本</dt>
          <dd :title="overview?.kernel">{{ overview?.kernel || "—" }}</dd>
          <dt>运行时间</dt>
          <dd>{{ uptime }}</dd>
          <dt>当前用户</dt>
          <dd :title="sessionUser">{{ sessionUser }}</dd>
          <dt>终端类型</dt>
          <dd>{{ activeSession?.terminalType || "—" }}</dd>
          <dt>工作目录</dt>
          <dd :title="sessionCWD">{{ sessionCWD }}</dd>
          <dt>负载情况</dt>
          <dd>{{ overview?.load || "—" }}</dd>
          <dt>CPU 使用率</dt>
          <dd>{{ overview?.cpu_percent?.toFixed(1) || "0.0" }}%</dd>
          <dt>内存使用率</dt>
          <dd>
            {{ overview?.memory_percent?.toFixed(1) || "0.0" }}%（{{
              gb(overview?.memory_used)
            }}
            / {{ gb(overview?.memory_total) }}）
          </dd>
          <dt>磁盘使用率</dt>
          <dd>
            {{ overview?.disk_percent?.toFixed(1) || "0.0" }}%（{{
              gb(overview?.disk_used)
            }}
            / {{ gb(overview?.disk_total) }}）
          </dd>
        </dl>
      </section>
      <section class="panel-card quick-terminal-actions">
        <h2>快捷操作</h2>
        <div>
          <button type="button" :disabled="rebootSubmitting || connecting || authorizing" @click="openHostReboot">
            <el-icon><Refresh /></el-icon>重启服务器
          </button>
          <button @click="emit('open', 'audit')">
            <el-icon><Document /></el-icon>查看日志
          </button>
          <button @click="emit('open', 'files')">
            <el-icon><Folder /></el-icon>文件管理
          </button>
          <button @click="emit('open', 'monitor')">
            <el-icon><DataAnalysis /></el-icon>系统监控
          </button>
          <button @click="emit('open', 'runtimes')">
            <el-icon><Box /></el-icon>安装软件
          </button>
          <button @click="emit('open', 'overview')">
            <el-icon><TopRight /></el-icon>打开面板
          </button>
        </div>
      </section>
    </aside>

    <section class="panel-card common-commands">
      <div class="terminal-section-title">
        <h2>常用命令</h2>
        <div class="command-tabs" role="tablist" aria-label="命令分类" @keydown="navigateCommandGroups">
          <button v-for="(group, index) in commandGroupNames" :id="'terminal-command-tab-' + index" :key="group" type="button"
            role="tab" aria-controls="terminal-command-panel" :aria-selected="activeCommandGroup === group"
            :tabindex="activeCommandGroup === group ? 0 : -1"
            :class="{ active: activeCommandGroup === group }" @click="switchCommandGroup(group)">{{ group }}</button>
        </div>
        <button v-if="activeCommands.length > commandPreviewLimit" type="button"
          aria-controls="terminal-command-panel" :aria-expanded="showAllCommands" @click="showAllCommands = !showAllCommands">
          {{ showAllCommands ? "收起命令" : "更多命令" }} <el-icon><ArrowRight /></el-icon>
        </button>
      </div>
      <div id="terminal-command-panel" class="command-grid" role="tabpanel"
        :aria-labelledby="'terminal-command-tab-' + commandGroupNames.indexOf(activeCommandGroup)">
        <button v-for="item in visibleCommands" :key="item.command" type="button"
          :disabled="connecting || authorizing || rebootSubmitting" @click="run(item.command)">
          <code>{{ item.command }}</code><span>{{ item.description }}</span>
        </button>
      </div>
    </section>

    <el-dialog v-model="rebootOpen" title="重启服务器" class="host-reboot-dialog" width="min(460px, calc(100vw - 28px))"
      append-to-body :close-on-click-modal="!rebootSubmitting" :close-on-press-escape="!rebootSubmitting"
      :show-close="!rebootSubmitting" @closed="hostRebootClosed">
      <template #header="{ titleId, titleClass }">
        <h2 :id="titleId" :class="[titleClass, 'host-reboot-heading']">重启服务器</h2>
        <p class="host-reboot-target">目标服务器：<strong>{{ rebootHostname }}</strong></p>
      </template>
      <el-alert type="warning" :closable="false" show-icon
        title="重启将中断所有网站、数据库和终端连接。重新验证后将通过独立 Root 通道，只发送本次固定重启命令。" />
      <el-alert v-if="rebootError" type="error" :closable="false" show-icon :title="rebootError" class="host-reboot-feedback" />
      <el-alert v-if="rebootOutcome" :type="rebootOutcome === 'uncertain' ? 'warning' : 'info'" :closable="false" show-icon
        :title="rebootOutcome === 'uncertain' ? '发送结果不明，命令可能已被服务器接收。不会自动重发，请先等待并核对服务器状态。' : '已向服务器发送重启命令。请等待服务器恢复后刷新，核对运行时间与服务状态。'"
        class="host-reboot-feedback" />
      <el-form v-if="!rebootOutcome" label-position="top" class="terminal-auth-form" @submit.prevent="submitHostReboot">
        <el-form-item label="当前管理员密码">
          <el-input v-model="rebootPassword" type="password" show-password autocomplete="current-password" :disabled="rebootSubmitting" />
        </el-form-item>
        <el-form-item label="双重验证码或恢复码（已开启双重验证时填写）">
          <el-input v-model="rebootCode" autocomplete="one-time-code" :disabled="rebootSubmitting" />
        </el-form-item>
        <el-form-item label="输入 REBOOT 确认整台服务器重启">
          <el-input v-model="rebootConfirmation" autocomplete="off" :disabled="rebootSubmitting" @keyup.enter="submitHostReboot" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="rebootSubmitting" @click="rebootOpen = false">{{ rebootOutcome ? '关闭' : '取消' }}</el-button>
        <el-button v-if="!rebootOutcome" type="danger" :loading="rebootSubmitting"
          :disabled="!rebootPassword || rebootConfirmation !== 'REBOOT'" @click="submitHostReboot">验证并重启</el-button>
      </template>
    </el-dialog>
    <el-dialog
      v-model="authOpen"
      :title="authMode === 'root' ? '授权 Root 终端' : '授权受限终端'"
      width="min(430px, calc(100vw - 28px))"
      append-to-body
      @closed="authClosed"
    >
      <el-alert
        :title="
          authMode === 'root'
            ? 'Root 会话具有完整系统权限，只允许 1 个会话，授权 2 分钟有效，闲置 5 分钟自动回收。'
            : '终端使用 panel-task 独立账号，不能取得 root 权限；授权 10 分钟有效，会话闲置 15 分钟自动回收。'
        "
        :type="authMode === 'root' ? 'error' : 'warning'"
        :closable="false"
        show-icon
      />
      <el-form
        label-position="top"
        class="terminal-auth-form"
        @submit.prevent="authorize"
      >
        <el-form-item label="当前管理员密码">
          <el-input
            v-model="password"
            type="password"
            show-password
            autocomplete="current-password"
            @keyup.enter="authorize"
          />
        </el-form-item>
        <el-form-item label="双重验证码或恢复码（已开启双重验证时填写）">
          <el-input
            v-model="code"
            autocomplete="one-time-code"
            @keyup.enter="authorize"
          />
        </el-form-item>
        <el-form-item
          v-if="authMode === 'root'"
          label="输入 ROOT 确认完整系统权限"
        >
          <el-input
            v-model="confirmation"
            autocomplete="off"
            @keyup.enter="authorize"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="authOpen = false">取消</el-button>
        <el-button
          :type="authMode === 'root' ? 'danger' : 'primary'"
          :loading="authorizing"
          :disabled="
            !password || (authMode === 'root' && confirmation !== 'ROOT')
          "
          @click="authorize"
          >验证并连接</el-button
        >
      </template>
    </el-dialog>
    <el-dialog v-model="terminalSettingsOpen" title="终端显示设置" width="min(420px, calc(100vw - 28px))" append-to-body>
      <el-form label-width="100px">
        <el-form-item label="终端字号"><el-input-number v-model="terminalSettingsDraft.fontSize" :min="11" :max="20" aria-label="终端字号" /></el-form-item>
        <el-form-item label="闪烁光标"><el-switch v-model="terminalSettingsDraft.cursorBlink" aria-label="闪烁光标" /></el-form-item>
      </el-form>
      <p class="terminal-settings-note">{{ terminalUser === 'root' ? 'Root 会话闲置 5 分钟自动回收' : '受限会话使用 panel-task，闲置 15 分钟自动回收' }}。显示设置保存在当前浏览器。</p>
      <template #footer><el-button @click="terminalSettingsOpen = false">取消</el-button><el-button type="primary" @click="saveTerminalSettings">保存设置</el-button></template>
    </el-dialog>
  </div>
</template>

<style scoped>
.terminal-live-status{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px;color:#eef5ff;padding:8px 12px;background:#1e2835}
.terminal-live-status strong{font-weight:500}
@media(max-width:370px){.terminal-workspace:has(.terminal-live-status) .xterm-host{inset:8px 4px}}

:global(.host-reboot-dialog) {
  display: flex;
  flex-direction: column;
  max-height: calc(100dvh - 32px);
  margin-top: 16px !important;
  margin-bottom: 16px !important;
}
:global(.host-reboot-dialog .el-dialog__body) {
  min-height: 0;
  overflow-y: auto;
  scrollbar-gutter: stable;
}
:global(.host-reboot-dialog .el-dialog__footer) { flex-shrink: 0; }
:global(.host-reboot-dialog .el-alert__title) { color: var(--el-text-color-primary); }
.host-reboot-heading { margin: 0; }
.host-reboot-target { margin: 8px 0 0; font-size: 14px; line-height: 20px; overflow-wrap: anywhere; color: var(--el-text-color-primary); }
.host-reboot-feedback { margin-top: 12px; }
.terminal-page {
  display: grid;
  grid-template-columns: 245px minmax(0, 1fr) 315px;
  grid-template-rows: minmax(560px, calc(100vh - 294px)) auto;
  gap: 14px 13px;
}
.terminal-session-list {
  padding: 0;
}
.terminal-section-title {
  height: 44px;
  padding: 0 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid #e8edf3;
}
.terminal-section-title h2,
.quick-terminal-actions h2 {
  font-size: 18px;
  line-height: 22px;
  margin: 0;
  color: #10213a;
}
.terminal-session {
  width: calc(100% - 16px);
  margin: 9px 8px 4px;
  padding: 11px 12px;
  display: flex;
  align-items: center;
  gap: 10px;
  border-radius: 6px;
  text-align: left;
}
.terminal-session.active {
  background: #eaf9f0;
}
.terminal-session span:nth-child(2) {
  display: grid;
  gap: 4px;
  flex: 1;
  min-width: 0;
}
.terminal-session strong {
  font-size: 16px;
  line-height: 20px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  color: #079b4e;
}
.terminal-session small {
  font-size: 14px;
  line-height: 18px;
  color: #73859d;
}
.terminal-session b {
  color: #328660;
}
.terminal-online {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: #0bb45c;
  flex: none;
}
.terminal-online.offline {
  background: #8a99ab;
}
.new-terminal-session {
  width: calc(100% - 30px);
  margin: 8px 15px;
  height: 36px;
  font-size: 14px;
  color: #08ad5b;
  border-color: #08ad5b;
  background: transparent;
  box-shadow: none;
}
.terminal-workspace {
  min-width: 0;
  display: flex;
  flex-direction: column;
  border: 1px solid #dce4ec;
  border-radius: 7px;
  overflow: hidden;
  background: #121a20;
}
.terminal-workspace:fullscreen { width: 100%; height: 100vh; border: 0; border-radius: 0; min-height: 0; }
.terminal-workspace:fullscreen .terminal-screen { min-height: 0; }
.environment-refresh { display: grid; place-items: center; width: 28px; height: 28px; margin-right: -6px; padding: 0; border: 0; background: transparent; color: var(--el-text-color-secondary); cursor: pointer; }
.environment-refresh:disabled { cursor: wait; }
.environment-refresh:focus-visible { outline: 2px solid #09a65a; outline-offset: 2px; }
.environment-refresh-error { margin: 10px 16px 0; color: #b42318; font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; }
:global(html.dark .environment-card .environment-refresh-error) { color: #ffb4ab; }
.terminal-tabs {
  height: 44px;
  display: flex;
  align-items: center;
  min-width: 0;
  overflow-x: auto;
  background: #fff;
  border-bottom: 1px solid #dfe6ee;
}
.terminal-tab {
  height: 44px;
  width: 142px;
  min-width: 142px;
  flex: none;
  padding: 0 13px;
  display: flex;
  align-items: center;
  gap: 9px;
  border-right: 1px solid #e5eaf0;
  font-size: 12px;
}
.terminal-tab.active { background: #f2fbf6; box-shadow: inset 0 2px #09a65a; }
.terminal-tab > button:first-child { display: flex; flex: 1; align-items: center; gap: 7px; min-width: 0; overflow: hidden; white-space: nowrap; }
.terminal-tab-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
.terminal-tab-close { margin-left: auto; color: #667891; font-size: 18px; line-height: 1; }
.terminal-tab-close:hover { color: #dc3545; }
.terminal-tab-actions { flex: none; }
.terminal-tab-close:focus-visible,
.terminal-tab > button:first-child:focus-visible { outline: 2px solid #09a65a; outline-offset: 2px; }
.terminal-tab .terminal-online { width: 8px; height: 8px; }
.terminal-tab button {
  border: 0;
  background: none;
}
.terminal-tabs > button {
  height: 44px;
  width: 44px;
  color: #63748d;
  font-size: 20px;
}
.terminal-tab-actions {
  margin-left: auto;
  padding-right: 8px;
  display: flex;
  gap: 6px;
}
.terminal-tab-actions .el-button + .el-button {
  margin: 0;
}
.terminal-screen {
  position: relative;
  flex: 1;
  min-height: 0;
  padding: 0;
  background: radial-gradient(circle at 70% 30%, #1b252c, #11191f 72%);
  color: #e7edf0;
  font:
    13px/1.45 ui-monospace,
    SFMono-Regular,
    Menlo,
    monospace;
}
.xterm-host {
  position: absolute;
  inset: 12px;
  min-height: 0;
  overflow-x: auto;
  overflow-y: hidden;
}
.xterm-host :deep(.xterm) {
  height: 100%;
}
.terminal-auth-form {
  margin-top: 18px;
}
.terminal-settings-note { margin: 4px 0 0; color: #718198; font-size: 12px; line-height: 1.6; }
.terminal-screen p {
  margin: 0 0 4px;
}
.terminal-screen p span {
  color: #2bd06f;
}
.terminal-screen p i {
  display: inline-block;
  width: 8px;
  height: 15px;
  background: #36d772;
  vertical-align: middle;
}
.terminal-notice {
  color: #f0b34f !important;
}
.terminal-connect-empty {
  height: 100%;
  display: grid;
  place-content: center;
  justify-items: center;
  gap: 12px;
  color: #8799a5;
  font-family: inherit;
}
.terminal-connect-empty .el-icon {
  font-size: 34px;
  color: #2aad68;
}
.terminal-connect-empty strong {
  color: #d9e4e9;
}
.terminal-side {
  display: grid;
  gap: 14px;
  align-content: start;
}
.environment-card dl {
  display: grid;
  grid-template-columns: 88px 1fr;
  gap: 10px 8px;
  padding: 15px 16px;
  margin: 0;
  font-size: 14px;
  line-height: 20px;
}
.environment-card { min-height: 426px; }
.environment-card dt {
  color: #596c86;
}
.environment-card dd {
  min-width: 0;
  margin: 0;
  color: #1a2d4a;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.quick-terminal-actions {
  padding: 16px 16px 10px;
}
.quick-terminal-actions h2 {
  margin-bottom: 13px;
}
.quick-terminal-actions > div {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
}
.quick-terminal-actions button {
  height: 44px;
  border: 1px solid #e1e7ee;
  border-radius: 5px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  font-size: 14px;
}
.quick-terminal-actions .el-icon {
  color: #08ad5b;
  font-size: 22px;
}
.common-commands {
  grid-column: 1/-1;
  min-width: 0;
}
.common-commands .terminal-section-title { height: 37px; border-bottom: 0; padding: 0 18px; }
.terminal-section-title > button {
  color: #08ad5b;
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 14px;
}
.command-tabs {
  display: flex;
  gap: 0;
  align-self: center;
  height: 32px;
  min-width: 0;
  margin-right: auto;
  padding: 0;
  margin-left: 22px;
  background: #f3f6fa;
  border-radius: 4px;
}
.command-tabs button {
  padding: 0 13px;
  font-size: 14px;
  color: #6e7f97;
  white-space: nowrap;
}
.command-tabs button.active {
  color: #08a855;
  border-bottom: 2px solid #08ad5b;
}
.command-tabs button:focus-visible {
  outline-offset: -2px;
}
.command-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 153px)) minmax(0, 176px) minmax(0, 214px) minmax(0, 200px);
  gap: 8px;
  padding: 8px 18px 6px;
}
.command-grid button {
  min-width: 0;
  min-height: 52px;
  border: 1px solid #e0e7ee;
  border-radius: 5px;
  text-align: left;
  padding: 7px 12px;
  display: grid;
  align-content: center;
  gap: 2px;
  overflow-wrap: anywhere;
}
.command-grid button:not(:disabled):hover {
  border-color: var(--el-color-primary);
}
.command-grid button:disabled {
  opacity: 0.65;
  cursor: wait;
}
.command-grid code {
  color: #253a58;
  font-size: 14px;
  line-height: 18px;
  font-family: inherit;
}
.command-grid span {
  font-size: 13px;
  line-height: 16px;
  color: #8190a4;
}
@media (max-width: 1100px) {
  .terminal-page {
    grid-template-columns: 210px minmax(0, 1fr);
    grid-template-rows: minmax(500px, calc(100vh - 294px)) auto auto;
  }
  .terminal-side {
    grid-column: 1/-1;
    grid-template-columns: 1fr 1fr;
  }
  .common-commands {
    grid-column: 1/-1;
  }
  .command-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
  .environment-card { min-height: 0; }
  .common-commands .terminal-section-title { height: auto; min-height: 42px; flex-wrap: wrap; gap: 8px; padding-block: 8px; }
  .command-tabs { overflow-x: auto; margin-left: 0; }
}
@media (max-width: 700px) {
  .terminal-page {
    grid-template-columns: 1fr;
  }
  .terminal-session-list {
    display: none;
  }
  .terminal-side {
    grid-template-columns: minmax(0, 1fr);
  }
  .environment-card dd {
    white-space: normal;
    overflow: visible;
    overflow-wrap: anywhere;
    text-overflow: clip;
  }
  .terminal-workspace {
    min-height: 600px;
  }
  .terminal-tabs { height: auto; min-height: 44px; flex-wrap: wrap; overflow: visible; }
  .terminal-tab { min-width: 0; max-width: calc(100% - 44px); flex: 0 1 auto; }
  .terminal-tab > button:first-child { overflow: hidden; }
  .terminal-tab-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .terminal-tab-actions { flex-basis: 100%; margin-left: 0; padding: 6px 8px; flex-wrap: wrap; justify-content: flex-end; border-top: 1px solid #dfe6ee; }
  .common-commands {
    grid-column: 1;
  }
  .command-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .command-tabs {
    overflow: auto;
    order: 3;
    flex-basis: 100%;
  }
  .terminal-screen {
    min-height: 540px;
  }
  .terminal-page {
    grid-template-rows: auto;
  }
}
@media (min-width: 1101px) and (max-width: 1480px) {
  .terminal-page { grid-template-columns: 205px minmax(0, 1fr) 285px; }
  .command-grid { grid-template-columns: repeat(7, minmax(0, 1fr)); }
  .command-tabs button { padding-inline: 9px; }
}
@media (min-width: 1481px) {
  .command-grid button { padding-inline: 16px; }
}
</style>
