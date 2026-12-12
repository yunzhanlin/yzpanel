import { ref } from "vue";
import { ElMessage } from "element-plus";
import { apiURL } from "./panelBase";

export const airy = ref(false);
const key = "panel-appearance";
let sequence = 0;
let pending: AbortController | undefined;
let artwork = "";

function cancelPending() {
  ++sequence;
  pending?.abort();
  pending = undefined;
}
function apply(value: boolean, accent = "jade") {
  airy.value = value;
  const root = document.documentElement;
  root.style.removeProperty("--qy-login");
  if (artwork) URL.revokeObjectURL(artwork);
  artwork = "";
  if (value) {
    root.dataset.appearance = "qingya";
    root.dataset.accent = accent;
  } else {
    delete root.dataset.appearance;
    delete root.dataset.accent;
  }
}
export function classic() {
  cancelPending();
  apply(false);
  localStorage.removeItem(key);
}
function recover(id: number) {
  if (id !== sequence) return;
  classic();
  ElMessage.warning({
    message: "清雅未安装、已损坏或加载失败，已恢复云栈·经典。",
    duration: 9000,
    showClose: true,
  });
}

// Decode once, without holding up activation or downloading the JPEG again in CSS.
async function loadArtwork(id: number, signal: AbortSignal) {
  const response = await fetch(apiURL("/appearance/mist.jpg"), {
    cache: "no-store",
    signal,
  });
  if (!response.ok || response.headers.get("content-type")?.split(";")[0] !== "image/jpeg")
    throw Error();
  const url = URL.createObjectURL(await response.blob());
  try {
    const picture = new Image();
    picture.src = url;
    await picture.decode();
    if (id !== sequence) return;
    document.documentElement.style.setProperty("--qy-login", 'url("' + url + '")');
    artwork = url;
  } finally {
    if (artwork !== url) URL.revokeObjectURL(url);
  }
}

export async function verifyAppearance(activate = false) {
  cancelPending();
  if (
    new URLSearchParams(location.search).get("appearance") === "classic" &&
    !activate
  ) {
    classic();
    return;
  }
  if (!activate && localStorage.getItem(key) !== "qingya") {
    apply(false);
    return;
  }
  const id = sequence;
  const controller = new AbortController();
  pending = controller;
  const timer = window.setTimeout(() => controller.abort(), 25000);
  try {
    const r = await fetch(apiURL("/appearance"), {
      cache: "no-store",
      signal: controller.signal,
    });
    const { tokens: t, id: name } = await r.json();
    if (
      !r.ok ||
      name !== "qingya" ||
      t?.layout !== "airy" ||
      !["jade", "pine"].includes(t.accent) ||
      t.icons !== "outline" ||
      t.typography !== "sans" ||
      !["mist", "plain"].includes(t.login)
    )
      throw Error();
    if (id !== sequence) return;
    if (activate)
      history.replaceState(null, "", location.pathname + location.hash);
    localStorage.setItem(key, "qingya");
    apply(true, t.accent);
    if (t.login === "mist") {
      void loadArtwork(id, controller.signal).catch(() => recover(id));
    }
  } catch {
    recover(id);
  } finally {
    clearTimeout(timer);
  }
}
// Chromium can reject an in-flight fetch before pagehide on reload. Invalidate
// the old document first, so a navigation cannot clear the new page's preference.
window.addEventListener("beforeunload", cancelPending);
window.addEventListener("pagehide", cancelPending);
window.addEventListener("pageshow", (event) => {
  if (event.persisted) void verifyAppearance();
});
window.addEventListener("storage", (e) => {
  if (e.key === key) void verifyAppearance();
});
