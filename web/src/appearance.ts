import { ref } from "vue";
import { ElMessage } from "element-plus";
import { apiURL } from "./panelBase";

export const airy = ref(false);
const key = "panel-appearance";
let sequence = 0;
function apply(value: boolean, accent = "jade", mist = false) {
  airy.value = value;
  const root = document.documentElement;
  root.style.removeProperty("--qy-login");
  if (value && mist)
    root.style.setProperty(
      "--qy-login",
      'url("' + apiURL("/appearance/mist.jpg") + '")',
    );
  if (value) {
    root.dataset.appearance = "qingya";
    root.dataset.accent = accent;
  } else {
    delete root.dataset.appearance;
    delete root.dataset.accent;
  }
}
export function classic() {
  ++sequence;
  apply(false);
  localStorage.removeItem(key);
}
export async function verifyAppearance(activate = false) {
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
  const id = ++sequence;
  try {
    const r = await fetch(apiURL("/appearance"), {
      cache: "no-store",
      signal: AbortSignal.timeout(3500),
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
    if (t.login === "mist") {
      const picture = new Image();
      picture.src = apiURL("/appearance/mist.jpg");
      await Promise.race([
        picture.decode(),
        new Promise((_, reject) => setTimeout(reject, 4000)),
      ]);
    }
    if (id !== sequence) return;
    if (activate)
      history.replaceState(null, "", location.pathname + location.hash);
    localStorage.setItem(key, "qingya");
    apply(true, t.accent, t.login === "mist");
  } catch {
    if (id === sequence) {
      classic();
      ElMessage.warning({
        message: "清雅未安装、已损坏或加载失败，已恢复云栈·经典。",
        duration: 9000,
        showClose: true,
      });
    }
  }
}
window.addEventListener("storage", (e) => {
  if (e.key === key) void verifyAppearance();
});
