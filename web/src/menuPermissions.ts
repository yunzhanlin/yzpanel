export const menuPermissionIDs = ["overview", "sites", "databases", "files", "security", "runtimes", "schedules", "monitor", "terminal", "panel-access", "audit", "system-tools"] as const;
export interface AccessPlan { role: "admin" | "operator" | "viewer"; menu_ids: string[]; host_admin?: boolean }
export function validAccessPlan(value: unknown): value is AccessPlan {
  const v = value as AccessPlan;
  return !!v && ["admin", "operator", "viewer"].includes(v.role) && Array.isArray(v.menu_ids)
    && v.menu_ids.length <= menuPermissionIDs.length && new Set(v.menu_ids).size === v.menu_ids.length
    && v.menu_ids.every(id => (menuPermissionIDs as readonly string[]).includes(id)
      && (v.role === "admin" || ["overview", "sites", "files", "monitor"].includes(id)));
}
export function canOpenView(access: AccessPlan | null, key: string): boolean {
  if (!access) return false;
  if (key === "account") return true;
  if (key === "docker") return canOpenAppModule(access, "docker-manager");
  if (key === "nginx-waf") return canOpenAppModule(access, key);
  const aliases: Record<string, string> = { jobs: "audit", backups: "system-tools", certificates: "sites" };
  return access.menu_ids.includes(aliases[key] || key);
}
// Interactive module opening follows Core ModuleMenu, not the deliberately
// narrower background read allowlist below. No new API permission is granted.
const moduleMenus: Record<string, string> = {
  "user-manager": "panel-access",
  "site-diagnosis": "sites", "website-analytics": "sites", "website-statistics-v2": "sites",
  "daily-report": "audit",
  "file-monitor": "security", "website-tamper-proof": "security", "enterprise-tamper-proof": "security",
  "network-threat-detection": "security", "nginx-waf": "security", "apache-waf": "security",
  "php-code-security": "security", "system-hardening": "security", "intrusion-prevention": "security", "anti-intrusion": "security",
  "files-sync": "system-tools", "load-balance": "system-tools", "task-manager": "system-tools", "disk-analysis": "system-tools",
  "platform-ops": "system-tools", "nfs-manager": "system-tools", "pm2-manager": "system-tools", "docker-manager": "system-tools",
  "pure-ftpd": "files", "mobile-pwa": "runtimes", "mobile": "runtimes",
};
export function canOpenAppModule(access: AccessPlan | null, id: string): boolean {
  return validAccessPlan(access) && access.role === "admin" && Object.hasOwn(moduleMenus, id) && access.menu_ids.includes(moduleMenus[id]);
}
// Background refresh must not issue unauthorized global queries or reuse the
// previous account's data; the server independently checks every request.
export function canReadPath(access: AccessPlan | null, value: string): boolean {
  if (!access) return false;
  const root = value.split("?")[0].split("/")[1];
  if (["me", "account"].includes(root)) return true;
  if (root === "sites") return value.split("?")[0] === "/sites"
    ? access.menu_ids.some(id => ["sites", "files"].includes(id))
    : access.role === "admin" && access.menu_ids.includes("sites");
  if (root === "overview") return access.menu_ids.includes("overview");
  if (root === "monitor") return access.menu_ids.includes("monitor");
  if (access.role !== "admin") return false;
  if (root === "app-modules") return access.menu_ids.includes("security")
    && /^\/app-modules\/network-threat-detection\/operations(?:\/[a-f0-9]{32})?$/.test(value.split("?")[0]);
  const menu: Record<string, string> = { certificates: "sites", jobs: "audit", audit: "audit", notifications: "audit", runtimes: "runtimes", software: "runtimes", "app-registry": "runtimes" };
  return !!menu[root] && access.menu_ids.includes(menu[root]);
}

// These controls share the existing server role/menu ceilings. Global data
// such as backups and traffic is not a site-scoped viewer read.
export function websiteCapabilities(access: AccessPlan | null) {
  const valid = validAccessPlan(access);
  const admin = valid && access.role === "admin";
  const site = valid && canOpenView(access, "sites");
  const manage = admin && site;
  return {
    create: manage, archive: manage, settings: manage, certificates: manage, overview: manage,
    toggle: site && valid && access.role !== "viewer",
    php: manage && canOpenView(access, "runtimes"),
    files: valid && canOpenView(access, "files"),
    backups: admin && canOpenView(access, "backups"),
    jobs: admin && canOpenView(access, "jobs"),
    runtimes: admin && canOpenView(access, "runtimes"),
    security: admin && canOpenView(access, "security"),
    waf: manage && canOpenView(access, "security"),
    node: admin && canOpenView(access, "system-tools"),
  };
}
