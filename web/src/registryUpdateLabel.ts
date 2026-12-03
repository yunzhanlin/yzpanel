interface UpdateRecord {
  update_available?: boolean;
  update_supported?: boolean;
  update_kind?: string;
}

// Static labels/navigation only; these functions do not infer versions, grant
// update permission or submit a request. The backend's exact status owns that.
export function registryManualUpdateReview(status?: UpdateRecord): boolean {
  return status?.update_kind === "compose-review" || status?.update_kind === "runtime-host-review" || status?.update_kind === "waf-config-review" || status?.update_kind === "memcached-unix-migration";
}
export function registryUpdateActionLabel(status?: UpdateRecord): string {
  if (status?.update_kind === "module-prerequisite") return "需准备运行环境";
  if (status?.update_kind === "package-unverified") return "清单待核对";
  if (status?.update_kind === "package-incompatible") return "系统待适配";
  if (status?.update_kind === "runtime-record-review") return "核对版本记录";
  if (status?.update_kind === "platform-incompatible") return "新版系统不兼容";
  if (status?.update_kind === "memcached-unix-migration") return "查看迁移方案";
  if (status?.update_kind === "waf-config-review") return "核对 WAF 配置";
  if (status?.update_kind === "runtime-host-review") return "核对 Docker 宿主";
  if (status?.update_supported && status.update_kind === "compose-parallel") return "并行安装新版";
  if (status?.update_supported === true) return ["runtime-package-review", "waf-package-review"].includes(status.update_kind || "") ? "核对应用包" : "更新应用";
  return status?.update_kind === "compose-review" ? "核对容器更新" : "需升级面板";
}
export function registryUpdateBadge(status?: UpdateRecord): string {
  if (status?.update_kind === "module-prerequisite") return "运行环境未就绪";
  if (status?.update_kind === "runtime-record-review") return "版本待核对";
  if (status?.update_kind === "platform-incompatible") return "新版系统不兼容";
  if (status?.update_kind === "memcached-unix-migration") return "需新建 Socket 实例";
  if (status?.update_kind === "waf-config-review") return "配置待核对";
  if (["runtime-package-review", "waf-package-review"].includes(status?.update_kind || "")) return "应用包待核对";
  if (status?.update_kind === "runtime-host-review") return "更新待核对";
  return "有新版";
}
