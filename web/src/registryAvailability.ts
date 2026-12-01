interface RegistryAvailability {
  package_state?: string;
  waf_package_review?: boolean;
  update_supported?: boolean;
  update_kind?: string;
  installed_version?: string;
  installed_runtime_version?: string;
  installed_package_version?: string;
}

export function registryComposeNotice(provider: string, status?: { compose_ready?: boolean }): { label: string; detail: string } | undefined {
  if (provider !== "compose" || status?.compose_ready === true) return undefined;
  if (status?.compose_ready === false) {
    return { label: "Docker 未就绪", detail: "请启动 Docker 并确认 Compose 可用，再检查更新。" };
  }
  return { label: "Docker 状态待核对", detail: "尚未确认 Docker 和 Compose 可用，请检查更新后重试。" };
}

export function registryUnavailableLabel(status?: RegistryAvailability): string {
  if (status?.update_kind === "module-prerequisite") return "需准备运行环境";
  if (status?.update_kind === "runtime-record-review") return "版本待核对";
  if (status?.package_state === "unverified") return "清单待核对";
  if (status?.package_state === "incompatible") return "系统待适配";
  if (status?.package_state === "panel-upgrade" || status?.package_state === "verified") return "需升级面板";
  return "当前机器不支持";
}

export function registryUpdateLabel(status?: RegistryAvailability): string {
  if (status?.update_kind === "module-prerequisite") return "需准备运行环境";
  if (status?.update_supported && (status.update_kind === "runtime-package-review" || status.update_kind === "waf-package-review")) return "核对应用包";
  if (status?.update_supported) return "更新应用";
  if (status?.update_kind === "runtime-record-review") return "核对版本记录";
  if (status?.update_kind === "compose-review") return "核对容器更新";
  if (status?.update_kind === "package-unverified") return "清单待核对";
  if (status?.update_kind === "package-incompatible") return "系统待适配";
  return "需升级面板";
}

export function registryInstalledVersionLabel(status: RegistryAvailability | undefined, latest: string): string {
  if (status?.installed_runtime_version) return `程序 ${status.installed_runtime_version} · 应用包 ${status.installed_package_version || "未登记"} · 仓库 ${latest}`;
  if (status?.waf_package_review || status?.installed_package_version) return `已安装 ${status.installed_version || "版本待核对"} · 应用包 ${status.installed_package_version || "未登记"} · 仓库 ${latest}`;
  return `已安装 ${status?.installed_version || "版本待核对"} · 仓库 ${latest}`;
}

// Names used by the compiled module manager are the panel's localized labels.
// The signed registry identity and original name remain unchanged for checking.
export function registryModuleName(app: { name: string; provider: string; target: string }, local: readonly { id: string; name: string }[]): string {
  return app.provider === "panel-module" ? local.find(item => item.id === app.target)?.name || app.name : app.name;
}
