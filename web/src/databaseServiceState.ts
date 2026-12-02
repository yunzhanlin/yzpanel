export interface DatabaseServiceRecord {
  id: string;
  release_id: string;
  port: number;
  status: string;
}
export interface DatabaseServiceObservation {
  id: string;
  release_id: string;
  port: number;
  service_state: string;
  authenticated?: boolean;
  inspection_deferred?: boolean;
  expected_version?: string;
  version?: string;
}
export interface DatabaseServiceView {
  state: "running" | "stopped" | "creating" | "attention";
  detail: string;
  actions: { action: "start" | "stop"; label: string }[];
}

export function databaseServiceView(
  server: DatabaseServiceRecord,
  actual: DatabaseServiceObservation | undefined,
  loaded: boolean,
): DatabaseServiceView {
  const attention = (detail: string, actions: DatabaseServiceView["actions"] = []): DatabaseServiceView => ({ state: "attention", detail, actions });
  if (!loaded) return attention("实际状态暂不可读取，请刷新后再操作。");
  if (server.status === "creating") return { state: "creating", detail: "", actions: [] };
  if (!actual || actual.id !== server.id || actual.release_id !== server.release_id || actual.port !== server.port)
    return attention("实例清单或端口与记录不一致，请先核对配置和任务记录。");
  if (server.status !== "running" && server.status !== "stopped")
    return attention("上次操作尚未完成，请先核对任务记录。");
  const start = { action: "start" as const, label: "启动" };
  const stop = { action: "stop" as const, label: "停止" };
  if (actual.service_state === "active") {
    if (actual.inspection_deferred)
      return attention("暂无法核对 SQL 状态，请在实例任务结束后刷新。");
    const expectedVersion = actual.expected_version ?? server.release_id.replace("mysql-", "");
    if (actual.authenticated !== true || actual.version !== expectedVersion)
      return attention("服务运行中，但 SQL 认证或精确版本核对未通过；可先停止实例。", [stop]);
    return server.status === "running"
      ? { state: "running", detail: "", actions: [stop] }
      : attention("面板记录为已停止，实际服务运行正常。可保留运行并核对记录，或停止实例。", [{ action: "start", label: "保留运行" }, stop]);
  }
  if (actual.service_state === "inactive")
    return server.status === "stopped"
      ? { state: "stopped", detail: "", actions: [start] }
      : attention("面板记录为运行中，实际服务已停止。可重新启动，或确认保持停止。", [start, { action: "stop", label: "保持停止" }]);
  if (actual.service_state === "failed")
    return attention("服务启动失败，可核对日志后重新启动，或停止实例并关闭自启。", [start, stop]);
  return attention("实际服务状态尚未确认，请刷新后再操作。");
}
