import { csvRecords } from "./csvRecords.ts";

export type Transfer = {
  time: string;
  site_id: string;
  username: string;
  client_ip: string;
  direction: "upload" | "download";
  path: string;
  bytes: string;
  kib_per_second: number;
};

export function ftpTransferCsv(events: Transfer[], siteLabels: ReadonlyMap<string, string>): string {
  const columns = ["时间（UTC）", "站点", "账户", "客户端 IP", "方向", "站点内文件", "字节", "KiB/s"];
  const records = events.map(event => [
    event.time,
    siteLabels.get(event.site_id) ?? event.site_id,
    event.username,
    event.client_ip,
    event.direction === "upload" ? "上传" : "下载",
    event.path,
    event.bytes,
    String(event.kib_per_second),
  ]);
  return csvRecords(columns, records);
}

export type LoginEvent = {
  time: string;
  username: string;
  client_ip: string;
  outcome: "success" | "failed" | "logout";
};

export const ftpLoginOutcome: Readonly<Record<LoginEvent["outcome"], string>> = {
  success: "登录成功",
  failed: "登录失败",
  logout: "退出登录",
};

export function ftpLoginCsv(events: LoginEvent[]): string {
  return csvRecords(["时间（UTC）", "账户", "客户端 IP", "事件"], events.map(event =>
    [event.time, event.username, event.client_ip, ftpLoginOutcome[event.outcome] ?? "未知事件"]));
}
