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

function csvCell(value: string): string {
  // Spreadsheet apps can evaluate a CSV text cell after trimming leading spaces.
  const text = /^[\s\uFEFF]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(value) ? "'" + value : value;
  return '"' + text.replaceAll('"', '""') + '"';
}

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
  return "\uFEFF" + [columns, ...records].map(row => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
