export interface ProcessNetworkSample {
  network_state?: string;
  network_rx_rate?: number | null;
  network_tx_rate?: number | null;
}
export const processNetworkScope = "persistent_established_tcp";
export function processNetworkValue(
  process: ProcessNetworkSample,
  key: "network_rx_rate" | "network_tx_rate",
  scope: string,
): number | null {
  const value = process[key];
  return scope === processNetworkScope &&
    process.network_state === "measured" &&
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0
    ? value
    : null;
}
export function processNetworkTotal(
  process: ProcessNetworkSample,
  scope: string,
): number | null {
  const rx = processNetworkValue(process, "network_rx_rate", scope);
  const tx = processNetworkValue(process, "network_tx_rate", scope);
  return rx == null || tx == null || !Number.isFinite(rx + tx) ? null : rx + tx;
}
export function processNetworkState(
  process: ProcessNetworkSample,
  scope: string,
): string {
  if (scope !== processNetworkScope) return "当前版本未提供进程网络采样";
  if (processNetworkTotal(process, scope) != null) return "持续 TCP 连接采样";
  return (
    (
      {
        no_tcp: "暂无持续存在的 TCP 连接",
        shared: "套接字由多个进程共享，无法单独归属",
        namespace: "进程位于其他网络命名空间",
        changed: "连接或进程已变化，等待稳定采样",
        limited: "采样达到资源上限",
        unavailable: "网络计数暂不可读取",
      } as Record<string, string>
    )[process.network_state || ""] || "网络计数暂不可读取"
  );
}
