export type InventoryReadStatus = "pending" | "ready" | "unavailable";

// A verified zero is different from an unread or failed inventory.
export function inventoryReadStatus(ready: boolean, settled: boolean, loading: boolean): InventoryReadStatus {
  if (ready) return "ready";
  return !settled || loading ? "pending" : "unavailable";
}

export function combinedInventoryStatus(states: InventoryReadStatus[]): InventoryReadStatus {
  if (states.includes("unavailable")) return "unavailable";
  return states.every((state) => state === "ready") ? "ready" : "pending";
}

export function inventoryCount(status: InventoryReadStatus, count: number): string {
  return status === "ready" ? String(count) : "—";
}

export function inventoryEmptyText(status: InventoryReadStatus, source: string, confirmedEmpty: string): string {
  return status === "ready" ? confirmedEmpty : status === "pending"
    ? `正在读取${source}…`
    : `${source}暂不可读取，请刷新重试。`;
}
