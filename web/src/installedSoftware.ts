export interface InstalledSoftwareRow {
  id: string;
  name: string;
  family: string;
  version: string;
  state: "running" | "stopped" | "installed" | "unknown";
  listen: string;
  path: string;
  update: boolean;
}

export function installedGroups<T extends InstalledSoftwareRow>(rows: readonly T[]) {
  const groups = new Map<string, T[]>();
  for (const row of rows) {
    const key = row.id.startsWith("app:") ? row.id : "runtime:" + row.family;
    const items = groups.get(key) ?? [];
    items.push(row);
    groups.set(key, items);
  }
  return Array.from(groups, ([key, items]) => {
    const running = items.filter(item => item.state === "running");
    const row = running[0] ?? items.find(item => item.state === "unknown") ??
      items.find(item => item.state === "stopped") ?? items[0];
    return { key, row, items, running, update: items.some(item => item.update) };
  });
}
