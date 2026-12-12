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
