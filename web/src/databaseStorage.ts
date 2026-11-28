export interface StorageRow {
  id: string;
  name: string;
  source: string;
  engine: "mysql" | "redis";
  bytes: number | null;
  reason?: string;
}

// An unreadable database is not an empty database. Only measured rows contribute.
export function summarizeStorage(rows: StorageRow[], inventoriesReady: boolean) {
  const measured = rows.filter((row) => row.bytes !== null);
  const missing = rows.length - measured.length;
  const complete = inventoriesReady && missing === 0;
  return {
    bytes: measured.length || complete
      ? measured.reduce((sum, row) => sum + row.bytes!, 0) : null,
    measured: measured.length,
    missing,
    complete,
  };
}
