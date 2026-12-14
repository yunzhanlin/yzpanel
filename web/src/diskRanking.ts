import type { HostUsageRow } from './hostDisk';

export type SizeField = 'allocated_bytes' | 'logical_bytes';
export function rankUsage(rows: HostUsageRow[], query: string, field: SizeField, minimumMiB: number) {
  const text = query.trim().toLowerCase();
  const minimum = BigInt(minimumMiB) * 1048576n;
  return rows.filter(r => r.path.toLowerCase().includes(text) && BigInt(r[field]) >= minimum)
    .sort((a,b) => a[field] === b[field] ? a.path.localeCompare(b.path) : BigInt(b[field]) > BigInt(a[field]) ? 1 : -1);
}

export function relativeSize(bytes: string, largest: string) {
  return BigInt(largest) > 0n ? Number(BigInt(bytes) * 1000n / BigInt(largest)) / 10 : 0;
}
