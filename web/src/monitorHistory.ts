export interface MonitorHistoryPoint {
  sampled_at: number;
  samples: number;
  failures: number;
  cpu_percent: number | null;
  cpu_user_percent?: number | null;
  cpu_system_percent?: number | null;
  tcp_connections?: number | null;
  memory_percent: number | null;
  memory_used?: number | null;
  memory_total?: number | null;
  memory_available?: number | null;
  disk_percent: number | null;
  disk_used?: number | null;
  disk_total?: number | null;
  disk_read_rate: number | null;
  disk_write_rate: number | null;
  network_rx_rate: number | null;
  network_tx_rate: number | null;
  load_1: number | null;
  disk_io_percent?: number | null;
  network_percent?: number | null;
}

export interface MonitorSeries {
  key: keyof MonitorHistoryPoint;
  label: string;
  color: string;
}

export const plotWidth = 760;
export const plotHeight = 160;

export function historyValue(
  point: MonitorHistoryPoint,
  key: keyof MonitorHistoryPoint,
): number | null {
  const value = point[key];
  return point.samples > point.failures &&
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0
    ? value
    : null;
}

export function historyX(points: MonitorHistoryPoint[], index: number): number {
  if (!points.length || !points[index]) return 0;
  return (
    (plotWidth * (points[index].sampled_at - points[0].sampled_at)) /
    Math.max(1, points.at(-1)!.sampled_at - points[0].sampled_at)
  );
}

export function historyY(value: number, scale: number): number {
  return plotHeight * (1 - Math.min(scale, Math.max(0, value)) / scale);
}

// Preserve nulls, failed buckets and missing intervals as actual breaks. A
// stale sample is never carried forward and a missing byte field isn't zero.
export function historySegments(
  points: MonitorHistoryPoint[],
  key: keyof MonitorHistoryPoint,
  scale: number,
): string[] {
  if (!(scale > 0) || !Number.isFinite(scale)) return [];
  const span =
    points.length > 1 ? points.at(-1)!.sampled_at - points[0].sampled_at : 0;
  const segments: string[] = [];
  let segment: string[] = [];
  for (let index = 0; index < points.length; index++) {
    const value = historyValue(points[index], key);
    const gap =
      index > 0 &&
      points[index].sampled_at - points[index - 1].sampled_at >
        Math.max(45, span / 100);
    if (value == null || gap) {
      if (segment.length) segments.push(segment.join(" "));
      segment = [];
    }
    if (value != null)
      segment.push(`${historyX(points, index)},${historyY(value, scale)}`);
  }
  if (segment.length) segments.push(segment.join(" "));
  return segments;
}

export function historyArea(segment: string): string | null {
  const coordinates = segment.split(" ");
  if (coordinates.length < 2) return null;
  return `M ${coordinates[0].split(",")[0]},${plotHeight} L ${coordinates.join(" L ")} L ${coordinates.at(-1)!.split(",")[0]},${plotHeight} Z`;
}

export function nearestHistoryIndex(
  points: MonitorHistoryPoint[],
  fraction: number,
): number | null {
  if (!points.length) return null;
  const target =
    points[0].sampled_at +
    Math.max(0, Math.min(1, fraction)) *
      (points.at(-1)!.sampled_at - points[0].sampled_at);
  return points.reduce(
    (best, point, index) =>
      Math.abs(point.sampled_at - target) <
      Math.abs(points[best].sampled_at - target)
        ? index
        : best,
    0,
  );
}

export function historyKeyboardIndex(
  key: string,
  current: number | null,
  count: number,
): number | null {
  if (key === "Escape" || count === 0) return null;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  const index =
    current == null ? count - 1 : Math.min(count - 1, Math.max(0, current));
  return key === "ArrowLeft"
    ? Math.max(0, index - 1)
    : key === "ArrowRight"
      ? Math.min(count - 1, index + 1)
      : index;
}

export function historyMaximum(
  points: MonitorHistoryPoint[],
  keys: (keyof MonitorHistoryPoint)[],
  minimum: number,
): number {
  return points.reduce(
    (maximum, point) =>
      keys.reduce(
        (n, key) => Math.max(n, historyValue(point, key) ?? 0),
        maximum,
      ),
    minimum,
  );
}

export function historyRateScale(maximum: number): number {
  if (!(maximum > 0) || !Number.isFinite(maximum)) return 1;
  const step = maximum / 4,
    power = 10 ** Math.floor(Math.log10(step));
  const rounded = [1, 2, 2.5, 3, 4, 5, 6, 8, 10].find(
    (value) => value * power >= step,
  )!;
  return rounded * power * 4;
}
