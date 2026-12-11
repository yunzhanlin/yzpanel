const maxReportBytes = 4096;
const secondsPerDay = 86400;
const encoder = new TextEncoder();
const uuidV4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const versionTag = /^v[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$/;
const platforms = new Set(["debian", "ubuntu", "linux", "darwin", "windows", "unknown"]);
const architectures = new Set(["amd64", "arm64"]);
const methods = new Set(["github_release", "source", "unknown"]);

type StatRow = Record<string, string | number>;

type Report = {
  instance_id: string;
  event: "install" | "upgrade" | "heartbeat";
  version: string;
  prev_version: string;
  os: string;
  os_version: string;
  arch: string;
  install_method: string;
  timestamp: number;
};

function error(status: number, message: string, headers?: HeadersInit): Response {
  const responseHeaders = new Headers(headers);
  responseHeaders.set("Cache-Control", "no-store");
  return Response.json({ error: message }, { status, headers: responseHeaders });
}

function isVersion(value: unknown): value is string {
  return typeof value === "string" && value.length <= 64 && value.trim() === value && versionTag.test(value);
}

function parseReport(value: unknown, now: number): Report | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const input = value as Record<string, unknown>;
  const { instance_id, event, version, prev_version, os, os_version, arch, install_method, timestamp } = input;
  if (typeof instance_id !== "string" || instance_id.length !== 36 || !uuidV4.test(instance_id) ||
      (event !== "install" && event !== "upgrade" && event !== "heartbeat") ||
      !isVersion(version) || (prev_version !== "" && !isVersion(prev_version)) ||
      typeof os !== "string" || !platforms.has(os) ||
      typeof os_version !== "string" || os_version.trim() !== os_version || !/^(?:[0-9]{1,4}(?:\.[0-9]{1,4}){0,2})?$/.test(os_version) ||
      typeof arch !== "string" || !architectures.has(arch) ||
      typeof install_method !== "string" || !methods.has(install_method) ||
      typeof timestamp !== "number" || !Number.isSafeInteger(timestamp) || timestamp <= 0 || timestamp > now + 300) return;
  return {
    instance_id: instance_id.toLowerCase(), event, version, prev_version, os, os_version,
    arch, install_method, timestamp,
  };
}

async function readReport(request: Request, now: number): Promise<Report | Response> {
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
    return error(415, "Expected application/json");
  }
  if (Number(request.headers.get("Content-Length")) > maxReportBytes) {
    return error(413, "Report exceeds 4 KiB");
  }
  if (!request.body) return error(400, "Missing report");

  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxReportBytes);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.byteLength > maxReportBytes) {
        await reader.cancel();
        return error(413, "Report exceeds 4 KiB");
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
    const json: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes.subarray(0, size)));
    return parseReport(json, now) ?? error(400, "Invalid report fields");
  } catch {
    return error(400, "Invalid report body");
  } finally {
    reader.releaseLock();
  }
}

async function authorized(header: string | null, token: string | undefined): Promise<boolean> {
  if (!header?.startsWith("Bearer ") || !token) return false;
  const [actual, expected] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(header.slice(7))),
    crypto.subtle.digest("SHA-256", encoder.encode(token)),
  ]);
  return crypto.subtle.timingSafeEqual(actual, expected);
}

// Prefer a newer report. Within the same second an upgrade can advance the
// known version if its previous version matches the stored version.
const newerVersion = `(?1 > last_event_at OR
  (?1 = last_event_at AND ?2 = 'upgrade' AND ?3 = current_version))`;

async function recordReport(request: Request, env: Env): Promise<Response> {
  // CF-Connecting-IP is used only by the short-lived edge limiter. D1 receives
  // no address, and Worker request logging is disabled in wrangler.toml.
  const limiterKey = request.headers.get("CF-Connecting-IP") ?? "unknown";
  if (!(await env.REPORT_LIMIT.limit({ key: limiterKey })).success) {
    return error(429, "Too many reports", { "Retry-After": "60" });
  }
  if (!env.TELEMETRY_KEY || request.headers.get("X-Telemetry-Key") !== env.TELEMETRY_KEY) {
    return error(403, "Invalid app identifier");
  }
  const now = Math.floor(Date.now() / 1000);
  const report = await readReport(request, now);
  if (report instanceof Response) return report;

  const dayStart = now - now % secondsPerDay;
  const country = request.cf?.country;
  const region = typeof country === "string" && country.length === 2 && /^[A-Z]{2}$/.test(country) ? country : "XX";

  // D1 batches execute in one transaction. Count from the previous row before
  // the upsert so concurrent requests for the same UUID cannot both count it.
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO daily_stats (stat_date, new_installs, upgrades, active_instances)
      SELECT date(?6, 'unixepoch'), instance_id IS NULL,
        COALESCE(?2 = 'upgrade' AND current_version <> ?4 AND ${newerVersion}, 0),
        instance_id IS NULL OR last_seen_at < ?6
      FROM (SELECT 1) LEFT JOIN instances ON instance_id = ?5
      WHERE instance_id IS NULL OR last_seen_at < ?6
        OR (?2 = 'upgrade' AND current_version <> ?4 AND ${newerVersion})
      ON CONFLICT(stat_date) DO UPDATE SET
        new_installs = new_installs + excluded.new_installs,
        upgrades = upgrades + excluded.upgrades,
        active_instances = active_instances + excluded.active_instances
    `).bind(report.timestamp, report.event, report.prev_version, report.version, report.instance_id, dayStart),
    env.DB.prepare(`
      INSERT INTO instances (instance_id, first_version, current_version, os, os_version,
        arch, install_method, country, first_seen_at, last_seen_at, last_event_at)
      VALUES (?5, ?4, ?4, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?1)
      ON CONFLICT(instance_id) DO UPDATE SET
        current_version = CASE WHEN ${newerVersion} THEN excluded.current_version ELSE current_version END,
        os = CASE WHEN ${newerVersion} THEN excluded.os ELSE os END,
        os_version = CASE WHEN ${newerVersion} THEN excluded.os_version ELSE os_version END,
        arch = CASE WHEN ${newerVersion} THEN excluded.arch ELSE arch END,
        country = CASE WHEN excluded.last_seen_at >= last_seen_at THEN excluded.country ELSE country END,
        last_seen_at = max(last_seen_at, excluded.last_seen_at),
        last_event_at = max(last_event_at, excluded.last_event_at)
    `).bind(report.timestamp, report.event, report.prev_version, report.version, report.instance_id,
      report.os, report.os_version, report.arch, report.install_method, region, now),
  ]);
  return new Response(null, { status: 204 });
}

async function getStats(request: Request, env: Env): Promise<Response> {
  if (!(await authorized(request.headers.get("Authorization"), env.ADMIN_STATS_TOKEN))) {
    return error(401, "Unauthorized", { "WWW-Authenticate": "Bearer" });
  }
  const now = Math.floor(Date.now() / 1000);
  const [summary, versions, systems, architectures, countries, trend] = await env.DB.batch<StatRow>([
    env.DB.prepare(`
      SELECT
        (SELECT count(*) FROM instances) AS total_instances,
        (SELECT count(*) FROM instances WHERE last_seen_at >= ?1 - 7 * 86400) AS active_7d,
        (SELECT count(*) FROM instances WHERE last_seen_at >= ?1 - 30 * 86400) AS active_30d,
        COALESCE((SELECT new_installs FROM daily_stats WHERE stat_date = date(?1, 'unixepoch')), 0) AS today_new_installs
    `).bind(now),
    env.DB.prepare("SELECT current_version AS value, count(*) AS count FROM instances GROUP BY value ORDER BY count DESC, value"),
    env.DB.prepare("SELECT os AS value, count(*) AS count FROM instances GROUP BY value ORDER BY count DESC, value"),
    env.DB.prepare("SELECT arch AS value, count(*) AS count FROM instances GROUP BY value ORDER BY count DESC, value"),
    env.DB.prepare("SELECT country AS value, count(*) AS count FROM instances GROUP BY value ORDER BY count DESC, value"),
    env.DB.prepare(`
      WITH RECURSIVE days(stat_date) AS (
        SELECT date(?1, 'unixepoch', '-29 days')
        UNION ALL
        SELECT date(stat_date, '+1 day') FROM days WHERE stat_date < date(?1, 'unixepoch')
      )
      SELECT days.stat_date,
        COALESCE(s.new_installs, 0) AS new_installs,
        COALESCE(s.upgrades, 0) AS upgrades,
        COALESCE(s.active_instances, 0) AS active_instances
      FROM days LEFT JOIN daily_stats s USING (stat_date)
      ORDER BY days.stat_date
    `).bind(now),
  ]);
  const counts = summary.results[0];
  const total = Number(counts.total_instances);
  const distribution = (result: D1Result<StatRow>, dimension: string) =>
    result.results.map(row => ({
      [dimension]: row.value,
      count: row.count,
      percentage: 100 * Number(row.count) / total,
    }));
  return Response.json({
    ...counts,
    version_distribution: distribution(versions, "version"),
    os_distribution: distribution(systems, "os"),
    arch_distribution: distribution(architectures, "arch"),
    country_distribution: distribution(countries, "country"),
    daily_trend: trend.results,
  }, { headers: { "Cache-Control": "no-store" } });
}

export default {
  async fetch(request, env): Promise<Response> {
    const { pathname } = new URL(request.url);
    try {
      switch (pathname) {
        case "/health":
          return request.method === "GET" ? new Response("OK") : error(405, "Method not allowed", { Allow: "GET" });
        case "/api/v1/report":
          return request.method === "POST" ? await recordReport(request, env) : error(405, "Method not allowed", { Allow: "POST" });
        case "/api/v1/stats":
          return request.method === "GET" ? await getStats(request, env) : error(405, "Method not allowed", { Allow: "GET" });
        default:
          return error(404, "Not found");
      }
    } catch {
      return error(503, "Telemetry service unavailable");
    }
  },
} satisfies ExportedHandler<Env>;
