import { networkKey, openIP } from "./network.js";

type StatRow = Record<string, string | number>;

export async function loadStats(env: Env) {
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
  return {
    total_instances: total,
    active_7d: Number(counts.active_7d),
    active_30d: Number(counts.active_30d),
    today_new_installs: Number(counts.today_new_installs),
    version_distribution: distribution(versions, "version"),
    os_distribution: distribution(systems, "os"),
    arch_distribution: distribution(architectures, "arch"),
    country_distribution: distribution(countries, "country"),
    daily_trend: trend.results.map(row => ({
      stat_date: String(row.stat_date),
      new_installs: Number(row.new_installs),
      upgrades: Number(row.upgrades),
      active_instances: Number(row.active_instances),
    })),
  };
}


export const recentInstanceLimit = 50;

export type InstanceSummary = {
  label: string;
  version: string;
  country: string;
  os: string;
  os_version: string;
  arch: string;
  first_seen_at: number;
  last_seen_at: number;
  public_ip?: string;
  ip_seen_at: number | null;
};

type InstanceRow = InstanceSummary & { instance_id: string; encrypted_ip: string | null };

export async function loadRecentInstances(env: Env): Promise<InstanceSummary[]> {
  const { results } = await env.DB.prepare(`
    SELECT i.instance_id, substr(i.instance_id, 1, 8) || '…' || substr(i.instance_id, -4) AS label,
      i.current_version AS version, i.country, i.os, i.os_version, i.arch, i.first_seen_at, i.last_seen_at,
      n.encrypted_ip, n.seen_at AS ip_seen_at
    FROM instances i LEFT JOIN instance_network n ON n.instance_id = i.instance_id
    ORDER BY i.last_seen_at DESC, i.instance_id DESC
    LIMIT ?
  `).bind(recentInstanceLimit).all<InstanceRow>();
  const key = results.some(row => row.encrypted_ip) ? await networkKey(env) : undefined;
  return Promise.all(results.map(async ({ instance_id, encrypted_ip, ...row }) => ({
    ...row,
    public_ip: key && encrypted_ip ? await openIP(key, instance_id, encrypted_ip) : undefined,
  })));
}
