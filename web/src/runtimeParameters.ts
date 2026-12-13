export function fpmPlan(budget: number, perRequest: number) {
  if (
    !Number.isInteger(budget) ||
    !Number.isInteger(perRequest) ||
    perRequest < 1 ||
    budget < perRequest
  )
    return;
  const count = Math.min(32, Math.floor(budget / perRequest));
  return {
    max_children: count,
    process_manager: "dynamic" as const,
    dynamic_spare: {
      min_spare_servers: Math.max(1, Math.floor(count / 8)),
      start_servers: Math.max(1, Math.floor(count / 4)),
      max_spare_servers: Math.max(1, Math.floor(count / 2)),
    },
  };
}
export function fpmError(pool: {
  max_children: number;
  max_requests: number;
  process_manager?: string;
  dynamic_spare?: {
    min_spare_servers: number;
    start_servers: number;
    max_spare_servers: number;
  };
}) {
  const v = pool.dynamic_spare;
  if (
    !Number.isInteger(pool.max_children) ||
    !Number.isInteger(pool.max_requests) ||
    pool.max_children < 1 ||
    pool.max_children > 32 ||
    pool.max_requests < 1 ||
    pool.max_requests > 10000
  )
    return "请检查子进程数及回收请求数。";
  if (
    v &&
    (pool.process_manager !== "dynamic" ||
      ![v.min_spare_servers, v.start_servers, v.max_spare_servers].every(
        Number.isInteger,
      ) ||
      v.min_spare_servers < 1 ||
      v.start_servers < v.min_spare_servers ||
      v.max_spare_servers < v.start_servers ||
      v.max_spare_servers > pool.max_children)
  )
    return "应满足最少空闲 ≤ 启动数 ≤ 最多空闲 ≤ 最大子进程数。";
  return "";
}
export function mysqlHealth(data: Record<string, string>) {
  const ratio = (name: string, total: string, inverse: boolean) => {
    const a = data[name],
      b = data[total];
    if (
      !/^\d+$/.test(a) ||
      !/^\d+$/.test(b) ||
      !Number.isSafeInteger(+b) ||
      +b === 0 ||
      +a > +b
    )
      return "—";
    return (100 * (inverse ? 1 - +a / +b : +a / +b)).toFixed(2) + "%";
  };
  return [
    {
      label: "线程缓存命中率",
      value: ratio("threads_created", "connections", true),
    },
    {
      label: "MyISAM 索引命中率",
      value: ratio("key_reads", "key_read_requests", true),
    },
    {
      label: "InnoDB 缓存命中率",
      value: ratio(
        "innodb_buffer_pool_reads",
        "innodb_buffer_pool_read_requests",
        true,
      ),
    },
    {
      label: "磁盘临时表占比",
      value: ratio("created_tmp_disk_tables", "created_tmp_tables", false),
    },
  ];
}
