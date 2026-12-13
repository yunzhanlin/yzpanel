export interface Rule {
  id: string;
  name: string;
  protocol: "tcp" | "udp";
  source: string;
  port_from: number;
  port_to: number;
  action: "accept" | "drop";
  enabled: boolean;
}

export function portRange(r: Rule) {
  return r.port_from === r.port_to ? String(r.port_from) : r.port_from + "–" + r.port_to;
}

export function filterRules(rules: Rule[], query: string, protocol: string, action: string, state: string) {
  const term = query.trim().toLowerCase();
  const port = /^\d{1,5}$/.test(term) ? Number(term) : null;
  return rules.map((rule, index) => ({rule, index})).filter(({rule: r}) =>
    (!protocol || r.protocol === protocol) && (!action || r.action === action) &&
    (!state || (state === "enabled" ? r.enabled : !r.enabled)) &&
    (!term || (port !== null ? r.port_from <= port && port <= r.port_to :
      [r.name, r.source, r.port_from + "-" + r.port_to].some(v => v.toLowerCase().includes(term)))));
}

export function ruleProblem(rules: Rule[]) {
  if (rules.length > 100) return "自定义规则最多 100 条";
  for (const [index,r] of rules.entries()) {
    const prefix = "第 " + (index+1) + " 条规则";
    if (!r.name.trim() || [...r.name.trim()].length > 40) return prefix + "名称需为 1–40 个字符";
    if (!/^.+\/\d+$/.test(r.source.trim())) return prefix + "请填写来源网段（CIDR）";
    if (![r.port_from, r.port_to].every(n => Number.isInteger(n) && n >= 1 && n <= 65535))
      return prefix + "请填写有效端口（1–65535）";
    if (r.port_from > r.port_to) return prefix + "起始端口不能大于结束端口";
  }
  return "";
}

export function ruleDiff(before: Rule[], after: Rule[]) {
  const old = new Map(before.map(r => [r.id,r]));
  const kept = new Set(after.map(r => r.id));
  const describe = (r: Rule) => [r.name, r.protocol.toUpperCase(), portRange(r), r.source,
    r.action === "accept" ? "允许" : "拒绝", r.enabled ? "启用" : "停用"].join(" · ");
  const changes: string[] = [];
  for (const r of before) if (!kept.has(r.id)) changes.push("删除 " + describe(r));
  for (const [i,r] of after.entries()) {
    const prev = old.get(r.id);
    if (!prev) changes.push("新增 #" + (i+1) + " " + describe(r));
    else if (describe(prev) !== describe(r)) changes.push("修改 #" + (i+1) + " " + describe(prev) + " → " + describe(r));
  }
  if (before.filter(r => kept.has(r.id)).map(r => r.id).join(",") !== after.filter(r => old.has(r.id)).map(r => r.id).join(","))
    changes.push("已调整匹配顺序，请核对上方规则优先级");
  return changes;
}

export function ruleCSV(rows: {rule: Rule; index: number}[]) {
  const quote = (value: string) => '"' + (/^\s*[+=@-]/.test(value) ? "'" : "") + value.replaceAll('"','""') + '"';
  return ["顺序,名称,协议,起始端口,结束端口,来源,策略,状态", ...rows.map(({rule:r,index}) =>
    [index+1,quote(r.name),r.protocol,r.port_from,r.port_to,quote(r.source),r.action,r.enabled?"启用":"停用"].join(","))].join("\r\n");
}

export function firstOverlap(rules: Rule[]) {
  for (const [i,r] of rules.entries()) {
    if (!r.enabled) continue;
    const j = rules.findIndex((prev,k) => k < i && prev.enabled && prev.protocol === r.protocol &&
      prev.source.trim().toLowerCase() === r.source.trim().toLowerCase() &&
      prev.port_from <= r.port_to && prev.port_to >= r.port_from);
    if (j !== -1) {
      const prev = rules[j];
      return {first:j+1, later:i+1, from:Math.max(prev.port_from,r.port_from),
        to:Math.min(prev.port_to,r.port_to), conflict:prev.action !== r.action};
    }
  }
}
