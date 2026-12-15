const parameters = [
  ["enableGzipCompress", "Gzip 压缩"],
  ["gzipCompressLevel", "压缩级别"],
  ["rollingSize", "错误日志轮转大小"],
  ["maxConnections", "连接上限"],
  ["maxSSLConnections", "TLS 连接上限"],
  ["connTimeout", "连接超时（秒）"],
  ["maxKeepAliveReq", "长连接请求上限"],
] as const;

// Site, listener and access log overrides must not be shown as global settings.
export function openLiteSpeedParameters(content: string) {
  const sections: string[] = [];
  const values = new Map<string, string>();
  let malformed = false;
  for (const raw of content.split("\n")) {
    const line = raw.split("#", 1)[0].trim();
    if (!line) continue;
    if (line === "}") {
      if (!sections.pop()) malformed = true;
    } else if (line.endsWith("{")) {
      sections.push(line.slice(0, -1).trim().split(/\s+/)[0].toLowerCase());
    } else if (sections.length === 1) {
      const [name, value, extra] = line.split(/\s+/);
      const key = name.toLowerCase();
      const rolling = key === "rollingsize";
      if (sections[0] !== (rolling ? "errorlog" : "tuning")) continue;
      const valid = rolling ? /^\d+[kmg]?$/i : key === "enablegzipcompress" ? /^[01]$/ : /^\d+$/;
      values.set(key, !values.has(key) && !extra && valid.test(value) ? value : "待核对");
    }
  }
  return parameters.map(([name, label]) => {
    const value = malformed || sections.length ? "待核对" : values.get(name.toLowerCase()) ?? "未显式配置";
    return { name, label, value };
  });
}
