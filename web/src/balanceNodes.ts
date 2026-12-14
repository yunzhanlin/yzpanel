export type BackendNode = { address: string; weight: number; backup: boolean };

export function appendNodes(current: BackendNode[], input: string) {
  if (current.length === 1 && !current[0].address.trim()) current = [];
  const rows = input.trim().split(/\r?\n/);
  if (current.length + rows.length > 16) throw Error('每个入口最多 16 个节点');
  const seen = new Set(current.map(n => n.address.trim()));
  return current.concat(rows.map((line,index) => {
    const [address,weight='1',role='主',extra] = line.trim().split(/\s+/);
    const parts = /^(\d{1,3}(?:\.\d{1,3}){3}|\[[a-fA-F0-9:]+\]):([1-9]\d{0,4})$/.exec(address);
    const prefix = '第 ' + (index + 1) + ' 行';
    if (!parts || Number(parts[2]) > 65535) throw Error(prefix + '请填写 IP 和有效端口');
    let host;
    try { host = new URL('http://' + address).hostname; } catch { throw Error(prefix + ' IP 无效'); }
    if (host !== parts[1]) throw Error(prefix + '请使用规范 IP 地址');
    if (seen.has(address)) throw Error(prefix + '节点重复');
    if (!/^(?:[1-9]\d?|100)$/.test(weight) || !['主','备'].includes(role) || extra)
      throw Error(prefix + '请输入 1–100 的整数权重和主或备');
    seen.add(address);
    return {address,weight:Number(weight),backup:role==='备'};
  }));
}

export function nodeIssue(nodes: BackendNode[], sticky: boolean) {
  if (!nodes.some(n=>!n.backup)) return '至少保留一个主节点';
  if (sticky && nodes.some(n=>n.backup)) return 'IP 粘滞不能搭配备用节点';
  const addresses = nodes.map(n=>n.address.trim()).filter(Boolean);
  if (new Set(addresses).size !== addresses.length) return '节点地址重复';
  return '';
}

export function probeStatus(row: Record<string,unknown>) {
  if (row.worker_error || row.state === 'inactive') return '未运行';
  if (row.state === 'unknown' || !row.checked_at) return '待核对';
  if (row.stale !== false || row.state === 'stale') return '已过期';
  return row.state === 'healthy' ? '正常' : row.state === 'unhealthy' ? '异常' : '待核对';
}
