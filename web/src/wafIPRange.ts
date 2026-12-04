type Address = { bits: 32 | 128; value: bigint; };
const mappedStart = 0xffffn << 32n;
const mappedEnd = mappedStart + 0xffffffffn;

function parseAddress(text: string): Address {
  const input = text.trim();
  const fields = input.split(".");
  if (fields.length === 4 && fields.every(field => /^(0|[1-9]\d{0,2})$/.test(field) && Number(field) < 256)) {
    return { bits: 32, value: fields.reduce((value, field) => value * 256n + BigInt(field), 0n) };
  }
  if (input.includes(":") && /^[0-9a-f:.]{2,45}$/i.test(input)) {
    try {
      const canonical = new URL(`http://[${input}]/`).hostname.slice(1, -1);
      const [left, right] = canonical.split("::");
      const head = left ? left.split(":") : [];
      const tail = right ? right.split(":") : [];
      const groups = right === undefined ? head : [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail];
      return { bits: 128, value: groups.reduce((value, group) => (value << 16n) + BigInt(`0x${group}`), 0n) };
    } catch {
      throw new Error("请输入有效的 IPv6 起止地址。");
    }
  }
  throw new Error("请输入有效的 IPv4 或 IPv6 起止地址。");
}

function formatAddress(value: bigint, bits: Address["bits"]) {
  if (bits === 32) {
    return [24n, 16n, 8n, 0n].map(shift => String((value >> shift) & 255n)).join(".");
  }
  const address = Array.from({ length: 8 }, (_, index) =>
    ((value >> BigInt((7 - index) * 16)) & 0xffffn).toString(16),
  ).join(":");
  return new URL(`http://[${address}]/`).hostname.slice(1, -1);
}

export function wafIPRange(start: string, end: string) {
  const first = parseAddress(start);
  const last = parseAddress(end);
  if (first.bits !== last.bits) throw new Error("起止地址必须使用同一 IP 版本。");
  if (first.value > last.value) throw new Error("结束地址必须大于或等于起始地址。");
  if (first.bits === 128 && first.value <= mappedEnd && last.value >= mappedStart) {
    throw new Error("范围包含 IPv4 映射地址，请使用对应的 IPv4 地址。");
  }

  const prefixes: string[] = [];
  let next = first.value;
  while (next <= last.value) {
    let length = first.bits as number;
    let size = 1n;
    // Grow only while the block stays aligned and fully inside the range.
    while (length > 0 && next % (size * 2n) === 0n && next + size * 2n - 1n <= last.value) {
      size *= 2n;
      length--;
    }
    prefixes.push(`${formatAddress(next, first.bits)}/${length}`);
    next += size;
  }
  return prefixes;
}
