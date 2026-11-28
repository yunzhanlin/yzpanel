import { sha256 } from "./sha256";

export interface RecoveryImportReceipt {
  id: string;
  name: string;
  bytes: number;
  sha256: string;
  received: number;
  state: string;
}

export type RecoveryImportMetadata = Pick<RecoveryImportReceipt, "id" | "name" | "bytes" | "sha256">;
const chunkMax = 32 * 1024 * 1024;
const importMax = 164 * 1024 * 1024 * 1024;

function validMetadata(v: RecoveryImportMetadata): boolean {
  return /^[a-f0-9]{32}$/.test(v.id) && typeof v.name === "string" &&
    v.name.endsWith(".prset.age") && new TextEncoder().encode(v.name).length <= 180 &&
    !/[\/\\\0\r\n]/.test(v.name) && Number.isSafeInteger(v.bytes) && v.bytes >= 1 &&
    v.bytes <= importMax && /^[a-f0-9]{64}$/.test(v.sha256);
}

export function checkedImportReceipt(value: unknown, expected: RecoveryImportMetadata): RecoveryImportReceipt {
  const v = value as RecoveryImportReceipt | null;
  if (!v || !validMetadata(expected) || v.id !== expected.id || v.name !== expected.name ||
      v.bytes !== expected.bytes || v.sha256 !== expected.sha256 ||
      !Number.isSafeInteger(v.received) || v.received < 0 || v.received > expected.bytes ||
      !(v.state === "receiving" || ["verifying", "verify_interrupted", "verify_failed", "uploaded"].includes(v.state) && v.received === expected.bytes))
    throw new Error("导入回执编号、文件信息或进度不可核对，请保留原编号");
  // Never retain a mutable response object as the next upload's authority.
  return { id: v.id, name: v.name, bytes: v.bytes, sha256: v.sha256, received: v.received, state: v.state };
}

export interface RecoveryImportUploadOptions {
  file: File;
  metadata: RecoveryImportMetadata;
  reserve: (metadata: Readonly<RecoveryImportMetadata>) => Promise<unknown>;
  read: (id: string) => Promise<unknown>;
  sendChunk: (id: string, offset: number, digest: string, chunk: Blob) => Promise<unknown>;
  onReceipt: (receipt: RecoveryImportReceipt) => void;
  isActive: () => boolean;
}

// Each explicit click owns one immutable import identity. Unknown write replies
// are resolved by one read of that identity, never by another chunk or new id.
export async function uploadRecoveryImport(options: RecoveryImportUploadOptions): Promise<RecoveryImportReceipt> {
  const { file, reserve, read, sendChunk, onReceipt, isActive } = options;
  const expected = Object.freeze({ ...options.metadata });
  if (!validMetadata(expected) || file.name !== expected.name || file.size !== expected.bytes)
    throw new Error("请选择原集合文件，并核对 .prset.age 文件名、大小、原编号和 SHA-256");
  function active() {
    if (!isActive()) throw new Error("已离开导入页面，请按原编号读取传输进度");
  }
  let latest: RecoveryImportReceipt | undefined;
  function observe(value: unknown) {
    const next = checkedImportReceipt(value, expected);
    if (latest && next.received < latest.received)
      throw new Error("原导入进度发生回退，请保留最后核对的回执");
    latest = next;
    onReceipt({ ...next });
    return next;
  }
  active();
  try {
    const reserved = await reserve(expected);
    active();
    observe(reserved);
    const observed = await read(expected.id);
    active();
    let current = observe(observed);
    while (current.received < expected.bytes) {
      active();
      if (current.state !== "receiving") throw new Error("原任务尚未处于接收状态，请先读取原编号");
      const offset = current.received;
      const chunk = file.slice(offset, Math.min(expected.bytes, offset + chunkMax));
      const digest = sha256(new Uint8Array(await chunk.arrayBuffer()));
      active();
      const reply = await sendChunk(expected.id, offset, digest, chunk);
      active();
      const next = checkedImportReceipt(reply, expected);
      // The server can legitimately be ahead when another client used this id.
      // That is a reason to observe, not permission to skip unconfirmed chunks.
      if (next.received !== offset + chunk.size) throw new Error("分块确认偏移与本次传输不一致，请读取原编号进度");
      current = next;
      observe(current);
    }
    return current;
  } catch (error) {
    if (isActive()) {
      try {
        const observed = await read(expected.id);
        if (isActive()) observe(observed);
      } catch {
        // Keep the original error and last verified receipt. A failed read
        // never becomes permission to retransmit an uncertain write.
      }
    }
    throw error;
  }
}
