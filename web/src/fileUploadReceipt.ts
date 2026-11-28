export interface FileUploadReceipt { path: string; bytes: number; sha256: string }

// A successful HTTP status alone is not evidence that this file was saved.
export function readFileUploadReceipt(body: string, path: string, bytes: number): FileUploadReceipt {
  const invalid = () => new Error('上传回执无效，原目标的保存结果尚未确认，请检查后重试。');
  if (typeof body !== 'string' || body.length > 16384 || !Number.isSafeInteger(bytes) || bytes < 0) throw invalid();
  let value: unknown;
  try { value = JSON.parse(body); } catch { throw invalid(); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalid();
  const item = value as Record<string, unknown>;
  if (item.path !== path || typeof item.bytes !== 'number' || !Number.isSafeInteger(item.bytes)
    || item.bytes !== bytes || typeof item.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(item.sha256)) throw invalid();
  return { path, bytes, sha256: item.sha256 };
}
