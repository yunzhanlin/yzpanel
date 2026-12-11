const encoder = new TextEncoder();
const nonceLength = 12;

// Accept the address supplied by the Cloudflare edge for the report connection.
export function connectingIP(request: Request): string | undefined {
  const value = request.headers.get("CF-Connecting-IP");
  if (!value || value.length > 45) return;
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value)) {
    const octets = value.split(".").map(Number);
    if (octets.every(octet => octet <= 255)) return octets.join(".");
    return;
  }
  if (!value.includes(":") || !/^[0-9a-fA-F:.]+$/.test(value)) return;
  try {
    const normalized = new URL(`http://[${value}]`).hostname.slice(1, -1);
    // Cloudflare uses this placeholder on cross-zone Worker subrequests.
    if (normalized !== "2a06:98c0:3600::103") return normalized;
  } catch {
    return;
  }
}

export async function networkKey(env: Env): Promise<CryptoKey | undefined> {
  const secret = env.INSTANCE_IP_KEY;
  if (!secret || !/^[0-9a-f]{64}$/i.test(secret)) return;
  const bytes = Uint8Array.from({ length: 32 }, (_, i) => Number.parseInt(secret.slice(i * 2, i * 2 + 2), 16));
  return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function sealIP(key: CryptoKey, instance: string, address: string): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(nonceLength));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: encoder.encode(instance) },
    key, encoder.encode(address));
  return btoa(String.fromCharCode(...nonce, ...new Uint8Array(encrypted)));
}

export async function openIP(key: CryptoKey, instance: string, sealed: string): Promise<string | undefined> {
  try {
    const bytes = Uint8Array.from(atob(sealed), c => c.charCodeAt(0));
    const decoded = await crypto.subtle.decrypt({
      name: "AES-GCM", iv: bytes.subarray(0, nonceLength), additionalData: encoder.encode(instance),
    }, key, bytes.subarray(nonceLength));
    return new TextDecoder().decode(decoded);
  } catch {
    return;
  }
}
