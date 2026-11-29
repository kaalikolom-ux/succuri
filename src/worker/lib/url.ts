const PRIVATE_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

/**
 * Checks whether an IPv4 address belongs to private, loopback, link-local,
 * carrier-grade NAT, or reserved ranges that must never be scanned.
 */
export function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

/**
 * Checks whether an IPv6 literal is loopback, link-local, or unique-local.
 */
export function isPrivateOrReservedIpv6(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === '::' || clean === '::1') return true;
  if (clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) return true;
  if (clean.startsWith('::ffff:')) {
    const mapped = clean.slice('::ffff:'.length);
    if (isPrivateOrReservedIpv4(mapped)) return true;
  }
  return false;
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  if (!host) return true;
  if (PRIVATE_HOSTNAMES.has(host)) return true;
  if (host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    return true;
  }
  if (isPrivateOrReservedIpv4(host) || isPrivateOrReservedIpv6(host)) {
    return true;
  }
  return false;
}

export interface NormalizedTarget {
  rawInput: string;
  normalizedUrl: string;
  httpUrl: string;
  httpsUrl: string;
  hostname: string;
  rootDomain: string;
  isIpTarget: boolean;
}

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.bd',
  'org.bd',
  'edu.bd',
  'net.bd',
  'co.in',
  'com.sg',
  'com.my',
  'co.nz',
  'co.za',
  'com.tr',
  'com.mx',
  'com.cn',
  'com.tw',
  'com.hk',
]);

export function extractRootDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) {
    return clean;
  }
  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) return clean;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && labels.length >= 3) {
    return `${labels[labels.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function normalizeTargetUrl(input: string): NormalizedTarget {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Please enter a website URL or domain name.');
  }
  if (trimmed.length > 2048) {
    throw new Error('Target URL is too long.');
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid URL or domain format.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS targets are supported.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials inside the URL are not permitted.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (isBlockedHostname(hostname)) {
    throw new Error('Private, loopback, or internal network targets cannot be scanned.');
  }

  const isIpTarget = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':');
  if (!isIpTarget && !hostname.includes('.')) {
    throw new Error('Please enter a valid domain name with a TLD (for example, example.com).');
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    throw new Error('Only standard web ports (80 and 443) are allowed.');
  }

  const pathAndQuery = `${parsed.pathname || '/'}${parsed.search}`;
  const normalizedUrl = `${parsed.protocol}//${hostname}${pathAndQuery}`;
  const httpUrl = `http://${hostname}${pathAndQuery}`;
  const httpsUrl = `https://${hostname}${pathAndQuery}`;

  return {
    rawInput: trimmed,
    normalizedUrl,
    httpUrl,
    httpsUrl,
    hostname,
    rootDomain: extractRootDomain(hostname),
    isIpTarget,
  };
}

/**
 * Reads a fetch Response body up to `maxBytes` via stream reader so huge
 * payloads cannot exhaust the 128 MB Cloudflare Worker memory budget.
 */
export async function readBodyLimited(
  response: Response,
  maxBytes = 1_500_000,
): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!response.body) {
    return { text: '', bytes: 0, truncated: false };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }

      chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    // Return what was read so far if remote closes abruptly
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder('utf-8').decode(combined);
  return { text, bytes: total, truncated };
}
