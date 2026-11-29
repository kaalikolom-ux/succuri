import { connect } from 'cloudflare:sockets';
import type { SiteCheckReport } from '../../shared/types';

interface ParsedX509 {
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  serialNumber: string | null;
  sans: string[];
  selfSigned: boolean;
}

interface Asn1Node {
  tag: number;
  constructed: boolean;
  headerLen: number;
  contentStart: number;
  contentEnd: number;
  end: number;
}

function readAsn1Node(buf: Uint8Array, offset: number): Asn1Node | null {
  if (offset >= buf.length) return null;
  const tag = buf[offset];
  const constructed = (tag & 0x20) !== 0;
  if (offset + 1 >= buf.length) return null;

  let lenByte = buf[offset + 1];
  let len = 0;
  let headerLen = 2;

  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > buf.length) {
      return null;
    }
    for (let i = 0; i < numOctets; i++) {
      len = (len << 8) | buf[offset + 2 + i];
    }
    headerLen = 2 + numOctets;
  }

  const contentStart = offset + headerLen;
  const contentEnd = contentStart + len;
  if (contentEnd > buf.length) return null;

  return {
    tag,
    constructed,
    headerLen,
    contentStart,
    contentEnd,
    end: contentEnd,
  };
}

function listAsn1Children(buf: Uint8Array, start: number, end: number): Asn1Node[] {
  const children: Asn1Node[] = [];
  let cursor = start;
  while (cursor < end) {
    const node = readAsn1Node(buf, cursor);
    if (!node || node.end > end) break;
    children.push(node);
    cursor = node.end;
  }
  return children;
}

function decodeAscii(buf: Uint8Array, start: number, end: number): string {
  return new TextDecoder('utf-8').decode(buf.subarray(start, end));
}

function decodeOid(buf: Uint8Array, start: number, end: number): string {
  if (start >= end) return '';
  const first = buf[start];
  const parts = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = start + 1; i < end; i++) {
    const b = buf[i];
    val = (val << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

function parseAsn1Time(buf: Uint8Array, node: Asn1Node): string | null {
  const raw = decodeAscii(buf, node.contentStart, node.contentEnd).trim();
  if (node.tag === 0x17) {
    // UTCTime: YYMMDDHHMMSSZ
    const m = raw.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) return null;
    const yy = Number.parseInt(m[1], 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${year}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  }
  if (node.tag === 0x18) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    const m = raw.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) return null;
    return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  }
  return null;
}

function parseX509Name(buf: Uint8Array, node: Asn1Node): string | null {
  const attrs: Record<string, string> = {};
  const rdns = listAsn1Children(buf, node.contentStart, node.contentEnd);
  for (const rdn of rdns) {
    const seqs = listAsn1Children(buf, rdn.contentStart, rdn.contentEnd);
    for (const seq of seqs) {
      const pair = listAsn1Children(buf, seq.contentStart, seq.contentEnd);
      if (pair.length >= 2 && pair[0].tag === 0x06) {
        const oid = decodeOid(buf, pair[0].contentStart, pair[0].contentEnd);
        const val = decodeAscii(buf, pair[1].contentStart, pair[1].contentEnd).trim();
        if (oid === '2.5.4.3') attrs.CN = val;
        else if (oid === '2.5.4.10') attrs.O = val;
        else if (oid === '2.5.4.6') attrs.C = val;
      }
    }
  }
  if (attrs.CN && attrs.O) return `${attrs.CN} (${attrs.O})`;
  return attrs.CN || attrs.O || null;
}

function parseX509Der(der: Uint8Array): ParsedX509 | null {
  const cert = readAsn1Node(der, 0);
  if (!cert || cert.tag !== 0x30) return null;
  const certParts = listAsn1Children(der, cert.contentStart, cert.contentEnd);
  if (certParts.length < 1 || certParts[0].tag !== 0x30) return null;

  const tbs = certParts[0];
  const tbsFields = listAsn1Children(der, tbs.contentStart, tbs.contentEnd);
  let idx = 0;

  // Optional explicit [0] version
  if (tbsFields[idx]?.tag === 0xa0) {
    idx++;
  }

  const serialNode = tbsFields[idx++];
  const serialNumber = serialNode
    ? Array.from(der.subarray(serialNode.contentStart, serialNode.contentEnd))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(':')
    : null;

  idx++; // signature alg
  const issuerNode = tbsFields[idx++];
  const validityNode = tbsFields[idx++];
  const subjectNode = tbsFields[idx++];

  const issuer = issuerNode ? parseX509Name(der, issuerNode) : null;
  const subject = subjectNode ? parseX509Name(der, subjectNode) : null;

  let validFrom: string | null = null;
  let validTo: string | null = null;
  if (validityNode) {
    const times = listAsn1Children(der, validityNode.contentStart, validityNode.contentEnd);
    if (times[0]) validFrom = parseAsn1Time(der, times[0]);
    if (times[1]) validTo = parseAsn1Time(der, times[1]);
  }

  const sans: string[] = [];
  for (let i = idx; i < tbsFields.length; i++) {
    const field = tbsFields[i];
    if (field.tag !== 0xa3) continue; // [3] EXPLICIT extensions
    const extSeqList = listAsn1Children(der, field.contentStart, field.contentEnd);
    if (!extSeqList[0]) continue;
    const extensions = listAsn1Children(der, extSeqList[0].contentStart, extSeqList[0].contentEnd);
    for (const ext of extensions) {
      const extParts = listAsn1Children(der, ext.contentStart, ext.contentEnd);
      if (extParts.length < 2 || extParts[0].tag !== 0x06) continue;
      const oid = decodeOid(der, extParts[0].contentStart, extParts[0].contentEnd);
      if (oid !== '2.5.29.17') continue; // subjectAltName
      const octet = extParts[extParts.length - 1];
      if (octet.tag !== 0x04) continue;
      const sanSeq = readAsn1Node(der, octet.contentStart);
      if (!sanSeq) continue;
      const names = listAsn1Children(der, sanSeq.contentStart, sanSeq.contentEnd);
      for (const n of names) {
        if (n.tag === 0x82) {
          // dNSName
          const dnsName = decodeAscii(der, n.contentStart, n.contentEnd).trim().toLowerCase();
          if (dnsName && !sans.includes(dnsName)) {
            sans.push(dnsName);
          }
        }
      }
    }
  }

  const selfSigned = Boolean(issuer && subject && issuer === subject);
  return { subject, issuer, validFrom, validTo, serialNumber, sans, selfSigned };
}

function buildTls12ClientHello(hostname: string): Uint8Array {
  const hostBytes = new TextEncoder().encode(hostname);
  const sniEntryLen = 1 + 2 + hostBytes.length;
  const sniListLen = sniEntryLen;
  const sniExtPayloadLen = 2 + sniListLen;
  const sniExtTotalLen = 4 + sniExtPayloadLen;

  // Supported Groups (x25519, secp256r1, secp384r1)
  const groupsExt = new Uint8Array([0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
  // EC Point Formats (uncompressed)
  const ecFmtExt = new Uint8Array([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
  // Signature Algorithms
  const sigAlgExt = new Uint8Array([
    0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c,
    0x04, 0x03, 0x05, 0x03, 0x04, 0x01, 0x05, 0x01, 0x02, 0x01, 0x02, 0x03,
  ]);

  const cipherSuites = new Uint8Array([
    0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0x00, 0x9c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x00, 0x9d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
  ]);

  const extsLen = sniExtTotalLen + groupsExt.length + ecFmtExt.length + sigAlgExt.length;
  const helloBodyLen = 2 + 32 + 1 + 2 + cipherSuites.length + 2 + 2 + extsLen;
  const handshakeLen = 4 + helloBodyLen;
  const recordLen = 5 + handshakeLen;

  const out = new Uint8Array(recordLen);
  let p = 0;

  // TLS Record Header
  out[p++] = 0x16; // Handshake
  out[p++] = 0x03;
  out[p++] = 0x01; // TLS 1.0 record compat
  out[p++] = (handshakeLen >> 8) & 0xff;
  out[p++] = handshakeLen & 0xff;

  // Handshake Header
  out[p++] = 0x01; // ClientHello
  out[p++] = (helloBodyLen >> 16) & 0xff;
  out[p++] = (helloBodyLen >> 8) & 0xff;
  out[p++] = helloBodyLen & 0xff;

  // Client Version: TLS 1.2 (0x0303)
  out[p++] = 0x03;
  out[p++] = 0x03;

  // 32 random bytes
  crypto.getRandomValues(out.subarray(p, p + 32));
  p += 32;

  // Session ID length = 0
  out[p++] = 0x00;

  // Cipher Suites
  out[p++] = (cipherSuites.length >> 8) & 0xff;
  out[p++] = cipherSuites.length & 0xff;
  out.set(cipherSuites, p);
  p += cipherSuites.length;

  // Compression methods: 1 byte [null]
  out[p++] = 0x01;
  out[p++] = 0x00;

  // Extensions length
  out[p++] = (extsLen >> 8) & 0xff;
  out[p++] = extsLen & 0xff;

  // SNI extension
  out[p++] = 0x00;
  out[p++] = 0x00;
  out[p++] = (sniExtPayloadLen >> 8) & 0xff;
  out[p++] = sniExtPayloadLen & 0xff;
  out[p++] = (sniListLen >> 8) & 0xff;
  out[p++] = sniListLen & 0xff;
  out[p++] = 0x00; // host_name
  out[p++] = (hostBytes.length >> 8) & 0xff;
  out[p++] = hostBytes.length & 0xff;
  out.set(hostBytes, p);
  p += hostBytes.length;

  out.set(groupsExt, p);
  p += groupsExt.length;
  out.set(ecFmtExt, p);
  p += ecFmtExt.length;
  out.set(sigAlgExt, p);

  return out;
}

function extractLeafCertFromTlsBuffer(buf: Uint8Array): { cert: Uint8Array; protocol: string } | null {
  let pos = 0;
  const handshakePayload: number[] = [];
  let protocol = 'TLS 1.2';

  while (pos + 5 <= buf.length) {
    const contentType = buf[pos];
    const verMajor = buf[pos + 1];
    const verMinor = buf[pos + 2];
    const recLen = (buf[pos + 3] << 8) | buf[pos + 4];
    pos += 5;
    if (pos + recLen > buf.length) break;
    if (contentType === 0x16) {
      if (verMajor === 0x03 && verMinor === 0x03) protocol = 'TLS 1.2';
      for (let i = 0; i < recLen; i++) {
        handshakePayload.push(buf[pos + i]);
      }
    }
    pos += recLen;
  }

  const hs = new Uint8Array(handshakePayload);
  let hp = 0;
  while (hp + 4 <= hs.length) {
    const msgType = hs[hp];
    const msgLen = (hs[hp + 1] << 16) | (hs[hp + 2] << 8) | hs[hp + 3];
    hp += 4;
    if (hp + msgLen > hs.length) break;
    if (msgType === 0x0b) {
      // Certificate message: 3-byte certs_len, then 3-byte cert_len + DER
      if (msgLen < 6) return null;
      const firstCertLen = (hs[hp + 3] << 16) | (hs[hp + 4] << 8) | hs[hp + 5];
      if (6 + firstCertLen <= msgLen) {
        return { cert: hs.subarray(hp + 6, hp + 6 + firstCertLen), protocol };
      }
      return null;
    }
    hp += msgLen;
  }
  return null;
}

async function probeTlsSocketCertificate(
  hostname: string,
): Promise<{ parsed: ParsedX509; protocol: string } | null> {
  const socket = connect({ hostname, port: 443 }, { secureTransport: 'off', allowHalfOpen: false });
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  const timer = new Promise<null>((resolve) => setTimeout(() => resolve(null), 4000));

  try {
    await writer.write(buildTls12ClientHello(hostname));
    await writer.close();

    const chunks: Uint8Array[] = [];
    let total = 0;
    const maxBytes = 64 * 1024;

    while (total < maxBytes) {
      const readRes = await Promise.race([reader.read(), timer]);
      if (!readRes || readRes.done || !readRes.value) break;
      chunks.push(readRes.value);
      total += readRes.value.byteLength;

      const combined = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        combined.set(c, off);
        off += c.byteLength;
      }
      const extracted = extractLeafCertFromTlsBuffer(combined);
      if (extracted) {
        const parsed = parseX509Der(extracted.cert);
        if (parsed) {
          return { parsed, protocol: extracted.protocol };
        }
        return null;
      }
    }
    return null;
  } catch {
    return null;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
    try {
      await socket.close();
    } catch {
      // ignore
    }
  }
}

interface CertSpotterEntry {
  not_before?: string;
  not_after?: string;
  dns_names?: string[];
  issuer?: { name?: string };
}

async function fetchCertSpotterFallback(hostname: string): Promise<ParsedX509 | null> {
  try {
    const res = await fetch(
      `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(hostname)}&include_subdomains=false&expand=dns_names&expand=issuer`,
      { signal: AbortSignal.timeout(4000) },
    );
    if (!res.ok) return null;
    const items = (await res.json()) as CertSpotterEntry[];
    if (!Array.isArray(items) || items.length === 0) return null;

    const now = Date.now();
    const sorted = items
      .filter((i) => i.not_after)
      .sort((a, b) => Date.parse(b.not_after ?? '') - Date.parse(a.not_after ?? ''));
    const best = sorted.find((i) => Date.parse(i.not_after ?? '') > now) ?? sorted[0];
    if (!best) return null;

    const sans = (best.dns_names ?? []).map((n) => n.toLowerCase());
    return {
      subject: sans[0] ?? hostname,
      issuer: best.issuer?.name ?? null,
      validFrom: best.not_before ?? null,
      validTo: best.not_after ?? null,
      serialNumber: null,
      sans,
      selfSigned: false,
    };
  } catch {
    return null;
  }
}

export function matchCertHostname(hostname: string, candidates: string[]): boolean {
  const host = hostname.toLowerCase();
  for (const pattern of candidates) {
    const pat = pattern.toLowerCase().trim();
    if (!pat) continue;
    if (pat === host) return true;
    if (pat.startsWith('*.')) {
      const suffix = pat.slice(2);
      const hostLabels = host.split('.');
      const suffixLabels = suffix.split('.');
      if (hostLabels.length === suffixLabels.length + 1 && host.endsWith(`.${suffix}`)) {
        return true;
      }
    }
  }
  return false;
}

export async function inspectSslCertificate(
  hostname: string,
  httpsReachable: boolean,
  mixedContentUrls: string[],
): Promise<SiteCheckReport['ssl']> {
  const issues: string[] = [];

  if (!httpsReachable) {
    issues.push('HTTPS endpoint did not respond or failed TLS verification.');
  }

  if (mixedContentUrls.length > 0) {
    issues.push(`${mixedContentUrls.length} insecure HTTP subresource reference(s) found on HTTPS page.`);
  }

  const socketCert = await probeTlsSocketCertificate(hostname);
  let parsed: ParsedX509 | null = socketCert?.parsed ?? null;
  let source: SiteCheckReport['ssl']['source'] = socketCert ? 'tls_socket' : 'none';
  let protocol: string | null = socketCert?.protocol ?? (httpsReachable ? 'TLS 1.3' : null);

  if (!parsed && !/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    parsed = await fetchCertSpotterFallback(hostname);
    if (parsed) {
      source = 'certspotter';
    }
  }

  if (!parsed && httpsReachable) {
    source = 'https_probe';
  }

  let valid = httpsReachable;
  let daysRemaining: number | null = null;
  let hostnameMatches: boolean | null = null;

  if (parsed) {
    const matchTargets = parsed.sans.length > 0 ? parsed.sans : parsed.subject ? [parsed.subject.split(' ')[0]] : [];
    if (matchTargets.length > 0) {
      hostnameMatches = matchCertHostname(hostname, matchTargets);
      if (!hostnameMatches && source === 'tls_socket') {
        valid = false;
        issues.push(`Certificate SAN/CN does not match hostname ${hostname}.`);
      }
    }

    if (parsed.validTo) {
      const expMs = Date.parse(parsed.validTo);
      if (!Number.isNaN(expMs)) {
        daysRemaining = Math.floor((expMs - Date.now()) / 86_400_000);
        if (daysRemaining < 0) {
          valid = false;
          issues.push(`SSL certificate expired ${Math.abs(daysRemaining)} day(s) ago.`);
        } else if (daysRemaining <= 14) {
          issues.push(`SSL certificate expires soon (${daysRemaining} day(s) remaining).`);
        }
      }
    }

    if (parsed.selfSigned) {
      valid = false;
      issues.push('Certificate appears to be self-signed and will trigger browser trust errors.');
    }
  }

  return {
    enabled: httpsReachable,
    valid,
    hostnameMatches,
    selfSigned: parsed?.selfSigned ?? false,
    protocol,
    subject: parsed?.subject ?? null,
    issuer: parsed?.issuer ?? null,
    validFrom: parsed?.validFrom ?? null,
    validTo: parsed?.validTo ?? null,
    daysRemaining,
    sans: parsed?.sans.slice(0, 25) ?? [],
    serialNumber: parsed?.serialNumber ?? null,
    source,
    mixedContentUrls: mixedContentUrls.slice(0, 15),
    issues,
  };
}
