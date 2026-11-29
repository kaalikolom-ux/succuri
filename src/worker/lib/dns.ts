import type { SiteCheckReport } from '../../shared/types';
import { isPrivateOrReservedIpv4, isPrivateOrReservedIpv6 } from './url';

interface DohJsonAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohJsonResponse {
  Status: number;
  AD?: boolean;
  Answer?: DohJsonAnswer[];
}

const DOH_URL = 'https://cloudflare-dns.com/dns-query';

async function queryDohJson(name: string, type: string): Promise<DohJsonResponse | null> {
  try {
    const url = `${DOH_URL}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const res = await fetch(url, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(4500),
    });
    if (!res.ok) return null;
    return (await res.json()) as DohJsonResponse;
  } catch {
    return null;
  }
}

function unquoteTxt(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/"\s*"/g, '');
  }
  return trimmed;
}

function evaluateSpf(txtRecords: string[]): SiteCheckReport['dns']['spf'] {
  const spfRecords = txtRecords.filter((t) => t.toLowerCase().startsWith('v=spf1'));
  if (spfRecords.length === 0) {
    return {
      present: false,
      record: null,
      valid: false,
      issue: 'No SPF record found; attackers may spoof emails from this domain.',
    };
  }
  if (spfRecords.length > 1) {
    return {
      present: true,
      record: spfRecords[0],
      valid: false,
      issue: 'Multiple SPF TXT records detected (RFC 7208 allows only one).',
    };
  }
  const rec = spfRecords[0];
  if (/\+all\b/i.test(rec)) {
    return {
      present: true,
      record: rec,
      valid: false,
      issue: 'SPF uses "+all", allowing any server worldwide to send mail for this domain.',
    };
  }
  if (/\?all\b/i.test(rec)) {
    return {
      present: true,
      record: rec,
      valid: false,
      issue: 'SPF uses neutral "?all"; consider tightening to "~all" or "-all".',
    };
  }
  return { present: true, record: rec, valid: true };
}

function evaluateDmarc(txtRecords: string[]): SiteCheckReport['dns']['dmarc'] {
  const rec = txtRecords.find((t) => t.toLowerCase().startsWith('v=dmarc1'));
  if (!rec) {
    return {
      present: false,
      record: null,
      policy: null,
      valid: false,
      issue: 'No DMARC record found at _dmarc; phishing emails cannot be rejected via DMARC.',
    };
  }
  const policyMatch = rec.match(/\bp\s*=\s*(none|quarantine|reject)/i);
  const policy = policyMatch ? policyMatch[1].toLowerCase() : null;
  if (!policy) {
    return {
      present: true,
      record: rec,
      policy: null,
      valid: false,
      issue: 'DMARC record is missing a valid p= policy tag.',
    };
  }
  if (policy === 'none') {
    return {
      present: true,
      record: rec,
      policy,
      valid: false,
      issue: 'DMARC policy is p=none (monitoring only); upgrade to p=quarantine or p=reject.',
    };
  }
  return { present: true, record: rec, policy, valid: true };
}

interface RdapBootstrap {
  services?: Array<[string[], string[]]>;
}

let cachedRdapServices: Array<[string[], string[]]> | null = null;

async function findRdapServer(domain: string): Promise<string | null> {
  const parts = domain.toLowerCase().split('.');
  const tld = parts[parts.length - 1];
  if (!tld) return null;

  try {
    if (!cachedRdapServices) {
      const res = await fetch('https://data.iana.org/rdap/dns.json', {
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok) {
        const json = (await res.json()) as RdapBootstrap;
        cachedRdapServices = json.services ?? [];
      }
    }
    if (cachedRdapServices) {
      for (const [tlds, urls] of cachedRdapServices) {
        if (tlds.some((t) => t.toLowerCase() === tld) && urls.length > 0) {
          return urls[0].replace(/\/+$/, '');
        }
      }
    }
  } catch {
    // Ignore bootstrap errors
  }
  return null;
}

interface RdapDomainResponse {
  status?: string[];
  events?: Array<{ eventAction?: string; eventDate?: string }>;
  entities?: Array<{
    roles?: string[];
    vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
  }>;
}

async function fetchRdapInfo(rootDomain: string): Promise<SiteCheckReport['dns']['rdap']> {
  const server = await findRdapServer(rootDomain);
  if (!server) return null;

  try {
    const res = await fetch(`${server}/domain/${encodeURIComponent(rootDomain)}`, {
      headers: { Accept: 'application/rdap+json, application/json' },
      signal: AbortSignal.timeout(4500),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as RdapDomainResponse;

    let createdAt: string | null = null;
    let expiresAt: string | null = null;
    for (const ev of data.events ?? []) {
      if (ev.eventAction === 'registration' && ev.eventDate) createdAt = ev.eventDate;
      if (ev.eventAction === 'expiration' && ev.eventDate) expiresAt = ev.eventDate;
    }

    let registrar: string | null = null;
    for (const ent of data.entities ?? []) {
      if (ent.roles?.includes('registrar') && Array.isArray(ent.vcardArray?.[1])) {
        const fn = ent.vcardArray[1].find((entry) => entry[0] === 'fn');
        if (fn && typeof fn[3] === 'string') {
          registrar = fn[3];
          break;
        }
      }
    }

    let domainAgeDays: number | null = null;
    if (createdAt) {
      const createdMs = Date.parse(createdAt);
      if (!Number.isNaN(createdMs)) {
        domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86_400_000));
      }
    }

    return {
      registrar,
      createdAt,
      expiresAt,
      domainAgeDays,
      statuses: Array.isArray(data.status) ? data.status.slice(0, 6) : [],
    };
  } catch {
    return null;
  }
}

export async function fetchIpMetadata(ip: string): Promise<SiteCheckReport['ipInfo']> {
  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(3500),
    });
    if (!res.ok) return { ip };
    const json = (await res.json()) as {
      success?: boolean;
      country?: string;
      city?: string;
      connection?: { asn?: number; org?: string; isp?: string };
    };
    if (json.success === false) return { ip };
    return {
      ip,
      org: json.connection?.org || json.connection?.isp || undefined,
      asn: json.connection?.asn ? `AS${json.connection.asn}` : undefined,
      country: json.country || undefined,
      city: json.city || undefined,
    };
  } catch {
    return { ip };
  }
}

export async function inspectDnsAndDomain(
  hostname: string,
  rootDomain: string,
  isIpTarget: boolean,
): Promise<{
  dns: SiteCheckReport['dns'];
  resolvedIp: string | null;
  resolvedIpv6: string | null;
  resolvesPrivateIp: boolean;
}> {
  if (isIpTarget) {
    const isV6 = hostname.includes(':');
    return {
      dns: {
        dnssec: false,
        a: isV6 ? [] : [hostname],
        aaaa: isV6 ? [hostname] : [],
        ns: [],
        mx: [],
        txt: [],
        caa: [],
        spf: { present: false, record: null, valid: false },
        dmarc: { present: false, record: null, policy: null, valid: false },
        rdap: null,
      },
      resolvedIp: isV6 ? null : hostname,
      resolvedIpv6: isV6 ? hostname : null,
      resolvesPrivateIp: isPrivateOrReservedIpv4(hostname) || isPrivateOrReservedIpv6(hostname),
    };
  }

  const [aRes, aaaaRes, nsRes, mxRes, txtRes, caaRes, dmarcRes, rdap] = await Promise.all([
    queryDohJson(hostname, 'A'),
    queryDohJson(hostname, 'AAAA'),
    queryDohJson(rootDomain, 'NS'),
    queryDohJson(rootDomain, 'MX'),
    queryDohJson(rootDomain, 'TXT'),
    queryDohJson(rootDomain, 'CAA'),
    queryDohJson(`_dmarc.${rootDomain}`, 'TXT'),
    fetchRdapInfo(rootDomain),
  ]);

  const a = (aRes?.Answer ?? []).filter((r) => r.type === 1).map((r) => r.data);
  const aaaa = (aaaaRes?.Answer ?? []).filter((r) => r.type === 28).map((r) => r.data);
  const ns = (nsRes?.Answer ?? [])
    .filter((r) => r.type === 2)
    .map((r) => r.data.replace(/\.$/, ''));
  const mx = (mxRes?.Answer ?? [])
    .filter((r) => r.type === 15)
    .map((r) => {
      const [prio, ...rest] = r.data.split(/\s+/);
      return {
        priority: Number.parseInt(prio, 10) || 0,
        exchange: rest.join(' ').replace(/\.$/, ''),
      };
    })
    .sort((x, y) => x.priority - y.priority);
  const txt = (txtRes?.Answer ?? []).filter((r) => r.type === 16).map((r) => unquoteTxt(r.data));
  const caa = (caaRes?.Answer ?? []).filter((r) => r.type === 257).map((r) => r.data);
  const dmarcTxt = (dmarcRes?.Answer ?? [])
    .filter((r) => r.type === 16)
    .map((r) => unquoteTxt(r.data));

  const resolvesPrivateIp =
    a.some((ip) => isPrivateOrReservedIpv4(ip)) ||
    aaaa.some((ip) => isPrivateOrReservedIpv6(ip));

  return {
    dns: {
      dnssec: Boolean(aRes?.AD),
      a,
      aaaa,
      ns,
      mx,
      txt,
      caa,
      spf: evaluateSpf(txt),
      dmarc: evaluateDmarc(dmarcTxt),
      rdap,
    },
    resolvedIp: a[0] ?? null,
    resolvedIpv6: aaaa[0] ?? null,
    resolvesPrivateIp,
  };
}
