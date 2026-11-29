import type { BlacklistEngineResult, SiteCheckReport } from '../../shared/types';
import { ensureThreatFeedsWarm, lookupD1ThreatFeeds } from '../db/repository';

export interface OptionalThreatSecrets {
  GOOGLE_SAFE_BROWSING_API_KEY?: string;
  VIRUSTOTAL_API_KEY?: string;
  ABUSECH_AUTH_KEY?: string;
}

function buildDnsWireQuery(domain: string): Uint8Array {
  const labels = domain.toLowerCase().replace(/\.+$/, '').split('.').filter(Boolean);
  const len = 12 + labels.reduce((s, l) => s + 1 + l.length, 0) + 1 + 4;
  const buf = new Uint8Array(len);
  buf[0] = 0x42;
  buf[1] = 0x21;
  buf[2] = 0x01; // RD=1
  buf[5] = 0x01; // QDCOUNT=1
  let o = 12;
  for (const label of labels) {
    const bytes = new TextEncoder().encode(label);
    buf[o++] = bytes.length;
    buf.set(bytes, o);
    o += bytes.length;
  }
  buf[o++] = 0x00;
  buf[o++] = 0x00;
  buf[o++] = 0x01; // Type A
  buf[o++] = 0x00;
  buf[o++] = 0x01; // Class IN
  return buf;
}

function parseDnsWireResponse(ab: Uint8Array): { rcode: number; ips: string[] } {
  if (ab.length < 12) return { rcode: -1, ips: [] };
  const view = new DataView(ab.buffer, ab.byteOffset, ab.byteLength);
  const rcode = ab[3] & 0x0f;
  const qd = view.getUint16(4);
  const an = view.getUint16(6);
  let o = 12;

  const skipName = () => {
    while (o < ab.length) {
      const len = ab[o++];
      if (len === 0) break;
      if ((len & 0xc0) === 0xc0) {
        o++;
        break;
      }
      o += len;
    }
  };

  for (let i = 0; i < qd && o < ab.length; i++) {
    skipName();
    o += 4;
  }

  const ips: string[] = [];
  for (let i = 0; i < an && o + 10 <= ab.length; i++) {
    skipName();
    if (o + 10 > ab.length) break;
    const type = view.getUint16(o);
    const rdlen = view.getUint16(o + 8);
    o += 10;
    if (type === 1 && rdlen === 4 && o + 4 <= ab.length) {
      ips.push(`${ab[o]}.${ab[o + 1]}.${ab[o + 2]}.${ab[o + 3]}`);
    }
    o += rdlen;
  }

  return { rcode, ips };
}

async function queryDohWire(url: string, domain: string): Promise<{ rcode: number; ips: string[] } | null> {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/dns-message',
        Accept: 'application/dns-message',
      },
      body: buildDnsWireQuery(domain),
      signal: AbortSignal.timeout(4500),
    });
    if (!res.ok) return null;
    const ab = new Uint8Array(await res.arrayBuffer());
    return parseDnsWireResponse(ab);
  } catch {
    return null;
  }
}

async function checkDohSecurityEngine(params: {
  id: string;
  name: string;
  endpoint: string;
  referenceUrl: string;
  hostname: string;
  baselineResolves: boolean;
  blockIps?: Set<string>;
  nxdomainMeansBlocked?: boolean;
}): Promise<BlacklistEngineResult> {
  const start = Date.now();
  const parsed = await queryDohWire(params.endpoint, params.hostname);
  const durationMs = Date.now() - start;

  if (!parsed) {
    return {
      id: params.id,
      name: params.name,
      category: 'DNS Threat Intel',
      status: 'unavailable',
      detail: 'Resolver did not respond within timeout.',
      referenceUrl: params.referenceUrl,
      durationMs,
    };
  }

  const sinkholeIps = params.blockIps ?? new Set(['0.0.0.0', '127.0.0.1']);
  const hitSinkhole = parsed.ips.some((ip) => sinkholeIps.has(ip));
  const blockedByNxdomain = Boolean(params.nxdomainMeansBlocked && params.baselineResolves && parsed.rcode === 3);

  if (hitSinkhole || blockedByNxdomain) {
    return {
      id: params.id,
      name: params.name,
      category: 'DNS Threat Intel',
      status: 'blacklisted',
      detail: hitSinkhole
        ? `Blocked by ${params.name} security filter (sinkholed to ${parsed.ips.join(', ')}).`
        : `Blocked by ${params.name} threat intelligence (NXDOMAIN while domain exists in global DNS).`,
      referenceUrl: params.referenceUrl,
      durationMs,
    };
  }

  return {
    id: params.id,
    name: params.name,
    category: 'DNS Threat Intel',
    status: 'clean',
    detail: 'No malware or phishing block active.',
    referenceUrl: params.referenceUrl,
    durationMs,
  };
}

async function checkGoogleSafeBrowsing(
  url: string,
  apiKey?: string,
): Promise<BlacklistEngineResult> {
  if (!apiKey) {
    return {
      id: 'google-safe-browsing',
      name: 'Google Safe Browsing',
      category: 'Reputation API',
      status: 'unconfigured',
      detail: 'Optional GOOGLE_SAFE_BROWSING_API_KEY secret not set.',
      referenceUrl: 'https://transparencyreport.google.com/safe-browsing/search',
    };
  }

  const start = Date.now();
  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'succuri-sitecheck', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
        signal: AbortSignal.timeout(4500),
      },
    );
    const durationMs = Date.now() - start;
    if (!res.ok) {
      return {
        id: 'google-safe-browsing',
        name: 'Google Safe Browsing',
        category: 'Reputation API',
        status: 'unavailable',
        detail: `API returned HTTP ${res.status}.`,
        durationMs,
      };
    }
    const json = (await res.json()) as { matches?: Array<{ threatType?: string }> };
    if (json.matches && json.matches.length > 0) {
      const types = Array.from(new Set(json.matches.map((m) => m.threatType || 'THREAT'))).join(', ');
      return {
        id: 'google-safe-browsing',
        name: 'Google Safe Browsing',
        category: 'Reputation API',
        status: 'blacklisted',
        detail: `Flagged by Google Safe Browsing: ${types}.`,
        referenceUrl: 'https://transparencyreport.google.com/safe-browsing/search',
        durationMs,
      };
    }
    return {
      id: 'google-safe-browsing',
      name: 'Google Safe Browsing',
      category: 'Reputation API',
      status: 'clean',
      detail: 'No unsafe web content matches found.',
      referenceUrl: 'https://transparencyreport.google.com/safe-browsing/search',
      durationMs,
    };
  } catch {
    return {
      id: 'google-safe-browsing',
      name: 'Google Safe Browsing',
      category: 'Reputation API',
      status: 'unavailable',
      detail: 'Request timed out or failed.',
    };
  }
}

async function checkUrlhaus(hostname: string, authKey?: string): Promise<BlacklistEngineResult> {
  if (!authKey) {
    return {
      id: 'abusech-urlhaus',
      name: 'abuse.ch URLhaus',
      category: 'Reputation API',
      status: 'unconfigured',
      detail: 'Optional ABUSECH_AUTH_KEY secret not set.',
      referenceUrl: 'https://urlhaus.abuse.ch/',
    };
  }

  const start = Date.now();
  try {
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/host/', {
      method: 'POST',
      headers: {
        'Auth-Key': authKey,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ host: hostname }).toString(),
      signal: AbortSignal.timeout(4500),
    });
    const durationMs = Date.now() - start;
    if (!res.ok) {
      return {
        id: 'abusech-urlhaus',
        name: 'abuse.ch URLhaus',
        category: 'Reputation API',
        status: 'unavailable',
        detail: `API returned HTTP ${res.status}.`,
        durationMs,
      };
    }
    const json = (await res.json()) as { query_status?: string; url_count?: number };
    if (json.query_status === 'ok' && (json.url_count ?? 0) > 0) {
      return {
        id: 'abusech-urlhaus',
        name: 'abuse.ch URLhaus',
        category: 'Reputation API',
        status: 'blacklisted',
        detail: `${json.url_count} malware distribution URL(s) logged on URLhaus.`,
        referenceUrl: `https://urlhaus.abuse.ch/host/${encodeURIComponent(hostname)}/`,
        durationMs,
      };
    }
    return {
      id: 'abusech-urlhaus',
      name: 'abuse.ch URLhaus',
      category: 'Reputation API',
      status: 'clean',
      detail: 'Host is not listed in URLhaus malware distribution database.',
      referenceUrl: 'https://urlhaus.abuse.ch/',
      durationMs,
    };
  } catch {
    return {
      id: 'abusech-urlhaus',
      name: 'abuse.ch URLhaus',
      category: 'Reputation API',
      status: 'unavailable',
      detail: 'Request timed out or failed.',
    };
  }
}

export async function runBlacklistChecks(params: {
  db: D1Database;
  hostname: string;
  rootDomain: string;
  normalizedUrl: string;
  resolvedIp: string | null;
  baselineResolves: boolean;
  isIpTarget: boolean;
  domainAgeDays: number | null;
  secrets: OptionalThreatSecrets;
}): Promise<SiteCheckReport['blacklists']> {
  // Warm D1 threat feeds lazily if empty or >6h stale (best-effort)
  await ensureThreatFeedsWarm(params.db).catch(() => {});

  const [d1Matches, cfSec, quad9, cleanBrowsing, adGuard, gsb, urlhaus] = await Promise.all([
    lookupD1ThreatFeeds(params.db, {
      hostname: params.hostname,
      rootDomain: params.rootDomain,
      normalizedUrl: params.normalizedUrl,
      resolvedIp: params.resolvedIp,
    }),
    params.isIpTarget
      ? Promise.resolve<BlacklistEngineResult>({
          id: 'cloudflare-security',
          name: 'Cloudflare Malware & Phishing (1.1.1.2)',
          category: 'DNS Threat Intel',
          status: 'clean',
          detail: 'Skipped domain DoH filter for raw IP target.',
          referenceUrl: 'https://one.one.one.one/family/',
        })
      : checkDohSecurityEngine({
          id: 'cloudflare-security',
          name: 'Cloudflare Malware & Phishing (1.1.1.2)',
          endpoint: 'https://security.cloudflare-dns.com/dns-query',
          referenceUrl: 'https://one.one.one.one/family/',
          hostname: params.hostname,
          baselineResolves: params.baselineResolves,
          blockIps: new Set(['0.0.0.0']),
          nxdomainMeansBlocked: false,
        }),
    params.isIpTarget
      ? Promise.resolve<BlacklistEngineResult>({
          id: 'quad9-threat-intel',
          name: 'Quad9 Threat Intelligence (9.9.9.9)',
          category: 'DNS Threat Intel',
          status: 'clean',
          detail: 'Skipped domain DoH filter for raw IP target.',
          referenceUrl: 'https://www.quad9.net/',
        })
      : checkDohSecurityEngine({
          id: 'quad9-threat-intel',
          name: 'Quad9 Threat Intelligence (9.9.9.9)',
          endpoint: 'https://dns.quad9.net/dns-query',
          referenceUrl: 'https://www.quad9.net/',
          hostname: params.hostname,
          baselineResolves: params.baselineResolves,
          nxdomainMeansBlocked: true,
        }),
    params.isIpTarget
      ? Promise.resolve<BlacklistEngineResult>({
          id: 'cleanbrowsing-security',
          name: 'CleanBrowsing Security Filter',
          category: 'DNS Threat Intel',
          status: 'clean',
          detail: 'Skipped domain DoH filter for raw IP target.',
          referenceUrl: 'https://cleanbrowsing.org/',
        })
      : checkDohSecurityEngine({
          id: 'cleanbrowsing-security',
          name: 'CleanBrowsing Security Filter',
          endpoint: 'https://doh.cleanbrowsing.org/doh/security-filter/',
          referenceUrl: 'https://cleanbrowsing.org/',
          hostname: params.hostname,
          baselineResolves: params.baselineResolves,
          nxdomainMeansBlocked: true,
        }),
    params.isIpTarget
      ? Promise.resolve<BlacklistEngineResult>({
          id: 'adguard-threat-intel',
          name: 'AdGuard Threat Intelligence',
          category: 'DNS Threat Intel',
          status: 'clean',
          detail: 'Skipped domain DoH filter for raw IP target.',
          referenceUrl: 'https://adguard-dns.io/',
        })
      : checkDohSecurityEngine({
          id: 'adguard-threat-intel',
          name: 'AdGuard Threat Intelligence',
          endpoint: 'https://dns.adguard-dns.com/dns-query',
          referenceUrl: 'https://adguard-dns.io/',
          hostname: params.hostname,
          baselineResolves: params.baselineResolves,
          blockIps: new Set(['0.0.0.0', '94.140.14.33', '94.140.14.35']),
          nxdomainMeansBlocked: false,
        }),
    checkGoogleSafeBrowsing(params.normalizedUrl, params.secrets.GOOGLE_SAFE_BROWSING_API_KEY),
    checkUrlhaus(params.hostname, params.secrets.ABUSECH_AUTH_KEY),
  ]);

  const openphishReady = d1Matches.feedHealth.openphish?.ok ?? false;
  const feodoReady = d1Matches.feedHealth.feodo_ip?.ok ?? false;
  const spamhausReady = d1Matches.feedHealth.spamhaus_drop?.ok ?? false;

  const openphishEngine: BlacklistEngineResult = {
    id: 'openphish-feed',
    name: 'OpenPhish Active Phishing Feed',
    category: 'Phishing Feed',
    status: !openphishReady ? 'unavailable' : d1Matches.openphish ? 'blacklisted' : 'clean',
    detail: !openphishReady
      ? 'OpenPhish feed cache is awaiting sync.'
      : d1Matches.openphish
        ? `Active phishing indicator matched (${d1Matches.openphish.indicator}).`
        : 'Not present in active OpenPhish verified phishing feed.',
    referenceUrl: 'https://openphish.com/',
  };

  const feodoEngine: BlacklistEngineResult = {
    id: 'feodo-tracker-c2',
    name: 'abuse.ch Feodo Botnet C2 IP List',
    category: 'Botnet & IP Intel',
    status: !params.resolvedIp
      ? 'clean'
      : !feodoReady
        ? 'unavailable'
        : d1Matches.feodoIp
          ? 'blacklisted'
          : 'clean',
    detail: !params.resolvedIp
      ? 'No IPv4 address resolved to check.'
      : !feodoReady
        ? 'Feodo Tracker feed cache is awaiting sync.'
        : d1Matches.feodoIp
          ? `Server IP ${params.resolvedIp} is listed as an active Feodo botnet C2 server.`
          : `Server IP ${params.resolvedIp} is not on the Feodo C2 IP blocklist.`,
    referenceUrl: 'https://feodotracker.abuse.ch/',
  };

  const spamhausEngine: BlacklistEngineResult = {
    id: 'spamhaus-drop',
    name: 'Spamhaus DROP Netblock List',
    category: 'Botnet & IP Intel',
    status: !params.resolvedIp
      ? 'clean'
      : !spamhausReady
        ? 'unavailable'
        : d1Matches.spamhausDrop
          ? 'blacklisted'
          : 'clean',
    detail: !params.resolvedIp
      ? 'No IPv4 address resolved to check.'
      : !spamhausReady
        ? 'Spamhaus DROP feed cache is awaiting sync.'
        : d1Matches.spamhausDrop
          ? `Server IP ${params.resolvedIp} falls inside Spamhaus DROP netblock ${d1Matches.spamhausDrop.indicator}.`
          : `Server IP ${params.resolvedIp} is not inside any Spamhaus DROP hijacked netblock.`,
    referenceUrl: 'https://www.spamhaus.org/drop/',
  };

  const engines: BlacklistEngineResult[] = [
    cfSec,
    quad9,
    cleanBrowsing,
    adGuard,
    openphishEngine,
    feodoEngine,
    spamhausEngine,
    gsb,
    urlhaus,
  ];

  // Add newly-registered domain advisory if < 21 days old
  if (params.domainAgeDays !== null && params.domainAgeDays < 21) {
    engines.push({
      id: 'rdap-domain-age',
      name: 'Domain Age & Newly-Registered Heuristic',
      category: 'Reputation API',
      status: 'warning',
      detail: `Domain was registered only ${params.domainAgeDays} day(s) ago; newly registered domains carry elevated phishing risk.`,
    });
  }

  const checkedCount = engines.filter(
    (e) => e.status !== 'unconfigured' && e.status !== 'unavailable',
  ).length;
  const hitCount = engines.filter((e) => e.status === 'blacklisted').length;
  const warningCount = engines.filter((e) => e.status === 'warning').length;

  const status: SiteCheckReport['blacklists']['status'] =
    hitCount > 0 ? 'blacklisted' : warningCount > 0 ? 'warning' : 'clean';

  return {
    status,
    checkedCount,
    hitCount,
    engines,
  };
}

export async function checkThirdPartyDomains(
  db: D1Database,
  entries: Array<{ domain: string; role: 'script' | 'iframe' | 'both' }>,
): Promise<SiteCheckReport['deepScan'] extends infer _ ? Array<{
  domain: string;
  role: 'script' | 'iframe' | 'both';
  status: 'clean' | 'blacklisted' | 'unavailable';
  detail: string;
}> : never> {
  const limited = entries.slice(0, 8);
  return Promise.all(
    limited.map(async ({ domain, role }) => {
      const cleanDomain = domain.toLowerCase();
      const [d1Match, cfResult] = await Promise.all([
        db
          .prepare(
            `SELECT indicator, threat_type FROM threat_feeds
             WHERE source = 'openphish' AND indicator = ? LIMIT 1`,
          )
          .bind(cleanDomain)
          .first<{ indicator: string; threat_type: string }>(),
        queryDohWire('https://security.cloudflare-dns.com/dns-query', cleanDomain),
      ]);

      if (d1Match) {
        return {
          domain: cleanDomain,
          role,
          status: 'blacklisted' as const,
          detail: `Listed on OpenPhish threat feed (${d1Match.threat_type}).`,
        };
      }
      if (!cfResult) {
        return {
          domain: cleanDomain,
          role,
          status: 'unavailable' as const,
          detail: 'Security DNS filter timed out.',
        };
      }
      if (cfResult.ips.includes('0.0.0.0')) {
        return {
          domain: cleanDomain,
          role,
          status: 'blacklisted' as const,
          detail: 'Blocked by Cloudflare Malware & Phishing DNS (1.1.1.2).',
        };
      }
      return {
        domain: cleanDomain,
        role,
        status: 'clean' as const,
        detail: 'Clean on Cloudflare 1.1.1.2 & OpenPhish feed.',
      };
    }),
  );
}
