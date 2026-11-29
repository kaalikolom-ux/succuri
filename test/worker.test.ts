import { env, exports } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import type { SiteCheckReport } from '../src/shared/types';
import { saveScanReport } from '../src/worker/db/repository';

describe('Worker API & D1 Integration', () => {
  it('returns healthy status from /api/health with D1 connected', async () => {
    const res = await exports.default.fetch('http://localhost/api/health');
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; service: string };
    expect(body.ok).toBe(true);
    expect(body.service).toBe('succuri-sitecheck');
  });

  it('rejects private/loopback URLs on POST /api/scan with 400', async () => {
    const res = await exports.default.fetch('http://localhost/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1/secret' }),
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error.toLowerCase()).toContain('private');
  });

  it('persists and retrieves scan reports & stats in D1', async () => {
    const sampleReport: SiteCheckReport = {
      id: 'test-scan-01',
      targetUrl: 'example.com',
      normalizedUrl: 'https://example.com/',
      finalUrl: 'https://example.com/',
      hostname: 'example.com',
      rootDomain: 'example.com',
      resolvedIp: '93.184.216.34',
      resolvedIpv6: null,
      ipInfo: { ip: '93.184.216.34', org: 'Edgecast' },
      scannedAt: new Date().toISOString(),
      scanDurationMs: 420,
      cached: false,
      isPublic: true,
      summary: {
        riskLevel: 'low',
        statusTitle: 'No Malware Found',
        statusSubtitle: 'Clean',
        grade: 'A',
        score: 92,
        malwareCount: 0,
        blacklistHits: 0,
        warningCount: 1,
        hardeningIssues: 0,
        outdatedSoftwareCount: 0,
        wafProtected: true,
        sslValid: true,
      },
      http: {
        reachable: true,
        fetchError: null,
        statusCode: 200,
        statusText: 'OK',
        responseTimeMs: 120,
        redirectsHttps: true,
        redirectChain: [],
        htmlBytes: 1256,
        title: 'Example Domain',
        metaDescription: null,
        externalScripts: [],
        scannedScriptsCount: 0,
        iframes: [],
        externalLinksCount: 1,
        cloakingCheck: { checked: true, diverged: false, summary: 'Consistent' },
      },
      malware: { status: 'clean', findings: [] },
      blacklists: { status: 'clean', checkedCount: 7, hitCount: 0, engines: [] },
      ssl: {
        enabled: true,
        valid: true,
        hostnameMatches: true,
        selfSigned: false,
        protocol: 'TLS 1.3',
        subject: 'example.com',
        issuer: 'DigiCert',
        validFrom: null,
        validTo: null,
        daysRemaining: 90,
        sans: ['example.com'],
        serialNumber: null,
        source: 'tls_socket',
        mixedContentUrls: [],
        issues: [],
      },
      waf: {
        detected: true,
        provider: 'Cloudflare WAF / Edge Shield',
        confidence: 'high',
        evidence: ['CF-Ray: demo'],
        cdnDetected: 'Cloudflare CDN',
      },
      headers: {
        score: 90,
        maxScore: 100,
        raw: [],
        checks: [],
        infoLeaks: [],
        cookieIssues: [],
      },
      hardening: { score: 100, checks: [] },
      software: { cms: null, technologies: [], wpPlugins: [], wpThemes: [] },
      dns: {
        dnssec: true,
        a: ['93.184.216.34'],
        aaaa: [],
        ns: ['a.iana-servers.net'],
        mx: [],
        txt: [],
        caa: [],
        spf: { present: false, record: null, valid: false },
        dmarc: { present: false, record: null, policy: null, valid: false },
        rdap: null,
      },
      recommendations: [],
    };

    await saveScanReport(env.DB, sampleReport);

    const getRes = await exports.default.fetch('http://localhost/api/scans/test-scan-01');
    expect(getRes.status).toBe(200);
    const fetched = (await getRes.json()) as SiteCheckReport;
    expect(fetched.hostname).toBe('example.com');
    expect(fetched.summary.grade).toBe('A');

    const listRes = await exports.default.fetch('http://localhost/api/scans?q=example');
    expect(listRes.status).toBe(200);
    const listData = (await listRes.json()) as { items: Array<{ id: string }>; total: number };
    expect(listData.total).toBeGreaterThanOrEqual(1);
    expect(listData.items.some((i) => i.id === 'test-scan-01')).toBe(true);

    const statsRes = await exports.default.fetch('http://localhost/api/stats');
    expect(statsRes.status).toBe(200);
    const stats = (await statsRes.json()) as { totalScans: number; cleanSites: number };
    expect(stats.totalScans).toBeGreaterThanOrEqual(1);
    expect(stats.cleanSites).toBeGreaterThanOrEqual(1);

    const missingDeep = await exports.default.fetch('http://localhost/api/scan/unknown-id-999/deep', {
      method: 'POST',
    });
    expect(missingDeep.status).toBe(404);
  });
});
