import type {
  CmsDetection,
  DetectedTechnology,
  HardeningCheckResult,
  HeaderCheckResult,
  InfoLeakResult,
  SiteCheckReport,
} from '../../shared/types';
import { readBodyLimited } from './url';

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

export function detectWafAndCdn(
  headers: Headers,
  nsRecords: string[],
  html: string,
): SiteCheckReport['waf'] {
  const h = (name: string) => headers.get(name)?.toLowerCase() ?? '';
  const setCookie = (headers.get('set-cookie') ?? '').toLowerCase();
  const server = h('server');
  const nsJoined = nsRecords.join(',').toLowerCase();
  const evidence: string[] = [];

  let provider: string | null = null;
  let cdnDetected: string | null = null;
  let confidence: SiteCheckReport['waf']['confidence'] = 'none';

  // Sucuri CloudProxy
  if (h('x-sucuri-id') || h('x-sucuri-cache') || server.includes('sucuri') || setCookie.includes('sucuri_cloudproxy')) {
    provider = 'Sucuri Website Firewall (CloudProxy)';
    cdnDetected = 'Sucuri CDN';
    confidence = 'high';
    if (h('x-sucuri-id')) evidence.push(`X-Sucuri-ID: ${headers.get('x-sucuri-id')}`);
    if (h('x-sucuri-cache')) evidence.push(`X-Sucuri-Cache: ${headers.get('x-sucuri-cache')}`);
    if (server.includes('sucuri')) evidence.push(`Server: ${headers.get('server')}`);
  } else if (h('cf-ray') || server.includes('cloudflare') || setCookie.includes('__cf_bm') || setCookie.includes('cf_clearance')) {
    provider = 'Cloudflare WAF / Edge Shield';
    cdnDetected = 'Cloudflare CDN';
    confidence = 'high';
    if (h('cf-ray')) evidence.push(`CF-Ray: ${headers.get('cf-ray')}`);
    if (server.includes('cloudflare')) evidence.push(`Server: ${headers.get('server')}`);
  } else if (h('x-iinfo') || h('x-cdn').includes('imperva') || h('x-cdn').includes('incapsula') || setCookie.includes('incap_ses') || setCookie.includes('visid_incap')) {
    provider = 'Imperva / Incapsula WAF';
    cdnDetected = 'Imperva CDN';
    confidence = 'high';
    if (h('x-iinfo')) evidence.push(`X-Iinfo: ${headers.get('x-iinfo')}`);
    if (h('x-cdn')) evidence.push(`X-CDN: ${headers.get('x-cdn')}`);
  } else if (h('x-akamai-transformed') || h('akamai-grn') || server.includes('akamaighost') || setCookie.includes('ak_bmsc')) {
    provider = 'Akamai Kona Site Defender / Edge';
    cdnDetected = 'Akamai CDN';
    confidence = 'high';
    if (h('akamai-grn')) evidence.push(`Akamai-GRN: ${headers.get('akamai-grn')}`);
    if (server.includes('akamai')) evidence.push(`Server: ${headers.get('server')}`);
  } else if (h('x-amz-cf-id') || h('x-amzn-waf-action') || server.includes('cloudfront')) {
    provider = h('x-amzn-waf-action') ? 'AWS WAF + CloudFront' : 'Amazon CloudFront Edge';
    cdnDetected = 'AWS CloudFront';
    confidence = h('x-amzn-waf-action') ? 'high' : 'medium';
    if (h('x-amz-cf-id')) evidence.push(`X-Amz-Cf-Id: ${headers.get('x-amz-cf-id')}`);
  } else if (h('x-sigsci-requestid') || h('x-fastly-request-id') || h('fastly-restarts')) {
    provider = h('x-sigsci-requestid') ? 'Fastly Next-Gen WAF (Signal Sciences)' : 'Fastly Edge CDN';
    cdnDetected = 'Fastly';
    confidence = h('x-sigsci-requestid') ? 'high' : 'medium';
    if (h('x-fastly-request-id')) evidence.push(`X-Fastly-Request-ID: ${headers.get('x-fastly-request-id')}`);
  } else if (server.includes('ddos-guard') || setCookie.includes('__ddg1')) {
    provider = 'DDoS-Guard WAF';
    cdnDetected = 'DDoS-Guard';
    confidence = 'high';
    evidence.push(`Server: ${headers.get('server') || 'DDoS-Guard'}`);
  } else if (server.includes('bunnycdn') || h('cdn-pullzone')) {
    provider = 'Bunny Shield / BunnyCDN';
    cdnDetected = 'BunnyCDN';
    confidence = 'medium';
    if (h('cdn-pullzone')) evidence.push(`CDN-PullZone: ${headers.get('cdn-pullzone')}`);
  } else if (/wordfence/i.test(html) || h('x-wordfence')) {
    provider = 'Wordfence Endpoint Firewall';
    confidence = 'medium';
    evidence.push('Wordfence signature detected in response');
  } else if (nsJoined.includes('.ns.cloudflare.com')) {
    provider = 'Cloudflare DNS / Edge';
    cdnDetected = 'Cloudflare';
    confidence = 'medium';
    evidence.push('Authoritative nameservers hosted on Cloudflare');
  }

  // Non-WAF CDN detection if no provider set
  if (!cdnDetected) {
    if (h('x-vercel-id') || server === 'vercel') cdnDetected = 'Vercel Edge Network';
    else if (h('x-nf-request-id') || server === 'netlify') cdnDetected = 'Netlify Edge';
    else if (h('x-github-request-id') || server === 'github.com') cdnDetected = 'GitHub Pages CDN';
  }

  return {
    detected: provider !== null,
    provider,
    confidence,
    evidence,
    cdnDetected,
  };
}

export function auditSecurityHeaders(headers: Headers, isHttps: boolean): SiteCheckReport['headers'] {
  const raw: Array<{ name: string; value: string }> = [];
  headers.forEach((value, name) => {
    raw.push({ name, value });
  });

  const checks: HeaderCheckResult[] = [];
  let score = 0;
  const maxScore = 100;

  // 1. Strict-Transport-Security (20 pts)
  const hsts = headers.get('strict-transport-security');
  if (hsts) {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : 0;
    if (maxAge >= 31536000) {
      score += 20;
      checks.push({
        header: 'Strict-Transport-Security',
        status: 'pass',
        value: hsts,
        weight: 20,
        recommendation: 'HSTS is properly configured with >= 1 year max-age.',
      });
    } else {
      score += 10;
      checks.push({
        header: 'Strict-Transport-Security',
        status: 'warn',
        value: hsts,
        weight: 20,
        recommendation: 'Increase HSTS max-age to at least 31536000 (1 year) and add includeSubDomains.',
      });
    }
  } else {
    checks.push({
      header: 'Strict-Transport-Security',
      status: isHttps ? 'fail' : 'warn',
      value: null,
      weight: 20,
      recommendation: 'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to enforce HTTPS.',
    });
  }

  // 2. Content-Security-Policy (25 pts)
  const csp = headers.get('content-security-policy');
  if (csp) {
    const weak = /'unsafe-inline'|'unsafe-eval'|\bhttp:/i.test(csp);
    if (weak) {
      score += 15;
      checks.push({
        header: 'Content-Security-Policy',
        status: 'warn',
        value: csp,
        weight: 25,
        recommendation: 'CSP is active but allows unsafe-inline/unsafe-eval; tighten with nonces or hashes.',
      });
    } else {
      score += 25;
      checks.push({
        header: 'Content-Security-Policy',
        status: 'pass',
        value: csp,
        weight: 25,
        recommendation: 'Strong Content-Security-Policy is enforced to mitigate XSS and script injection.',
      });
    }
  } else {
    checks.push({
      header: 'Content-Security-Policy',
      status: 'fail',
      value: null,
      weight: 25,
      recommendation: "Define a Content-Security-Policy restricting script-src and object-src to trusted origins.",
    });
  }

  // 3. X-Frame-Options or frame-ancestors (15 pts)
  const xfo = headers.get('x-frame-options');
  const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  if (xfo || hasFrameAncestors) {
    score += 15;
    checks.push({
      header: 'X-Frame-Options',
      status: 'pass',
      value: xfo ?? 'Covered by CSP frame-ancestors',
      weight: 15,
      recommendation: 'Clickjacking protection is enabled.',
    });
  } else {
    checks.push({
      header: 'X-Frame-Options',
      status: 'fail',
      value: null,
      weight: 15,
      recommendation: 'Add `X-Frame-Options: SAMEORIGIN` or CSP `frame-ancestors \'self\'` to stop clickjacking.',
    });
  }

  // 4. X-Content-Type-Options (15 pts)
  const xcto = headers.get('x-content-type-options');
  if (xcto && xcto.toLowerCase().includes('nosniff')) {
    score += 15;
    checks.push({
      header: 'X-Content-Type-Options',
      status: 'pass',
      value: xcto,
      weight: 15,
      recommendation: 'MIME-sniffing protection (`nosniff`) is active.',
    });
  } else {
    checks.push({
      header: 'X-Content-Type-Options',
      status: 'fail',
      value: xcto,
      weight: 15,
      recommendation: 'Set `X-Content-Type-Options: nosniff` to prevent MIME type confusion attacks.',
    });
  }

  // 5. Referrer-Policy (10 pts)
  const refPol = headers.get('referrer-policy');
  if (refPol) {
    score += 10;
    checks.push({
      header: 'Referrer-Policy',
      status: 'pass',
      value: refPol,
      weight: 10,
      recommendation: 'Referrer leakage protection is configured.',
    });
  } else {
    checks.push({
      header: 'Referrer-Policy',
      status: 'warn',
      value: null,
      weight: 10,
      recommendation: 'Set `Referrer-Policy: strict-origin-when-cross-origin` to limit URL path leakage.',
    });
  }

  // 6. Permissions-Policy (10 pts)
  const permPol = headers.get('permissions-policy') || headers.get('feature-policy');
  if (permPol) {
    score += 10;
    checks.push({
      header: 'Permissions-Policy',
      status: 'pass',
      value: permPol,
      weight: 10,
      recommendation: 'Browser feature restrictions are declared via Permissions-Policy.',
    });
  } else {
    checks.push({
      header: 'Permissions-Policy',
      status: 'warn',
      value: null,
      weight: 10,
      recommendation: 'Add `Permissions-Policy: camera=(), microphone=(), geolocation=()` to restrict unused APIs.',
    });
  }

  // 7. Cross-Origin-Opener-Policy (5 pts)
  const coop = headers.get('cross-origin-opener-policy');
  if (coop) {
    score += 5;
    checks.push({
      header: 'Cross-Origin-Opener-Policy',
      status: 'pass',
      value: coop,
      weight: 5,
      recommendation: 'Cross-origin window isolation is configured.',
    });
  } else {
    checks.push({
      header: 'Cross-Origin-Opener-Policy',
      status: 'warn',
      value: null,
      weight: 5,
      recommendation: 'Consider setting `Cross-Origin-Opener-Policy: same-origin` for process isolation.',
    });
  }

  // Information Leakage checks
  const infoLeaks: InfoLeakResult[] = [];
  const xPowered = headers.get('x-powered-by');
  if (xPowered) {
    infoLeaks.push({
      header: 'X-Powered-By',
      value: xPowered,
      recommendation: 'Remove X-Powered-By header so attackers cannot immediately fingerprint runtime versions.',
    });
  }
  const server = headers.get('server');
  if (server && /\d+\.\d+/.test(server)) {
    infoLeaks.push({
      header: 'Server',
      value: server,
      recommendation: 'Suppress exact web server version numbers in the Server response header.',
    });
  }
  const xAspNet = headers.get('x-aspnet-version') || headers.get('x-aspnetmvc-version');
  if (xAspNet) {
    infoLeaks.push({
      header: 'X-AspNet-Version',
      value: xAspNet,
      recommendation: 'Disable X-AspNet-Version headers in web.config.',
    });
  }

  // Cookie security flags
  const cookieIssues: string[] = [];
  const rawSetCookie = headers.get('set-cookie');
  if (rawSetCookie) {
    if (isHttps && !/\bsecure\b/i.test(rawSetCookie)) {
      cookieIssues.push('Response sets a cookie without the `Secure` attribute.');
    }
    if (!/\bhttponly\b/i.test(rawSetCookie) && /session|token|auth|sid|phpsessid/i.test(rawSetCookie)) {
      cookieIssues.push('Session-like cookie appears missing the `HttpOnly` flag.');
    }
    if (!/\bsamesite=/i.test(rawSetCookie)) {
      cookieIssues.push('Cookie is missing an explicit `SameSite` attribute (CSRF hardening).');
    }
  }

  return {
    score: Math.min(score, maxScore),
    maxScore,
    raw: raw.slice(0, 40),
    checks,
    infoLeaks,
    cookieIssues,
  };
}

async function probePath(
  origin: string,
  path: string,
  maxBytes = 16_384,
): Promise<{ status: number; contentType: string; body: string } | null> {
  try {
    const res = await fetch(`${origin}${path}`, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; SiteCheckScanner/1.0; +https://sitecheck.quraan.bd)',
      },
      redirect: 'manual',
      signal: AbortSignal.timeout(3500),
    });
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    if (res.status >= 300) {
      return { status: res.status, contentType, body: '' };
    }
    const { text } = await readBodyLimited(res, maxBytes);
    return { status: res.status, contentType, body: text };
  } catch {
    return null;
  }
}

export async function runHardeningProbes(
  finalUrl: string,
  isWordPress: boolean,
): Promise<SiteCheckReport['hardening']> {
  const origin = new URL(finalUrl).origin;
  const probeList = [
    '/.git/HEAD',
    '/.env',
    '/wp-config.php.bak',
    '/robots.txt',
    '/.well-known/security.txt',
    isWordPress ? '/xmlrpc.php' : '/wp-content/uploads/',
    isWordPress ? '/wp-json/wp/v2/users' : '/uploads/',
  ];

  const results = await Promise.all(probeList.map((p) => probePath(origin, p)));
  const byPath = new Map(probeList.map((p, idx) => [p, results[idx]]));
  const checks: HardeningCheckResult[] = [];
  let score = 100;

  // 1. Exposed .git/HEAD
  const gitRes = byPath.get('/.git/HEAD');
  const gitExposed = Boolean(
    gitRes &&
      gitRes.status === 200 &&
      !gitRes.contentType.includes('text/html') &&
      (/^(ref:\s*refs\/|[0-9a-f]{40}\b)/i.test(gitRes.body.trim())),
  );
  if (gitExposed) score -= 35;
  checks.push({
    id: 'exposed-git',
    title: 'Exposed Git Repository (.git/HEAD)',
    path: '/.git/HEAD',
    status: gitExposed ? 'fail' : 'pass',
    detail: gitExposed
      ? 'CRITICAL: /.git/HEAD is publicly readable, allowing source code and commit history theft.'
      : 'Not exposed (properly blocked or absent).',
    recommendation: 'Block public web access to all /.git* paths at your web server or WAF.',
  });

  // 2. Exposed .env
  const envRes = byPath.get('/.env');
  const envExposed = Boolean(
    envRes &&
      envRes.status === 200 &&
      !envRes.contentType.includes('text/html') &&
      /^(?:[A-Z][A-Z0-9_]{2,}=[^\r\n]+)/m.test(envRes.body) &&
      /(?:DB_|APP_KEY|SECRET|PASSWORD|API_KEY|AWS_|DATABASE_URL)/i.test(envRes.body),
  );
  if (envExposed) score -= 40;
  checks.push({
    id: 'exposed-env',
    title: 'Exposed Environment File (.env)',
    path: '/.env',
    status: envExposed ? 'fail' : 'pass',
    detail: envExposed
      ? 'CRITICAL: /.env file is publicly accessible and appears to contain configuration secrets.'
      : 'Not exposed.',
    recommendation: 'Delete or deny HTTP access to /.env files immediately and rotate any exposed credentials.',
  });

  // 3. Exposed wp-config.php.bak
  const wpBak = byPath.get('/wp-config.php.bak');
  const wpBakExposed = Boolean(
    wpBak &&
      wpBak.status === 200 &&
      /(?:<\?php|DB_NAME|DB_PASSWORD|WP_DEBUG)/i.test(wpBak.body),
  );
  if (wpBakExposed) score -= 35;
  checks.push({
    id: 'exposed-backup-config',
    title: 'Backup Config Exposure (wp-config.php.bak)',
    path: '/wp-config.php.bak',
    status: wpBakExposed ? 'fail' : 'pass',
    detail: wpBakExposed
      ? 'CRITICAL: Backup PHP configuration file is downloadable in plaintext.'
      : 'No exposed backup configuration detected.',
    recommendation: 'Remove backup files (.bak, .swp, ~) from web root.',
  });

  // 4. Directory Listing check
  const dirPath = isWordPress ? '/wp-content/uploads/' : '/uploads/';
  const dirRes = byPath.get(dirPath);
  const dirListing = Boolean(
    dirRes && dirRes.status === 200 && /<title>\s*Index of\s+/i.test(dirRes.body),
  );
  if (dirListing) score -= 15;
  checks.push({
    id: 'directory-listing',
    title: `Open Directory Listing (${dirPath})`,
    path: dirPath,
    status: dirListing ? 'warn' : 'pass',
    detail: dirListing
      ? `Directory index listing is enabled at ${dirPath}, exposing uploaded files.`
      : 'No open directory listing detected.',
    recommendation: 'Disable directory indexing (`Options -Indexes` in Apache or `autoindex off;` in Nginx).',
  });

  // 5. WordPress specific checks
  if (isWordPress) {
    const xmlrpc = byPath.get('/xmlrpc.php');
    const xmlrpcOpen = Boolean(
      xmlrpc &&
        (xmlrpc.status === 405 ||
          (xmlrpc.status === 200 && /XML-RPC server accepts POST/i.test(xmlrpc.body))),
    );
    if (xmlrpcOpen) score -= 10;
    checks.push({
      id: 'wp-xmlrpc',
      title: 'WordPress XML-RPC Endpoint',
      path: '/xmlrpc.php',
      status: xmlrpcOpen ? 'warn' : 'pass',
      detail: xmlrpcOpen
        ? 'xmlrpc.php is enabled and reachable (common vector for credential brute-force and pingback amplification).'
        : 'xmlrpc.php is disabled or blocked.',
      recommendation: 'Disable or rate-limit /xmlrpc.php via WAF or security plugin unless Jetpack/mobile publishing requires it.',
    });

    const wpUsers = byPath.get('/wp-json/wp/v2/users');
    let usersEnumerated = false;
    if (wpUsers && wpUsers.status === 200 && wpUsers.contentType.includes('json')) {
      try {
        const parsed = JSON.parse(wpUsers.body);
        if (Array.isArray(parsed) && parsed.length > 0 && typeof parsed[0]?.slug === 'string') {
          usersEnumerated = true;
        }
      } catch {
        // ignore
      }
    }
    if (usersEnumerated) score -= 10;
    checks.push({
      id: 'wp-user-enum',
      title: 'WordPress REST API User Enumeration',
      path: '/wp-json/wp/v2/users',
      status: usersEnumerated ? 'warn' : 'pass',
      detail: usersEnumerated
        ? 'REST API publicly lists WordPress author usernames/slugs.'
        : 'User list endpoint is protected or restricted.',
      recommendation: 'Restrict unauthenticated access to /wp-json/wp/v2/users to prevent username harvesting.',
    });
  }

  // 6. security.txt presence (informational hardening best practice)
  const secTxt = byPath.get('/.well-known/security.txt');
  const hasSecTxt = Boolean(
    secTxt &&
      secTxt.status === 200 &&
      !secTxt.contentType.includes('text/html') &&
      /contact\s*:/i.test(secTxt.body),
  );
  checks.push({
    id: 'security-txt',
    title: 'Vulnerability Disclosure Policy (security.txt)',
    path: '/.well-known/security.txt',
    status: hasSecTxt ? 'pass' : 'warn',
    detail: hasSecTxt
      ? 'Valid security.txt found (RFC 9116 vulnerability contact published).'
      : 'No /.well-known/security.txt found.',
    recommendation: 'Publish a /.well-known/security.txt so security researchers can report vulnerabilities cleanly.',
  });

  return {
    score: Math.max(0, score),
    checks,
  };
}

export async function runExtendedHardeningProbes(
  finalUrl: string,
  existingChecks: HardeningCheckResult[],
): Promise<{ checks: HardeningCheckResult[]; score: number; probesCount: number }> {
  const origin = new URL(finalUrl).origin;
  const extendedPaths = [
    '/.git/config',
    '/.env.production',
    '/phpinfo.php',
    '/wp-content/debug.log',
    '/storage/logs/laravel.log',
    '/backup.zip',
    '/db.sql',
    '/.htaccess',
    '/server-status',
    '/swagger.json',
  ];

  const responses = await Promise.all(
    extendedPaths.map(async (p) => {
      // Use HEAD for archive/sql binaries so we never buffer large dumps
      if (p.endsWith('.zip') || p.endsWith('.sql')) {
        try {
          const r = await fetch(`${origin}${p}`, {
            method: 'HEAD',
            headers: {
              'User-Agent': 'Mozilla/5.0 (compatible; SiteCheckScanner/1.0; +https://sitecheck.quraan.bd)',
            },
            redirect: 'manual',
            signal: AbortSignal.timeout(3500),
          });
          await r.body?.cancel();
          return {
            status: r.status,
            contentType: (r.headers.get('content-type') ?? '').toLowerCase(),
            body: '',
          };
        } catch {
          return null;
        }
      }
      return probePath(origin, p, 12_288);
    }),
  );

  const byPath = new Map(extendedPaths.map((p, idx) => [p, responses[idx]]));
  const added: HardeningCheckResult[] = [];

  const gitConfig = byPath.get('/.git/config');
  const gitConfigExposed = Boolean(
    gitConfig &&
      gitConfig.status === 200 &&
      !gitConfig.contentType.includes('text/html') &&
      /\[core\]|\[remote\s+"origin"\]/i.test(gitConfig.body),
  );
  added.push({
    id: 'exposed-git-config',
    title: 'Git Config Exposure (.git/config)',
    path: '/.git/config',
    status: gitConfigExposed ? 'fail' : 'pass',
    detail: gitConfigExposed
      ? 'CRITICAL: /.git/config is readable and leaks repository remote URLs and settings.'
      : 'Blocked or absent.',
    recommendation: 'Deny all HTTP access to /.git/ paths at the web server or WAF.',
  });

  const envProd = byPath.get('/.env.production');
  const envProdExposed = Boolean(
    envProd &&
      envProd.status === 200 &&
      !envProd.contentType.includes('text/html') &&
      /^(?:[A-Z][A-Z0-9_]{2,}=[^\r\n]+)/m.test(envProd.body) &&
      /(?:DB_|APP_KEY|SECRET|PASSWORD|API_KEY|AWS_|TOKEN)/i.test(envProd.body),
  );
  added.push({
    id: 'exposed-env-production',
    title: 'Production Env File (.env.production)',
    path: '/.env.production',
    status: envProdExposed ? 'fail' : 'pass',
    detail: envProdExposed
      ? 'CRITICAL: /.env.production is publicly downloadable and contains secrets.'
      : 'Not exposed.',
    recommendation: 'Remove /.env* files from web root and block dotfiles in server config.',
  });

  const phpInfo = byPath.get('/phpinfo.php');
  const phpInfoExposed = Boolean(
    phpInfo &&
      phpInfo.status === 200 &&
      /(?:phpinfo\(\)|PHP Version\s+[0-9.]+|Configure Command)/i.test(phpInfo.body),
  );
  added.push({
    id: 'exposed-phpinfo',
    title: 'PHP Info Diagnostics (phpinfo.php)',
    path: '/phpinfo.php',
    status: phpInfoExposed ? 'warn' : 'pass',
    detail: phpInfoExposed
      ? 'phpinfo.php is accessible, exposing PHP modules, paths, and environment variables.'
      : 'Not exposed.',
    recommendation: 'Delete phpinfo.php / info.php diagnostic scripts from production servers.',
  });

  const wpDebug = byPath.get('/wp-content/debug.log');
  const wpDebugExposed = Boolean(
    wpDebug &&
      wpDebug.status === 200 &&
      !wpDebug.contentType.includes('text/html') &&
      /\[[0-9]{2}-[A-Za-z]{3}-[0-9]{4}\s+[0-9:]{8}\s+UTC\]\s+PHP\s+(?:Notice|Warning|Fatal|Deprecated)/i.test(
        wpDebug.body,
      ),
  );
  added.push({
    id: 'exposed-wp-debug-log',
    title: 'WordPress Debug Log (/wp-content/debug.log)',
    path: '/wp-content/debug.log',
    status: wpDebugExposed ? 'fail' : 'pass',
    detail: wpDebugExposed
      ? 'WordPress debug.log is publicly readable, leaking stack traces and server paths.'
      : 'Not exposed.',
    recommendation: 'Disable WP_DEBUG_DISPLAY / protect debug.log via server rules and remove existing logs.',
  });

  const laravelLog = byPath.get('/storage/logs/laravel.log');
  const laravelLogExposed = Boolean(
    laravelLog &&
      laravelLog.status === 200 &&
      !laravelLog.contentType.includes('text/html') &&
      /\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\]\s+[a-z]+\.(?:ERROR|WARNING|INFO):/i.test(
        laravelLog.body,
      ),
  );
  added.push({
    id: 'exposed-laravel-log',
    title: 'Laravel Application Log (/storage/logs/laravel.log)',
    path: '/storage/logs/laravel.log',
    status: laravelLogExposed ? 'fail' : 'pass',
    detail: laravelLogExposed
      ? 'Application log file is exposed outside public/ root.'
      : 'Not exposed.',
    recommendation: 'Point document root strictly to /public and deny access to /storage/logs.',
  });

  const backupZip = byPath.get('/backup.zip');
  const backupExposed = Boolean(
    backupZip &&
      backupZip.status === 200 &&
      (backupZip.contentType.includes('application/zip') ||
        backupZip.contentType.includes('application/x-zip') ||
        backupZip.contentType.includes('application/octet-stream')),
  );
  added.push({
    id: 'exposed-backup-archive',
    title: 'Site Backup Archive (/backup.zip)',
    path: '/backup.zip',
    status: backupExposed ? 'fail' : 'pass',
    detail: backupExposed
      ? 'CRITICAL: Downloadable backup.zip archive found in web root.'
      : 'No public backup.zip archive detected.',
    recommendation: 'Never store site backups inside public web directories.',
  });

  const dbSql = byPath.get('/db.sql');
  const dbSqlExposed = Boolean(
    dbSql &&
      dbSql.status === 200 &&
      !dbSql.contentType.includes('text/html') &&
      (dbSql.contentType.includes('sql') ||
        dbSql.contentType.includes('text/plain') ||
        dbSql.contentType.includes('octet-stream')),
  );
  added.push({
    id: 'exposed-db-sql',
    title: 'Database Dump Exposure (/db.sql)',
    path: '/db.sql',
    status: dbSqlExposed ? 'fail' : 'pass',
    detail: dbSqlExposed
      ? 'CRITICAL: SQL database dump appears publicly accessible at /db.sql.'
      : 'No public /db.sql dump detected.',
    recommendation: 'Remove all SQL dump files from web-accessible directories immediately.',
  });

  const htaccess = byPath.get('/.htaccess');
  const htaccessExposed = Boolean(
    htaccess &&
      htaccess.status === 200 &&
      !htaccess.contentType.includes('text/html') &&
      /(?:RewriteEngine|RewriteRule|AuthUserFile|Deny from)/i.test(htaccess.body),
  );
  added.push({
    id: 'exposed-htaccess',
    title: 'Apache Rules File (.htaccess)',
    path: '/.htaccess',
    status: htaccessExposed ? 'warn' : 'pass',
    detail: htaccessExposed
      ? '/.htaccess rules file is readable over HTTP.'
      : 'Blocked or absent.',
    recommendation: 'Ensure web server denies HTTP requests for .ht* files.',
  });

  const serverStatus = byPath.get('/server-status');
  const serverStatusExposed = Boolean(
    serverStatus &&
      serverStatus.status === 200 &&
      /(?:Apache Server Status for|Total accesses:|CPULoad)/i.test(serverStatus.body),
  );
  added.push({
    id: 'exposed-server-status',
    title: 'Apache Server-Status Endpoint',
    path: '/server-status',
    status: serverStatusExposed ? 'warn' : 'pass',
    detail: serverStatusExposed
      ? '/server-status diagnostics page is publicly visible, exposing live visitor URLs and IPs.'
      : 'Not exposed.',
    recommendation: 'Restrict mod_status /server-status to localhost or internal monitoring IPs.',
  });

  const swagger = byPath.get('/swagger.json');
  const swaggerExposed = Boolean(
    swagger &&
      swagger.status === 200 &&
      swagger.contentType.includes('json') &&
      /(?:"openapi"\s*:|"swagger"\s*:)/i.test(swagger.body),
  );
  added.push({
    id: 'exposed-swagger-spec',
    title: 'Public OpenAPI / Swagger Schema (/swagger.json)',
    path: '/swagger.json',
    status: swaggerExposed ? 'warn' : 'pass',
    detail: swaggerExposed
      ? 'Public API schema (/swagger.json) is accessible; confirm endpoints require authentication.'
      : 'Not exposed.',
    recommendation: 'Disable public Swagger/OpenAPI schemas in production if internal APIs are not intended to be public.',
  });

  const merged = [...existingChecks];
  for (const item of added) {
    if (!merged.some((m) => m.id === item.id)) {
      merged.push(item);
    }
  }

  let score = 100;
  for (const chk of merged) {
    if (chk.status === 'fail') score -= 35;
    else if (chk.status === 'warn') score -= 8;
  }

  return {
    checks: merged,
    score: Math.max(0, score),
    probesCount: extendedPaths.length,
  };
}

let cachedLatestWpVersion: { version: string; fetchedAt: number } | null = null;

async function getLatestWordPressVersion(): Promise<string> {
  if (cachedLatestWpVersion && Date.now() - cachedLatestWpVersion.fetchedAt < 12 * 3600_000) {
    return cachedLatestWpVersion.version;
  }
  try {
    const res = await fetch('https://api.wordpress.org/core/version-check/1.7/', {
      signal: AbortSignal.timeout(3000),
    });
    if (res.ok) {
      const data = (await res.json()) as { offers?: Array<{ version?: string; current?: string }> };
      const latest = data.offers?.[0]?.current || data.offers?.[0]?.version;
      if (latest) {
        cachedLatestWpVersion = { version: latest, fetchedAt: Date.now() };
        return latest;
      }
    }
  } catch {
    // fallback
  }
  return '6.8';
}

export async function detectSoftwareAndCms(
  html: string,
  headers: Headers,
): Promise<SiteCheckReport['software']> {
  const technologies: DetectedTechnology[] = [];
  let cms: CmsDetection | null = null;

  const wpPluginsMap = new Map<string, string | null>();
  const wpThemesMap = new Map<string, string | null>();

  // Extract WordPress plugins & themes
  const wpPluginRegex = /\/wp-content\/plugins\/([a-z0-9_-]+)\/([^"'\s>]*)/gi;
  let m: RegExpExecArray | null;
  while ((m = wpPluginRegex.exec(html)) !== null) {
    const slug = m[1];
    const ver = m[2]?.match(/[?&]ver=([0-9.]+)/i)?.[1] ?? null;
    if (!wpPluginsMap.has(slug) || (ver && !wpPluginsMap.get(slug))) {
      wpPluginsMap.set(slug, ver);
    }
  }

  const wpThemeRegex = /\/wp-content\/themes\/([a-z0-9_-]+)\/([^"'\s>]*)/gi;
  while ((m = wpThemeRegex.exec(html)) !== null) {
    const slug = m[1];
    const ver = m[2]?.match(/[?&]ver=([0-9.]+)/i)?.[1] ?? null;
    if (!wpThemesMap.has(slug) || (ver && !wpThemesMap.get(slug))) {
      wpThemesMap.set(slug, ver);
    }
  }

  const generatorMatch = html.match(/<meta[^>]+name=['"]generator['"][^>]+content=['"]([^'"]+)['"]/i);
  const generator = generatorMatch?.[1] ?? headers.get('x-generator') ?? '';

  // WordPress detection
  const isWordPress =
    /wordpress/i.test(generator) ||
    html.includes('/wp-content/') ||
    html.includes('/wp-includes/') ||
    headers.get('link')?.includes('https://api.w.org/') === true;

  if (isWordPress) {
    const verMatch =
      generator.match(/WordPress\s+([0-9]+(?:\.[0-9]+)+)/i) ??
      html.match(/wp-(?:embed|emoji-release)\.min\.js\?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
    const detectedVer = verMatch?.[1] ?? null;
    const latestWp = await getLatestWordPressVersion();
    const outdated = Boolean(detectedVer && compareSemver(detectedVer, latestWp) < 0);

    cms = {
      name: 'WordPress',
      version: detectedVer,
      latestVersion: latestWp,
      outdated,
      confidence: 'high',
      evidence: generator
        ? `Meta generator: ${generator}`
        : 'WordPress core asset paths (/wp-content/, /wp-includes/) detected',
    };
    technologies.push({
      name: 'WordPress',
      category: 'CMS',
      version: detectedVer,
      outdated,
      advisory: outdated ? `WordPress ${detectedVer} is behind latest ${latestWp}; update core promptly.` : undefined,
      evidence: cms.evidence,
    });
  } else if (/joomla/i.test(generator) || html.includes('/media/jui/') || html.includes('/components/com_')) {
    const ver = generator.match(/Joomla!\s*([0-9.]+)/i)?.[1] ?? null;
    const outdated = Boolean(ver && compareSemver(ver, '5.0') < 0);
    cms = {
      name: 'Joomla',
      version: ver,
      latestVersion: '5.x',
      outdated,
      confidence: 'high',
      evidence: generator || 'Joomla asset paths detected',
    };
    technologies.push({
      name: 'Joomla',
      category: 'CMS',
      version: ver,
      outdated,
      advisory: outdated ? 'Legacy Joomla release detected; verify security patches.' : undefined,
      evidence: cms.evidence,
    });
  } else if (/drupal/i.test(generator) || html.includes('/sites/default/files/') || headers.get('x-drupal-cache')) {
    const ver = generator.match(/Drupal\s+([0-9.]+)/i)?.[1] ?? null;
    const outdated = Boolean(ver && compareSemver(ver, '10.0') < 0);
    cms = {
      name: 'Drupal',
      version: ver,
      latestVersion: '11.x',
      outdated,
      confidence: 'high',
      evidence: generator || 'Drupal header/asset markers detected',
    };
    technologies.push({
      name: 'Drupal',
      category: 'CMS',
      version: ver,
      outdated,
      evidence: cms.evidence,
    });
  } else if (html.includes('cdn.shopify.com') || headers.get('x-shopid')) {
    cms = {
      name: 'Shopify',
      version: null,
      latestVersion: null,
      outdated: false,
      confidence: 'high',
      evidence: 'Shopify storefront CDN / headers detected',
    };
    technologies.push({ name: 'Shopify', category: 'E-Commerce', version: null, outdated: false, evidence: cms.evidence });
  } else if (html.includes('Mage.Cookies') || html.includes('/static/version') || headers.get('x-magento-vary')) {
    cms = {
      name: 'Magento / Adobe Commerce',
      version: null,
      latestVersion: null,
      outdated: false,
      confidence: 'medium',
      evidence: 'Magento storefront signatures detected',
    };
    technologies.push({
      name: 'Magento',
      category: 'E-Commerce',
      version: null,
      outdated: false,
      evidence: cms.evidence,
    });
  }

  // Server & Runtime detection
  const server = headers.get('server');
  if (server) {
    const nginxVer = server.match(/nginx\/([0-9.]+)/i)?.[1] ?? null;
    const apacheVer = server.match(/Apache\/([0-9.]+)/i)?.[1] ?? null;
    if (nginxVer || /nginx/i.test(server)) {
      const outdated = Boolean(nginxVer && compareSemver(nginxVer, '1.24.0') < 0);
      technologies.push({
        name: 'Nginx',
        category: 'Web Server',
        version: nginxVer,
        outdated,
        advisory: outdated ? 'Older Nginx branch detected; verify CVE patches.' : undefined,
        evidence: `Server: ${server}`,
      });
    } else if (apacheVer || /apache/i.test(server)) {
      const outdated = Boolean(apacheVer && compareSemver(apacheVer, '2.4.58') < 0);
      technologies.push({
        name: 'Apache HTTP Server',
        category: 'Web Server',
        version: apacheVer,
        outdated,
        advisory: outdated ? 'Outdated Apache 2.4 point release exposed in Server header.' : undefined,
        evidence: `Server: ${server}`,
      });
    }
  }

  const poweredBy = headers.get('x-powered-by');
  if (poweredBy) {
    const phpVer = poweredBy.match(/PHP\/([0-9.]+)/i)?.[1] ?? null;
    if (phpVer || /php/i.test(poweredBy)) {
      const outdated = Boolean(phpVer && compareSemver(phpVer, '8.2.0') < 0);
      technologies.push({
        name: 'PHP',
        category: 'Backend Runtime',
        version: phpVer,
        outdated,
        advisory: outdated ? `PHP ${phpVer} is end-of-life or approaching EOL; upgrade to PHP 8.2+.` : undefined,
        evidence: `X-Powered-By: ${poweredBy}`,
      });
    }
  }

  // Frontend libraries (jQuery XSS CVE check)
  const jqMatch = html.match(/jquery(?:[.-]([0-9]+\.[0-9]+\.[0-9]+))?(?:\.min)?\.js(?:\?ver=([0-9]+\.[0-9]+\.[0-9]+))?/i);
  if (jqMatch) {
    const jqVer = jqMatch[1] || jqMatch[2] || null;
    const outdated = Boolean(jqVer && compareSemver(jqVer, '3.5.0') < 0);
    technologies.push({
      name: 'jQuery',
      category: 'JavaScript Library',
      version: jqVer,
      outdated,
      advisory: outdated
        ? `jQuery ${jqVer} has known DOM-XSS vulnerabilities (CVE-2020-11022 / CVE-2020-11023); upgrade to 3.7+.`
        : undefined,
      evidence: jqMatch[0],
    });
  }

  if (html.includes('__NEXT_DATA__') || html.includes('/_next/static/')) {
    technologies.push({
      name: 'Next.js',
      category: 'Frontend Framework',
      version: null,
      outdated: false,
      evidence: 'Next.js runtime assets detected',
    });
  }
  if (html.includes('__NUXT__') || html.includes('/_nuxt/')) {
    technologies.push({
      name: 'Nuxt',
      category: 'Frontend Framework',
      version: null,
      outdated: false,
      evidence: 'Nuxt runtime assets detected',
    });
  }

  return {
    cms,
    technologies,
    wpPlugins: Array.from(wpPluginsMap.entries())
      .slice(0, 20)
      .map(([slug, version]) => ({ slug, version })),
    wpThemes: Array.from(wpThemesMap.entries())
      .slice(0, 10)
      .map(([slug, version]) => ({ slug, version })),
  };
}
