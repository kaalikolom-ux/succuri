# SiteCheck — Website Malware & Security Threat Scanner

A remote website security scanner modeled after Sucuri SiteCheck, built with **Cloudflare Workers**, **Cloudflare D1 (SQLite)**, **Hono**, **React**, **Vite**, and **Tailwind CSS**.

## Capabilities

- **Malware & Injection Scanner**: Scans target HTML and external JavaScript files for obfuscated packers (`eval`, `atob`, `String.fromCharCode`, `document.write(unescape)`), Magecart checkout skimmers, cryptojackers, webshell output artifacts, hidden external iframes, SEO spam blocks, credential phishing forms, and Googlebot cloaking divergence.
- **Multi-Engine Blacklist Checks**: Queries real-time DNS threat-intelligence resolvers (Cloudflare `1.1.1.2`, Quad9, CleanBrowsing Security Filter, AdGuard Threat Intelligence) alongside D1-cached OpenPhish phishing URLs, Feodo Tracker botnet C2 IPs, and Spamhaus DROP CIDR netblocks (plus optional Google Safe Browsing / abuse.ch URLhaus secrets).
- **SSL/TLS Certificate Inspection**: Performs a direct TLS handshake over `cloudflare:sockets` with an X.509 ASN.1 DER parser (and CertSpotter Certificate Transparency fallback) to verify validity dates, SAN hostname matching, HTTP-to-HTTPS redirects, and mixed content.
- **WAF, Security Headers & Hardening**: Fingerprints Cloudflare, Sucuri CloudProxy, Imperva, Akamai, AWS WAF, Fastly, and Wordfence; scores HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`); and probes for exposed `.git/HEAD`, `.env`, config backups, directory listings, and WordPress XML-RPC/user enumeration.
- **CMS, DNS & RDAP Intelligence**: Detects WordPress (with live core version comparison, plugins, and themes), Joomla, Drupal, Magento, Shopify, jQuery CVEs, DNSSEC, SPF/DMARC compliance, and authoritative RDAP domain age/registrar records.

## Local Development

```bash
npm install
npx wrangler d1 migrations apply succuri --local
npm run dev
```

## Testing & Verification

```bash
npm run check
npm test
```

## Production Deployment

1. Apply remote D1 migrations:
   ```bash
   npm run db:migrate:remote
   ```
2. (Optional) Configure additional threat-intel API keys as Wrangler secrets:
   ```bash
   npx wrangler secret put GOOGLE_SAFE_BROWSING_API_KEY
   npx wrangler secret put ABUSECH_AUTH_KEY
   ```
3. Build and deploy to Cloudflare Workers (`succuri.notabeneinc.workers.dev` / `sitecheck.quraan.bd`):
   ```bash
   npm run deploy
   ```

### Cloudflare Workers Builds (GitHub CI)
- **Build command:** `npm run build`
- **Deploy command:** `npx wrangler deploy`
- (`wrangler.jsonc` also defines `build.command` and `assets.directory` so `npx wrangler deploy` succeeds even if the Build command is left empty.)
