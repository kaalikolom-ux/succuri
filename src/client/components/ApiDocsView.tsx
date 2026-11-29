import { Terminal, Shield, CheckCircle2 } from 'lucide-react';

export function ApiDocsView() {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://sitecheck.quraan.bd';

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 sm:px-6 space-y-8">
      <div>
        <div className="inline-flex items-center gap-2 rounded-full bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-800 border border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800">
          <Terminal className="h-3.5 w-3.5" />
          REST API &amp; Detection Architecture
        </div>
        <h1 className="mt-3 text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl">
          SiteCheck Security Scanner API
        </h1>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          Automate website malware, blacklist, SSL, WAF, and security header audits directly from CI/CD
          pipelines, monitoring scripts, or admin dashboards.
        </p>
      </div>

      <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-bold text-slate-900 dark:text-white">1. Trigger a Website Security Scan</h2>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
            POST {origin}/api/scan
          </code>
        </p>
        <pre className="overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-emerald-300 border border-slate-800">
{`curl -X POST "${origin}/api/scan" \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://example.com", "force": false, "isPublic": true}'`}
        </pre>

        <h2 className="pt-2 text-base font-bold text-slate-900 dark:text-white">2. Retrieve Saved Report by ID</h2>
        <pre className="overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-sky-300 border border-slate-800">
{`curl "${origin}/api/scans/<scan_id>"`}
        </pre>

        <h2 className="pt-2 text-base font-bold text-slate-900 dark:text-white">3. List Public Recent Scans</h2>
        <pre className="overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-amber-300 border border-slate-800">
{`curl "${origin}/api/scans?limit=20&risk=critical"`}
        </pre>
      </div>

      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2 text-base font-bold text-slate-900 dark:text-white">
          <Shield className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />
          What SiteCheck Evaluates
        </div>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 text-xs text-slate-700 dark:text-slate-300">
          {[
            'Obfuscated JavaScript packers, eval(atob), String.fromCharCode droppers, and document.write injections',
            'Magecart credit-card skimmers, cryptojacking miners, webshell artifacts, and hidden external iframes',
            'Googlebot User-Agent cloaking & conditional SEO spam/pharma injection checks',
            'Multi-engine DoH threat intelligence (Cloudflare 1.1.1.2, Quad9, CleanBrowsing, AdGuard) + OpenPhish, Feodo C2 & Spamhaus DROP',
            'Direct X.509 TLS certificate handshake parsing, expiration countdown, SAN verification & mixed content',
            'WAF fingerprinting (Cloudflare, Sucuri, Akamai, Imperva, AWS WAF, Fastly) + Security Headers + .git/.env/WordPress hardening probes',
          ].map((item) => (
            <div
              key={item}
              className="flex items-start gap-2 rounded-lg border border-slate-100 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-800/60"
            >
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>{item}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
