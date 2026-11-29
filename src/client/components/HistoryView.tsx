import { useEffect, useState } from 'react';
import {
  Search,
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  Flame,
  ExternalLink,
  Loader2,
} from 'lucide-react';
import type { RiskLevel, ScanListItem } from '../../shared/types';
import { fetchPublicScans } from '../lib/api';

interface HistoryViewProps {
  compact?: boolean;
  onSelectScan: (id: string) => void;
  refreshTrigger?: number;
}

const RISK_PILL: Record<RiskLevel, { cls: string; label: string; icon: React.ReactNode }> = {
  low: {
    cls: 'bg-emerald-100 text-emerald-800 border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800',
    label: 'Clean',
    icon: <ShieldCheck className="h-3.5 w-3.5" />,
  },
  medium: {
    cls: 'bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-950/70 dark:text-amber-300 dark:border-amber-800',
    label: 'Medium',
    icon: <AlertTriangle className="h-3.5 w-3.5" />,
  },
  high: {
    cls: 'bg-orange-100 text-orange-800 border-orange-200 dark:bg-orange-950/70 dark:text-orange-300 dark:border-orange-800',
    label: 'High',
    icon: <ShieldAlert className="h-3.5 w-3.5" />,
  },
  critical: {
    cls: 'bg-rose-100 text-rose-800 border-rose-200 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800',
    label: 'Critical',
    icon: <Flame className="h-3.5 w-3.5" />,
  },
};

export function HistoryView({ compact = false, onSelectScan, refreshTrigger = 0 }: HistoryViewProps) {
  const [items, setItems] = useState<ScanListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [risk, setRisk] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetchPublicScans({
      limit: compact ? 8 : 30,
      q: compact ? '' : query,
      risk: compact ? '' : risk,
    })
      .then((res) => {
        if (!cancelled) {
          setItems(res.items);
          setTotal(res.total);
        }
      })
      .catch(() => {
        if (!cancelled) setItems([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [compact, query, risk, refreshTrigger]);

  return (
    <section className={compact ? 'mx-auto max-w-6xl px-4 py-10 sm:px-6' : 'mx-auto max-w-6xl px-4 py-8 sm:px-6'}>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">
            {compact ? 'Recent Public Site Checks' : `Public Scan Directory (${total.toLocaleString()})`}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Click any scan row to open the full shareable security inspection report.
          </p>
        </div>

        {!compact && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by domain..."
                className="rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 focus:border-emerald-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-500"
              />
            </div>

            <select
              value={risk}
              onChange={(e) => setRisk(e.target.value)}
              aria-label="Filter by risk level"
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700 focus:border-emerald-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <option value="">All Risk Levels</option>
              <option value="low">Clean / Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
        )}
      </div>

      <div className="mt-4 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-12 text-xs text-slate-500 dark:text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin text-emerald-600 dark:text-emerald-400" />
            Loading scan records from Cloudflare D1...
          </div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
            No public scans match your filter yet. Run a website scan above to create the first report.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-[11px] uppercase tracking-wider text-slate-500 dark:bg-slate-800/70 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-semibold">Website</th>
                  <th className="px-4 py-3 font-semibold">Status</th>
                  <th className="px-4 py-3 font-semibold">Grade</th>
                  <th className="px-4 py-3 font-semibold">Malware / Blacklist</th>
                  <th className="px-4 py-3 font-semibold">WAF / CMS</th>
                  <th className="px-4 py-3 font-semibold">Scanned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {items.map((item) => {
                  const pill = RISK_PILL[item.riskLevel];
                  return (
                    <tr
                      key={item.id}
                      onClick={() => onSelectScan(item.id)}
                      className="cursor-pointer transition hover:bg-slate-50 dark:hover:bg-slate-800/50"
                    >
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
                          <span>{item.hostname}</span>
                          <ExternalLink className="h-3 w-3 text-slate-400" />
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                          {item.resolvedIp ?? 'IP unresolved'}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${pill.cls}`}
                        >
                          {pill.icon}
                          {pill.label}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-bold tabular-nums text-slate-900 dark:text-slate-100">
                        {item.grade}{' '}
                        <span className="font-normal text-slate-400 dark:text-slate-500">({item.score})</span>
                      </td>
                      <td className="px-4 py-3 tabular-nums text-slate-700 dark:text-slate-300">
                        <span className={item.malwareCount > 0 ? 'font-bold text-rose-700 dark:text-rose-400' : ''}>
                          {item.malwareCount} malware
                        </span>
                        <span className="mx-1 text-slate-300 dark:text-slate-600">•</span>
                        <span className={item.blacklistHits > 0 ? 'font-bold text-rose-700 dark:text-rose-400' : ''}>
                          {item.blacklistHits} blacklist
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-300">
                        {item.wafDetected || 'No WAF'}
                        {item.cmsName ? ` • ${item.cmsName}` : ''}
                      </td>
                      <td className="px-4 py-3 text-slate-500 dark:text-slate-400">
                        {new Date(item.createdAt).toLocaleString()}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
