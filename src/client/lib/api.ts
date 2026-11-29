import type { PlatformStats, ScanListItem, SiteCheckReport } from '../../shared/types';

export async function runSiteScanRequest(params: {
  url: string;
  force?: boolean;
  isPublic?: boolean;
}): Promise<SiteCheckReport> {
  const res = await fetch('/api/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  const data = (await res.json().catch(() => ({}))) as SiteCheckReport & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Scan failed with status ${res.status}`);
  }
  return data;
}

export async function runDeepScanStageRequest(id: string): Promise<SiteCheckReport> {
  const res = await fetch(`/api/scan/${encodeURIComponent(id)}/deep`, {
    method: 'POST',
  });
  const data = (await res.json().catch(() => ({}))) as SiteCheckReport & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Deep crawl failed with status ${res.status}`);
  }
  return data;
}

export async function fetchScanById(id: string): Promise<SiteCheckReport> {
  const res = await fetch(`/api/scans/${encodeURIComponent(id)}`);
  const data = (await res.json().catch(() => ({}))) as SiteCheckReport & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || 'Scan report not found.');
  }
  return data;
}

export async function fetchPublicScans(options: {
  limit?: number;
  offset?: number;
  q?: string;
  risk?: string;
} = {}): Promise<{ items: ScanListItem[]; total: number }> {
  const qs = new URLSearchParams();
  if (options.limit) qs.set('limit', String(options.limit));
  if (options.offset) qs.set('offset', String(options.offset));
  if (options.q) qs.set('q', options.q);
  if (options.risk) qs.set('risk', options.risk);
  const res = await fetch(`/api/scans?${qs.toString()}`);
  if (!res.ok) {
    throw new Error('Failed to load recent scans.');
  }
  return (await res.json()) as { items: ScanListItem[]; total: number };
}

export async function fetchPlatformStats(): Promise<PlatformStats> {
  const res = await fetch('/api/stats');
  if (!res.ok) {
    throw new Error('Failed to load platform statistics.');
  }
  return (await res.json()) as PlatformStats;
}
