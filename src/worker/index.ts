import { Hono } from 'hono';
import { z } from 'zod';
import {
  getPlatformStats,
  getScanById,
  listPublicScans,
  syncThreatFeeds,
} from './db/repository';
import type { OptionalThreatSecrets } from './lib/blacklists';
import { runDeepScanStage } from './scanner/deepScan';
import { runSiteScan } from './scanner/runScan';

const scanRequestSchema = z.object({
  url: z.string().trim().min(1, 'Please provide a URL or domain to scan.').max(2048),
  force: z.boolean().optional().default(false),
  isPublic: z.boolean().optional().default(true),
});

const app = new Hono<{ Bindings: Env }>();

function extractOptionalSecrets(env: Env): OptionalThreatSecrets {
  const bag = env as Env & Partial<OptionalThreatSecrets>;
  return {
    GOOGLE_SAFE_BROWSING_API_KEY: bag.GOOGLE_SAFE_BROWSING_API_KEY,
    VIRUSTOTAL_API_KEY: bag.VIRUSTOTAL_API_KEY,
    ABUSECH_AUTH_KEY: bag.ABUSECH_AUTH_KEY,
  };
}

app.use('/api/*', async (c, next) => {
  const start = Date.now();
  await next();
  console.log(
    JSON.stringify({
      message: 'api request completed',
      method: c.req.method,
      path: c.req.path,
      status: c.res.status,
      durationMs: Date.now() - start,
    }),
  );
});

app.get('/api/health', async (c) => {
  try {
    await c.env.DB.prepare('SELECT 1').first();
    return c.json({ ok: true, service: 'succuri-sitecheck', timestamp: new Date().toISOString() });
  } catch (err) {
    console.error(
      JSON.stringify({
        message: 'health check failed',
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return c.json({ ok: false, error: 'Database unavailable' }, 500);
  }
});

app.post('/api/scan', async (c) => {
  try {
    const rawBody = await c.req.json().catch(() => null);
    const parsed = scanRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        {
          error: parsed.error.issues[0]?.message ?? 'Invalid scan request payload.',
        },
        400,
      );
    }

    const report = await runSiteScan({
      db: c.env.DB,
      rawTarget: parsed.data.url,
      forceRescan: parsed.data.force,
      isPublic: parsed.data.isPublic,
      secrets: extractOptionalSecrets(c.env),
    });

    return c.json(report, 200);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Scan failed unexpectedly.';
    const isClientError =
      /invalid|please enter|not permitted|private|loopback|only http|only standard|too long/i.test(
        message,
      );
    console.error(
      JSON.stringify({
        message: 'site scan failed',
        error: message,
        isClientError,
      }),
    );
    return c.json({ error: message }, isClientError ? 400 : 500);
  }
});

app.post('/api/scan/:id/deep', async (c) => {
  const id = c.req.param('id').trim();
  if (!id || id.length > 64) {
    return c.json({ error: 'Invalid scan ID' }, 400);
  }
  try {
    const updated = await runDeepScanStage(c.env.DB, id);
    if (!updated) {
      return c.json({ error: 'Scan report not found' }, 404);
    }
    return c.json(updated, 200);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Deep scan stage failed.';
    console.error(JSON.stringify({ message: 'deep scan failed', scanId: id, error: message }));
    return c.json({ error: message }, 500);
  }
});

app.get('/api/scans', async (c) => {
  const limit = Number.parseInt(c.req.query('limit') ?? '20', 10) || 20;
  const offset = Number.parseInt(c.req.query('offset') ?? '0', 10) || 0;
  const q = c.req.query('q') ?? '';
  const risk = c.req.query('risk') ?? '';

  const data = await listPublicScans(c.env.DB, { limit, offset, q, risk });
  return c.json(data);
});

app.get('/api/scans/:id', async (c) => {
  const id = c.req.param('id').trim();
  if (!id || id.length > 64) {
    return c.json({ error: 'Invalid scan ID' }, 400);
  }

  const report = await getScanById(c.env.DB, id);
  if (!report) {
    return c.json({ error: 'Scan report not found' }, 404);
  }
  return c.json(report);
});

app.get('/api/stats', async (c) => {
  const stats = await getPlatformStats(c.env.DB);
  return c.json(stats);
});

app.post('/api/feeds/sync', async (c) => {
  const latest = await c.env.DB.prepare(
    'SELECT MAX(last_synced_at) AS latest FROM feed_sync_state WHERE status = ?',
  )
    .bind('ok')
    .first<{ latest: string | null }>();

  if (latest?.latest) {
    const ageMs = Date.now() - Date.parse(latest.latest);
    if (!Number.isNaN(ageMs) && ageMs < 10 * 60_000) {
      return c.json({ skipped: true, reason: 'Threat feeds were synced within the last 10 minutes.', lastSyncedAt: latest.latest });
    }
  }

  const result = await syncThreatFeeds(c.env.DB);
  return c.json(result);
});

app.all('/api/*', (c) => c.json({ error: 'Not found' }, 404));

app.all('*', (c) => {
  return c.env.ASSETS.fetch(c.req.raw);
});

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      syncThreatFeeds(env.DB)
        .then((res) => {
          console.log(JSON.stringify({ message: 'scheduled threat feed sync complete', ...res }));
        })
        .catch((err) => {
          console.error(
            JSON.stringify({
              message: 'scheduled threat feed sync failed',
              error: err instanceof Error ? err.message : String(err),
            }),
          );
        }),
    );
  },
} satisfies ExportedHandler<Env>;
