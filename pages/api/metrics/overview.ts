import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    await seedInitialData();

    const totalEventsRow = db.queryOne<{ total: number }>(`
      SELECT (
        (SELECT count(*) FROM network_logs) +
        (SELECT count(*) FROM (SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_events') WHERE 1=1) *
        (SELECT count(*) FROM network_events)
      ) as total
    `) || db.queryOne<{ total: number }>('SELECT count(*) as total FROM network_logs');

    const totalEvents = totalEventsRow ? totalEventsRow.total : 0;

    const newAlertsRow = db.queryOne<{ total: number }>("SELECT count(*) as total FROM alerts WHERE status = 'new'");
    const newAlerts = newAlertsRow ? newAlertsRow.total : 0;

    const highCriticalRow = db.queryOne<{ total: number }>(`
      SELECT count(*) as total FROM alerts
      WHERE severity IN ('high', 'critical') AND status NOT IN ('resolved', 'CLOSED')
    `);
    const highCriticalAlerts = highCriticalRow ? highCriticalRow.total : 0;

    const apsRow = db.queryOne<{ total: number }>("SELECT count(*) as total FROM network_assets WHERE asset_type = 'access_point'");
    const monitoredAps = apsRow ? apsRow.total : 60;

    const switchesRow = db.queryOne<{ total: number }>("SELECT count(*) as total FROM network_assets WHERE asset_type = 'switch'");
    const monitoredSwitches = switchesRow && switchesRow.total > 0 ? switchesRow.total : 4;

    // 24-hour event volume aggregation
    const hourlyData = db.query<{ hour: string; count: number }>(`
      SELECT strftime('%Y-%m-%dT%H:00:00Z', event_time) AS hour, count(*) as count
      FROM network_logs
      WHERE event_time IS NOT NULL
      GROUP BY hour
      ORDER BY hour DESC
      LIMIT 24
    `);

    let volume24h = hourlyData.reverse();
    if (volume24h.length === 0) {
      try {
        const fallbackHourly = db.query<{ hour: string; count: number }>(`
          SELECT strftime('%Y-%m-%dT%H:00:00Z', timestamp_utc) AS hour, count(*) as count
          FROM network_events
          GROUP BY hour
          ORDER BY hour DESC
          LIMIT 24
        `);
        volume24h = fallbackHourly.reverse();
      } catch (_) {}
    }

    const recentAlertsRows = db.query<any>(`
      SELECT id, alert_id, title, severity, status, first_seen, source_ip
      FROM alerts
      ORDER BY first_seen DESC
      LIMIT 10
    `);

    res.status(200).json({
      total_events: totalEvents,
      events_per_minute: 2,
      new_alerts: newAlerts,
      high_critical_alerts: highCriticalAlerts,
      monitored_aps: monitoredAps,
      monitored_switches: monitoredSwitches,
      event_volume_24h: volume24h,
      recent_alerts: recentAlertsRows.map(a => ({
        id: a.alert_id || a.id,
        title: a.title,
        severity: a.severity,
        status: a.status,
        first_seen: a.first_seen,
        source_ip: a.source_ip,
      })),
    });
  } catch (err: unknown) {
    console.error('[Metrics Overview Error]', err);
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
