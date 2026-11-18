import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    await seedInitialData();

    const aps = db.query<any>("SELECT * FROM network_assets WHERE asset_type = 'access_point' ORDER BY name ASC");

    const enriched = aps.map(ap => {
      const apIdentifier = ap.ap_id || ap.id;
      let eventCount = 0;
      try {
        const countRow = db.queryOne<any>(`
          SELECT (
            (SELECT count(*) FROM network_logs WHERE ap_id = ?) +
            (SELECT count(*) FROM (SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_events') WHERE 1=1) *
            (SELECT count(*) FROM network_events WHERE ap_id = ?)
          ) as total
        `, [apIdentifier, apIdentifier]);
        eventCount = countRow ? countRow.total : 0;
      } catch (_) {
        const countRow = db.queryOne<any>('SELECT count(*) as total FROM network_logs WHERE ap_id = ?', [apIdentifier]);
        eventCount = countRow ? countRow.total : 0;
      }

      const alertRow = db.queryOne<any>(`
        SELECT count(*) as total FROM alerts
        WHERE ap_id = ? AND status NOT IN ('resolved', 'CLOSED')
      `, [apIdentifier]);
      const alertCount = alertRow ? alertRow.total : 0;

      return {
        id: ap.id,
        asset_type: 'access_point',
        name: ap.name,
        hostname: ap.hostname,
        ip_address: ap.ip_address,
        mac_address: ap.mac_address,
        vendor: ap.vendor,
        location: ap.location,
        ap_id: ap.ap_id || ap.id,
        ssid: ap.ssid,
        switch_id: ap.switch_id,
        switch_port: ap.switch_port,
        vlan_id: ap.vlan_id,
        is_authorized: Boolean(ap.is_authorized),
        status: ap.status,
        last_seen: ap.last_seen,
        recent_event_count: eventCount,
        open_alert_count: alertCount,
      };
    });

    res.status(200).json({ total: enriched.length, items: enriched });
  } catch (err: unknown) {
    console.error('[Access Points Error]', err);
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
