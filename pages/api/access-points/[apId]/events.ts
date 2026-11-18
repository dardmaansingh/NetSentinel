import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const apId = String(req.query.apId);
    const page = Math.max(1, parseInt(String(req.query.page || 1), 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(String(req.query.page_size || 50), 10)));
    const offset = (page - 1) * pageSize;

    let total = 0;
    try {
      const countRow = db.queryOne<any>(`
        SELECT (
          (SELECT count(*) FROM network_logs WHERE ap_id = ?) +
          (SELECT count(*) FROM (SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_events') WHERE 1=1) *
          (SELECT count(*) FROM network_events WHERE ap_id = ?)
        ) as total
      `, [apId, apId]);
      total = countRow ? countRow.total : 0;
    } catch (_) {
      const countRow = db.queryOne<any>('SELECT count(*) as total FROM network_logs WHERE ap_id = ?', [apId]);
      total = countRow ? countRow.total : 0;
    }

    let rows: any[] = [];
    try {
      rows = db.query<any>(`
        SELECT * FROM (
          SELECT log_id as id, event_time as timestamp_utc, event_type, source_ip, destination_ip, protocol, dns_query as domain, simulated
          FROM network_logs WHERE ap_id = ?
          UNION ALL
          SELECT id, timestamp_utc, event_type, source_ip, destination_ip, protocol, domain, simulated
          FROM network_events WHERE ap_id = ?
        ) ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?
      `, [apId, apId, pageSize, offset]);
    } catch (_) {
      rows = db.query<any>(`
        SELECT log_id as id, event_time as timestamp_utc, event_type, source_ip, destination_ip, protocol, dns_query as domain, simulated
        FROM network_logs WHERE ap_id = ?
        ORDER BY event_time DESC LIMIT ? OFFSET ?
      `, [apId, pageSize, offset]);
    }

    res.status(200).json({
      ap_id: apId,
      total,
      items: rows.map(r => ({
        id: r.id,
        timestamp_utc: r.timestamp_utc,
        event_type: r.event_type || 'flow_record',
        source_ip: r.source_ip,
        destination_ip: r.destination_ip,
        protocol: r.protocol,
        domain: r.domain,
        simulated: Boolean(r.simulated),
      })),
    });
  } catch (err: unknown) {
    console.error('[AP Events Error]', err);
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
