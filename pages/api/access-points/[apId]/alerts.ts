import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const apId = String(req.query.apId);
    const rows = db.query<any>('SELECT id, alert_id, title, severity, status, first_seen, source_ip FROM alerts WHERE ap_id = ? ORDER BY first_seen DESC LIMIT 50', [apId]);
    res.status(200).json({
      ap_id: apId,
      items: rows.map(r => ({
        id: r.alert_id || r.id,
        title: r.title,
        severity: r.severity,
        status: r.status,
        first_seen: r.first_seen,
        source_ip: r.source_ip,
      })),
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
