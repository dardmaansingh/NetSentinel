import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    await seedInitialData();
    const rows = db.query<any>('SELECT * FROM data_sources ORDER BY id ASC');
    res.status(200).json({
      total: rows.length,
      items: rows.map(s => ({
        id: s.id,
        name: s.name,
        source_type: s.source_type,
        is_simulated: Boolean(s.is_simulated),
        is_enabled: Boolean(s.is_enabled),
        status: s.status,
        last_event_at: s.last_event_at,
        events_total: s.events_total || 0,
        events_last_minute: s.events_last_minute || 0,
        parse_failures: s.parse_failures || 0,
      })),
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
