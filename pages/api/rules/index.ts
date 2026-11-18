import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    await seedInitialData();
    const rows = db.query<any>('SELECT * FROM detection_rules ORDER BY rule_id ASC');
    res.status(200).json({
      total: rows.length,
      items: rows.map(r => ({
        id: r.rule_id || r.id,
        rule_id: r.rule_id || r.id,
        name: r.rule_name || r.name,
        rule_name: r.rule_name || r.name,
        description: r.description,
        category: r.category,
        enabled: Boolean(r.enabled !== undefined ? r.enabled : r.is_active),
        severity: r.severity,
        confidence: r.confidence || 'high',
        detection_window_seconds: r.detection_window_seconds || r.window_seconds || 60,
        threshold: r.threshold_value != null ? r.threshold_value : r.threshold,
        cooldown_seconds: r.cooldown_seconds || 120,
        alert_count: r.alert_count || 0,
        last_triggered: r.updated_at,
      })),
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
