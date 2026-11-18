import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@/engines/e4-management-engine';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const alertId = String(req.query.id);

    if (req.method === 'PATCH') {
      const updated = await e4ManagementEngine.updateAlertStatus(alertId, req.body || {});
      if (!updated) {
        return res.status(404).json({ detail: 'Alert not found' });
      }
      return res.status(200).json(updated);
    }

    const alert = e4ManagementEngine.getAlertById(alertId);
    if (!alert) {
      return res.status(404).json({ detail: 'Alert not found' });
    }
    res.status(200).json(alert);
  } catch (err: unknown) {
    console.error('[Alert By Id Error]', err);
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
