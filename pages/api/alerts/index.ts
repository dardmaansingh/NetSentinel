import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@/engines/e4-management-engine';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const result = e4ManagementEngine.searchAlerts(req.query as any);
    res.status(200).json(result);
  } catch (err: unknown) {
    console.error('[Alerts Search Error]', err);
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
