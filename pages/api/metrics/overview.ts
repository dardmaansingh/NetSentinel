import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';
import { e4ManagementEngine } from '@engines/e4_storage';

// Feeds clean dashboard KPI metrics, hourly event volume, and recent alerts via E4
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    await seedInitialData();
    const overview = e4ManagementEngine.getOverviewMetrics();
    res.status(200).json(overview);
  } catch (err: unknown) {
    console.error('[Metrics Overview Error]', err);
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
