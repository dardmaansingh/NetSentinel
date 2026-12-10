import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    await seedInitialData();
    const items = e4ManagementEngine.listAccessPoints();
    return res.status(200).json({ total: items.length, items });
  } catch (err: unknown) {
    console.error('[Access Points Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
