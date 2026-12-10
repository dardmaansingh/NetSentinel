import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    const apId = String(req.query.apId);
    const page = parseInt(String(req.query.page || 1), 10);
    const pageSize = parseInt(String(req.query.page_size || 50), 10);
    const data = e4ManagementEngine.getAccessPointEvents(apId, page, pageSize);
    return res.status(200).json(data);
  } catch (err: unknown) {
    console.error('[AP Events Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
