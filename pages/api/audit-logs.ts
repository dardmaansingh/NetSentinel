import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    const limit = Math.min(100, Math.max(1, parseInt(String(req.query.page_size ?? 15), 10)));
    return res.status(200).json(e4ManagementEngine.getAuditLogs(limit));
  } catch (err: unknown) {
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
