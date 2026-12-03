import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@/engines/e4_storage';

// GET /api/summaries — returns E2 per-source-IP window summaries saved by E4
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const limit = Math.min(200, Math.max(1, parseInt(String(req.query.limit || 50), 10)));
    const sourceIp = req.query.source_ip ? String(req.query.source_ip) : undefined;
    const items = e4ManagementEngine.getWindowSummaries(limit, sourceIp);
    res.status(200).json({ total: items.length, items });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
