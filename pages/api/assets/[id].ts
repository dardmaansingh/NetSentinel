import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const asset = db.queryOne<any>('SELECT * FROM network_assets WHERE id = ?', [String(req.query.id)]);
    if (!asset) return res.status(404).json({ detail: 'Asset not found' });
    res.status(200).json(asset);
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
