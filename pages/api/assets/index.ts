import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    if (req.method === 'POST') {
      const asset = e4ManagementEngine.createAsset(req.body || {});
      return res.status(201).json(asset);
    }
    if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });

    const data = e4ManagementEngine.listAssets({
      asset_type: req.query.asset_type ? String(req.query.asset_type) : undefined,
      page: parseInt(String(req.query.page || 1), 10),
      page_size: parseInt(String(req.query.page_size || 100), 10),
    });
    return res.status(200).json(data);
  } catch (err: unknown) {
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
