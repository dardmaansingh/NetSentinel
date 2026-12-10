import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const ruleId = String(req.query.id);

    if (req.method === 'PATCH' || req.method === 'PUT') {
      const updated = e4ManagementEngine.updateRule(ruleId, req.body || {});
      if (!updated) return res.status(404).json({ detail: 'Rule not found' });
      return res.status(200).json(updated);
    }

    if (req.method === 'GET') {
      const rule = e4ManagementEngine.getRuleById(ruleId);
      if (!rule) return res.status(404).json({ detail: 'Rule not found' });
      return res.status(200).json(rule);
    }

    return res.status(405).json({ detail: 'Method not allowed' });
  } catch (err: unknown) {
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
