import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    const event = e4ManagementEngine.getEventById(String(req.query.id));
    if (!event) return res.status(404).json({ detail: 'Event not found' });
    return res.status(200).json(event);
  } catch (err: unknown) {
    console.error('[Get Event Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
