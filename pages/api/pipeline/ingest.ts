import type { NextApiRequest, NextApiResponse } from 'next';
import { runIngestionPipeline } from '@/database/ingest';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    const result = await runIngestionPipeline();
    res.status(200).json({ success: true, ...result });
  } catch (err: unknown) {
    res.status(500).json({ success: false, detail: err instanceof Error ? err.message : String(err) });
  }
}
