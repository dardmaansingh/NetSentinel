import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { e4ManagementEngine } from '@/engines/e4-management-engine';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const reportType = req.body?.report_type || 'DAILY_TRAFFIC_SUMMARY';
    const generatedBy = req.body?.generated_by || 'USR-001';
    const report = e4ManagementEngine.generateReport(reportType, generatedBy);
    res.status(200).json(report);
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
