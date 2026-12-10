import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    return res.status(200).json({
      status: 'healthy',
      service: 'NetSentinel SOC Gateway',
      system: 'NetSentinel SOC Gateway',
      version: '2.0.0',
      stack: 'Next.js TypeScript Full-Stack',
      engines: {
        e1: 'Capture & Clean (engines/e1_capture - BPF Filter, Parser, Deduplicator, RFC 5424 Syslog)',
        e2: 'Worker Model (engines/e2_worker - Bounded CircularQueue, Worker Threads, 7 Handlers, 5m Window Summaries)',
        e3: 'Rule-Based Detection (engines/e3_detection - 4 Window Summary Rules + 20 Explainable Stream Rules)',
        e4: 'Storage & Management (engines/e4_storage - 3NF SQLite, B+ Tree Indexes, Parameterized Queries & Dashboard Feed)',
      },
      timestamp: new Date().toISOString(),
    });
  } catch (err: unknown) {
    return res.status(500).json({ status: 'unhealthy', error: err instanceof Error ? err.message : String(err) });
  }
}
