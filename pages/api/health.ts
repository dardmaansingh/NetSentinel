import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    res.status(200).json({
      status: 'healthy',
      system: 'NetSentinel SOC Gateway',
      version: '2.0.0',
      stack: 'Next.js TypeScript Full-Stack',
      engines: {
        e1: 'Traffic Collection (Computer Networks - BPF & RFC 5424 Syslog)',
        e2: 'Log Processing (Operating Systems - Circular Queue Ring Buffer Waiting Area)',
        e3: 'Rule & Anomaly Detection (DSA/DAA - Sliding Window Deque & Hash Maps)',
        e4: 'Log & Alert Management (DBMS - 3NF Relational Tables & Parameterized SQL)',
      },
      timestamp: new Date().toISOString(),
    });
  } catch (err: unknown) {
    res.status(500).json({ status: 'unhealthy', error: err instanceof Error ? err.message : String(err) });
  }
}
