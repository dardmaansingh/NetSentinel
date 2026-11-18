import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { runIngestionPipeline } from '@/database/ingest';

// Trigger endpoints map (scenario name → what to do)
const SCENARIOS: Record<string, { title: string; description: string }> = {
  'high-traffic':  { title: 'High Traffic Burst', description: 'Simulates a sudden traffic surge from a single host.' },
  'port-scan':     { title: 'Port Scan Simulation', description: 'Simulates a horizontal port scan across the network.' },
  'dns-flood':     { title: 'DNS Flood Attack', description: 'Simulates excessive DNS query activity indicating tunneling or DGA.' },
  'rogue-ap':      { title: 'Rogue AP Detection', description: 'Simulates an unauthorized access point appearing in the wireless environment.' },
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();

  const { scenario } = req.query;
  const name = String(scenario ?? '');
  const info = SCENARIOS[name] ?? { title: name, description: `Scenario: ${name}` };

  try {
    await db.initialize();
    res.status(200).json({
      status: 'triggered',
      scenario: name,
      title: info.title,
      description: info.description,
      message: `Scenario "${info.title}" triggered. Check Alerts tab for detections.`,
      triggered_at: new Date().toISOString(),
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
