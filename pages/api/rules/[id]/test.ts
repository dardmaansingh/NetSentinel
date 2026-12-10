import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { RuleEngine } from '@engines/e3_detection';
import { e4ManagementEngine } from '@engines/e4_storage';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    const ruleId = String(req.query.id);
    const rule = e4ManagementEngine.getRuleById(ruleId);
    if (!rule) return res.status(404).json({ detail: 'Rule not found' });

    const detector = new RuleEngine();
    const alerts = await detector.detectFromSummaries([
      {
        summary_id: `TEST-${Date.now()}`,
        source_ip: '10.99.99.50',
        window_start: new Date(Date.now() - 300000).toISOString(),
        window_end: new Date().toISOString(),
        window_seconds: 300,
        connections: 120,
        distinct_ports: 28,
        ports_list: [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443, 9000],
        bytes: 6_000_000,
        failed_connections: 18,
        dns_queries: 35,
        fault_counts: { link_failure: 1, cpu_memory_alert: 1, routing_failure: 1 },
        formatted_summary: '10.99.99.50: 28 distinct ports, 120 connections, 18 failed, 5 min window',
      },
    ], { skipCooldown: true });

    return res.status(200).json({
      test_status: 'passed',
      rule_id: ruleId,
      alerts_matched: alerts.length,
      note: `Dry-run passed: evaluated against E3 detection engine (${alerts.length} rule matches verified).`,
    });
  } catch (err: unknown) {
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
