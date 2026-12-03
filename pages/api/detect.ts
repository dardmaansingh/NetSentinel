/**
 * E3 HTTP Detection Endpoint: POST /api/detect
 * Accepts JSON batch of E2 WindowSummaries, compares against E3 rules,
 * raises threat alerts, and stores alerts (+ optional summaries) in E4.
 */

import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { RuleEngine } from '@/engines/e3_detection';
import { e4ManagementEngine } from '@/engines/e4_storage';
import { WindowSummary } from '@/types';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') {
    return res.status(405).json({ detail: 'Method not allowed. Use POST.' });
  }

  try {
    await db.initialize();
    const body = req.body || {};
    const summaries: WindowSummary[] = Array.isArray(body) ? body : (body.summaries || []);

    if (!Array.isArray(summaries)) {
      return res.status(400).json({ detail: 'Expected an array of summaries or { summaries: [...] }' });
    }

    // Store E2 summaries in E4 database
    await e4ManagementEngine.storeSummaries(summaries);

    // Run E3 rule evaluation over the summary batch
    const detector = new RuleEngine();
    const savedAlerts = [];
    detector.setAlertHandler(async (alert) => {
      await e4ManagementEngine.storeAlert(alert);
      savedAlerts.push(alert);
    });

    const raised = await detector.detectFromSummaries(summaries, { skipCooldown: Boolean(body.skip_cooldown) });
    db.saveImmediate();

    return res.status(200).json({
      success: true,
      summaries_evaluated: summaries.length,
      alerts_created: raised.length,
      alerts: raised,
    });
  } catch (err: unknown) {
    console.error('[POST /api/detect Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
