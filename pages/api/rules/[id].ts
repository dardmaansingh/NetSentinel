import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

// PATCH /api/rules/[id] — toggle or update threshold/severity/window/cooldown
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    const ruleId = String(req.query.id);
    const existing = db.queryOne<any>('SELECT * FROM detection_rules WHERE rule_id = ? OR id = ?', [ruleId, ruleId]);
    if (!existing) {
      return res.status(404).json({ detail: 'Rule not found' });
    }

    if (req.method === 'PATCH' || req.method === 'PUT') {
      const b = req.body || {};
      const now = new Date().toISOString();
      const enabled = b.enabled !== undefined ? (b.enabled ? 1 : 0) : existing.enabled;
      const severity = b.severity || existing.severity;
      const threshold = b.threshold !== undefined ? Number(b.threshold) : (existing.threshold_value ?? existing.threshold);
      const winSec = b.detection_window_seconds !== undefined ? Number(b.detection_window_seconds) : (existing.detection_window_seconds ?? existing.window_seconds ?? 60);
      const cooldown = b.cooldown_seconds !== undefined ? Number(b.cooldown_seconds) : (existing.cooldown_seconds ?? 120);

      db.execute(
        `UPDATE detection_rules
         SET enabled = ?, is_active = ?, severity = ?, threshold = ?, threshold_value = ?,
             detection_window_seconds = ?, window_seconds = ?, cooldown_seconds = ?, updated_at = ?
         WHERE rule_id = ? OR id = ?`,
        [enabled, enabled, severity, threshold, threshold, winSec, winSec, cooldown, now, ruleId, ruleId]
      );
      db.saveImmediate();
    }

    const updated = db.queryOne<any>('SELECT * FROM detection_rules WHERE rule_id = ? OR id = ?', [ruleId, ruleId]);
    res.status(200).json({
      id: updated.rule_id || updated.id,
      rule_id: updated.rule_id || updated.id,
      name: updated.rule_name || updated.name,
      enabled: Boolean(updated.enabled !== undefined ? updated.enabled : updated.is_active),
      severity: updated.severity,
      threshold: updated.threshold_value != null ? updated.threshold_value : updated.threshold,
      detection_window_seconds: updated.detection_window_seconds || updated.window_seconds || 60,
      cooldown_seconds: updated.cooldown_seconds || 120,
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
