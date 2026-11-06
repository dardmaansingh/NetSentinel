const express = require('express');
const router = express.Router();
const db = require('../database/db');
const { e4ManagementEngine } = require('../engines/e4-management-engine');

router.get('', (req, res) => {
  try {
    const result = e4ManagementEngine.searchAlerts(req.query);
    res.json(result);
  } catch (err) {
    console.error('[Alerts Search Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/stats/summary', (req, res) => {
  try {
    const totalRow = db.queryOne('SELECT count(*) as total FROM alerts');
    const total = totalRow ? totalRow.total : 0;

    const highCriticalRow = db.queryOne(`
      SELECT count(*) as total FROM alerts
      WHERE severity IN ('high', 'critical') AND status != 'resolved' AND status != 'CLOSED'
    `);
    const highCritical = highCriticalRow ? highCriticalRow.total : 0;

    const bySeverityRows = db.query('SELECT severity, count(*) as count FROM alerts GROUP BY severity');
    const bySeverity = {};
    for (const r of bySeverityRows) bySeverity[r.severity] = r.count;

    const byStatusRows = db.query('SELECT status, count(*) as count FROM alerts GROUP BY status');
    const byStatus = {};
    for (const r of byStatusRows) byStatus[r.status] = r.count;

    const topRulesRows = db.query(`
      SELECT rule_name as rule, count(*) as count
      FROM alerts
      GROUP BY rule_name
      ORDER BY count DESC
      LIMIT 10
    `);

    res.json({
      total,
      high_critical_unresolved: highCritical,
      by_severity: bySeverity,
      by_status: byStatus,
      top_rules: topRulesRows,
    });
  } catch (err) {
    console.error('[Alerts Stats Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/:id', (req, res) => {
  try {
    const alert = e4ManagementEngine.getAlertById(req.params.id);
    if (!alert) {
      return res.status(404).json({ detail: 'Alert not found' });
    }
    res.json(alert);
  } catch (err) {
    console.error('[Get Alert Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.patch('/:id', async (req, res) => {
  try {
    const updated = await e4ManagementEngine.updateAlertStatus(req.params.id, req.body);
    if (!updated) {
      return res.status(404).json({ detail: 'Alert not found' });
    }
    res.json(updated);
  } catch (err) {
    console.error('[Update Alert Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

module.exports = router;

