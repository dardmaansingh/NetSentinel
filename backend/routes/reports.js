const express = require('express');
const router = express.Router();
const db = require('../database/db');
const { e4ManagementEngine } = require('../engines/e4-management-engine');
const { Report } = require('../database/models');

router.get('', (req, res) => {
  try {
    const rows = db.query('SELECT * FROM reports ORDER BY generated_at DESC');
    res.json({
      total: rows.length,
      items: rows.map(r => new Report(r).toJSON()),
    });
  } catch (err) {
    console.error('[Get Reports Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.post('/generate', (req, res) => {
  try {
    const reportType = req.body.report_type || 'DAILY_TRAFFIC_SUMMARY';
    const generatedBy = req.body.generated_by || 'USR-001';
    const report = e4ManagementEngine.generateReport(reportType, generatedBy);
    res.status(201).json(report);
  } catch (err) {
    console.error('[Generate Report Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/:id', (req, res) => {
  try {
    const row = db.queryOne('SELECT * FROM reports WHERE report_id = ?', [req.params.id]);
    if (!row) {
      return res.status(404).json({ detail: 'Report not found' });
    }
    res.json(new Report(row).toJSON());
  } catch (err) {
    console.error('[Get Report Detail Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

module.exports = router;

