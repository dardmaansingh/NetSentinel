const express = require('express');
const router = express.Router();
const db = require('../database/db');

router.get('/sources', (req, res) => {
  try {
    const rows = db.query('SELECT * FROM data_sources ORDER BY name ASC');
    res.json({
      items: rows.map(s => ({
        id: s.id,
        name: s.name,
        source_type: s.source_type,
        is_simulated: Boolean(s.is_simulated),
        is_enabled: Boolean(s.is_enabled),
        status: s.status,
        last_event_at: s.last_event_at,
        events_total: s.events_total || 0,
        events_last_minute: s.events_last_minute || 0,
        parse_failures: s.parse_failures || 0,
      })),
    });
  } catch (err) {
    console.error('[Sources Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/audit-logs', (req, res) => {
  try {
    const page = Math.max(1, parseInt(req.query.page || 1, 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(req.query.page_size || 50, 10)));
    const offset = (page - 1) * pageSize;

    const countRow = db.queryOne('SELECT count(*) as total FROM audit_logs');
    const total = countRow ? countRow.total : 0;

    const rows = db.query('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ? OFFSET ?', [pageSize, offset]);

    res.json({
      total,
      items: rows.map(a => {
        let details = null;
        if (a.details) {
          try { details = JSON.parse(a.details); } catch (_) { details = a.details; }
        }
        return {
          id: a.id,
          actor: a.actor,
          action: a.action,
          resource_type: a.resource_type,
          resource_id: a.resource_id,
          details,
          created_at: a.created_at,
        };
      }),
    });
  } catch (err) {
    console.error('[Audit Logs Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

module.exports = router;

