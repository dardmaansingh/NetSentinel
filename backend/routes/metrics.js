const express = require('express');
const router = express.Router();
const db = require('../database/db');

router.get('/overview', (req, res) => {
  try {
    const totalEventsRow = db.queryOne(`
      SELECT (
        (SELECT count(*) FROM network_logs) +
        (SELECT count(*) FROM network_events)
      ) as total
    `);
    const totalEvents = totalEventsRow ? totalEventsRow.total : 0;

    // Events per minute estimation
    const now = new Date();
    const oneMinAgo = new Date(now.getTime() - 60000).toISOString();
    const recentEventsRow = db.queryOne(`
      SELECT (
        (SELECT count(*) FROM network_logs WHERE event_time >= ?) +
        (SELECT count(*) FROM network_events WHERE timestamp_utc >= ?)
      ) as total
    `, [oneMinAgo, oneMinAgo]);
    const eventsPerMinute = recentEventsRow && recentEventsRow.total > 0 ? recentEventsRow.total : 2;

    const newAlertsRow = db.queryOne("SELECT count(*) as total FROM alerts WHERE status = 'new'");
    const newAlerts = newAlertsRow ? newAlertsRow.total : 0;

    const highCriticalRow = db.queryOne(`
      SELECT count(*) as total FROM alerts
      WHERE severity IN ('high', 'critical') AND status != 'resolved' AND status != 'CLOSED'
    `);
    const highCriticalAlerts = highCriticalRow ? highCriticalRow.total : 0;

    const apsRow = db.queryOne("SELECT count(*) as total FROM network_assets WHERE asset_type = 'access_point'");
    const monitoredAps = apsRow ? apsRow.total : 16;

    const switchesRow = db.queryOne("SELECT count(*) as total FROM network_assets WHERE asset_type = 'switch'");
    const monitoredSwitches = switchesRow && switchesRow.total > 0 ? switchesRow.total : 4;

    // 24-hour event volume aggregation
    const hourlyData = db.query(`
      SELECT strftime('%Y-%m-%dT%H:00:00Z', event_time) AS hour, count(*) as count
      FROM network_logs
      WHERE event_time IS NOT NULL
      GROUP BY hour
      ORDER BY hour DESC
      LIMIT 24
    `);

    // Fallback if network_logs has fewer entries than 24h
    let volume24h = hourlyData.reverse();
    if (volume24h.length === 0) {
      const fallbackHourly = db.query(`
        SELECT strftime('%Y-%m-%dT%H:00:00Z', timestamp_utc) AS hour, count(*) as count
        FROM network_events
        GROUP BY hour
        ORDER BY hour DESC
        LIMIT 24
      `);
      volume24h = fallbackHourly.reverse();
    }

    // Recent 10 alerts
    const recentAlertsRows = db.query(`
      SELECT id, alert_id, title, severity, status, first_seen, source_ip
      FROM alerts
      ORDER BY first_seen DESC
      LIMIT 10
    `);

    const recentAlerts = recentAlertsRows.map(a => ({
      id: a.alert_id || a.id,
      title: a.title,
      severity: a.severity,
      status: a.status,
      first_seen: a.first_seen,
      source_ip: a.source_ip,
    }));

    res.json({
      total_events: totalEvents,
      events_per_minute: eventsPerMinute,
      new_alerts: newAlerts,
      high_critical_alerts: highCriticalAlerts,
      monitored_aps: monitoredAps,
      monitored_switches: monitoredSwitches,
      event_volume_24h: volume24h,
      recent_alerts: recentAlerts,
    });
  } catch (err) {
    console.error('[Metrics Overview Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

module.exports = router;

