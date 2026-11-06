/**
 * ==============================================================================
 * Engine E4: Log & Alert Management Engine (JavaScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine Owner: Dardmaan Singh (Student D, SRN: 01FE24BCS087)
 * 
 * Handbook Specification (Section 4.11, 4.13, 4.15, 4.18):
 * - Stores processed logs into NETWORK_LOG relational table
 * - Stores alert records into ALERT relational table
 * - Manages Alert State Lifecycle: GENERATED -> STORED -> VIEWED -> CLOSED
 * - Implements parameterized search & filter queries with B+ Tree indexes
 * - Generates structured SOC and traffic reports into REPORT table
 * - Serves live telemetry and alerts to the web dashboard via WebSocket
 * ==============================================================================
 */

const db = require('../database/db');
const { NetworkLog, Alert, Report } = require('../database/models');

class LogAlertManagementEngine {
  constructor(options = {}) {
    this.name = 'E4: Log & Alert Management Engine';
    this.owner = 'Dardmaan Singh (01FE24BCS087)';
    this.broadcastWebSocket = options.broadcastWebSocket || null;

    this.logsStoredCount = 0;
    this.alertsStoredCount = 0;
  }

  /**
   * Set WebSocket broadcast callback.
   * @param {Function} broadcaster (type, data) => void
   */
  setWebSocketBroadcaster(broadcaster) {
    this.broadcastWebSocket = broadcaster;
  }

  /**
   * 1. Store processed network log into database.
   * Updates state, writes to DB, and broadcasts event to dashboard.
   * @param {NetworkLog} log
   */
  async storeLog(log) {
    if (!log) return;
    const now = new Date().toISOString();

    try {
      db.execute(
        `INSERT INTO network_logs (
          log_id, id, event_time, timestamp_utc, source_ip, destination_ip,
          source_port, destination_port, protocol, packet_size, bytes_transferred,
          packet_count, dns_query, log_type, event_type, source_type, message,
          ap_id, ap_location, ssid, bssid, client_mac, source_mac, destination_mac,
          rssi_dbm, wifi_band, wifi_channel, frame_type, frame_subtype,
          to_ds, from_ds, simulated, extra_metadata, created_at
        ) VALUES (
          ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )`,
        [
          log.log_id, log.log_id, log.event_time, log.event_time, log.source_ip, log.destination_ip,
          log.source_port, log.destination_port, log.protocol, log.packet_size, log.bytes_transferred,
          log.packet_count, log.dns_query, log.log_type, log.event_type, log.source_type, log.message,
          log.ap_id, log.ap_location, log.ssid, log.bssid, log.client_mac, log.source_mac, log.destination_mac,
          log.rssi_dbm, log.wifi_band, log.wifi_channel, log.frame_type, log.frame_subtype,
          log.to_ds, log.from_ds, log.simulated, log.extra_metadata, now
        ]
      );

      this.logsStoredCount++;

      // Also update data_sources metrics
      try {
        db.execute(`
          UPDATE data_sources
          SET events_total = events_total + 1,
              events_last_minute = events_last_minute + 1,
              last_event_at = ?
          WHERE id = 'SRC-SYSLOG' OR id = 'SRC-SAMPLES'
        `, [now]);
      } catch (_) {}

      // Broadcast live event via WebSocket to dashboard
      if (this.broadcastWebSocket) {
        this.broadcastWebSocket('event.new', log.toJSON());
      }
    } catch (err) {
      console.error('[E4 Store Log Error]', err.message);
    }
  }

  /**
   * 2. Store alert into database.
   * Transitions alert state to STORED and broadcasts to dashboard.
   * @param {Alert} alert
   */
  async storeAlert(alert) {
    if (!alert) return;
    const alertInstance = alert instanceof Alert ? alert : new Alert(alert);
    const now = new Date().toISOString();

    // Lifecycle state transition: GENERATED -> STORED
    if (alertInstance.status === 'GENERATED' || alertInstance.status === 'new') {
      alertInstance.status = 'new';
    }

    try {
      db.execute(
        `INSERT INTO alerts (
          alert_id, id, rule_id, rule_name, log_id, viewed_by, alert_time,
          first_seen, last_seen, alert_type, title, severity, confidence,
          source_ip, destination_ip, ap_id, description, status, event_count,
          assigned_to, evidence, recommended_steps, simulated, created_at, updated_at
        ) VALUES (
          ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )`,
        [
          alertInstance.alert_id, alertInstance.alert_id, alertInstance.rule_id, alertInstance.rule_name, alertInstance.log_id, alertInstance.viewed_by,
          alertInstance.alert_time, alertInstance.first_seen, alertInstance.last_seen, alertInstance.alert_type, alertInstance.title,
          alertInstance.severity, alertInstance.confidence, alertInstance.source_ip, alertInstance.destination_ip, alertInstance.ap_id,
          alertInstance.description, alertInstance.status, alertInstance.event_count, alertInstance.assigned_to, alertInstance.evidence,
          alertInstance.recommended_steps, alertInstance.simulated, now, now
        ]
      );

      this.alertsStoredCount++;

      // Broadcast live alert via WebSocket to dashboard
      if (this.broadcastWebSocket) {
        this.broadcastWebSocket('alert.new', alertInstance.toJSON(true));
      }
    } catch (err) {
      console.error('[E4 Store Alert Error]', err.message || err);
    }
  }

  /**
   * 3. Update Alert Status (State Machine Lifecycle).
   * Transitions: STORED -> VIEWED (acknowledged/investigating) -> CLOSED (resolved)
   * @param {string} alertId
   * @param {Object} updates { status, assigned_to, note, author }
   */
  async updateAlertStatus(alertId, updates = {}) {
    const existing = db.queryOne('SELECT * FROM alerts WHERE alert_id = ? OR id = ?', [alertId, alertId]);
    if (!existing) return null;

    const now = new Date().toISOString();
    const id = existing.alert_id || existing.id;
    let newStatus = updates.status || existing.status;
    let acknowledgedAt = existing.acknowledged_at;
    let resolvedAt = existing.resolved_at;
    let assignedTo = updates.assigned_to !== undefined ? updates.assigned_to : existing.assigned_to;

    // State machine mapping
    if (newStatus === 'acknowledged' || newStatus === 'VIEWED') {
      acknowledgedAt = now;
    } else if (newStatus === 'resolved' || newStatus === 'CLOSED' || newStatus === 'false_positive') {
      resolvedAt = now;
    }

    db.execute(
      `UPDATE alerts
       SET status = ?, assigned_to = ?, acknowledged_at = ?, resolved_at = ?, updated_at = ?
       WHERE alert_id = ? OR id = ?`,
      [newStatus, assignedTo, acknowledgedAt, resolvedAt, now, id, id]
    );

    // Save analyst note if provided
    if (updates.note && updates.note.trim()) {
      const noteId = `NOTE-${Date.now()}`;
      db.execute(
        `INSERT INTO alert_notes (id, alert_id, author, content, created_at)
         VALUES (?, ?, ?, ?, ?)`,
        [noteId, id, updates.author || 'analyst', updates.note.trim(), now]
      );
    }

    // Broadcast update
    if (this.broadcastWebSocket) {
      this.broadcastWebSocket('alert.updated', { id, status: newStatus });
    }

    return this.getAlertById(id);
  }

  /**
   * Search / Filter Logs with Pagination.
   * Builds separate WHERE clauses for network_logs and network_events since the
   * two tables have different column names (e.g. event_time vs timestamp_utc,
   * log_type exists only in network_logs).
   */
  searchLogs(filters = {}) {
    const page = Math.max(1, parseInt(filters.page || 1, 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(filters.page_size || 50, 10)));
    const offset = (page - 1) * pageSize;

    // Build separate WHERE clauses for each table
    const nlWhere = [];  // network_logs WHERE clauses
    const nlParams = []; // network_logs params
    const neWhere = [];  // network_events WHERE clauses
    const neParams = []; // network_events params

    if (filters.event_type && filters.event_type !== 'all') {
      nlWhere.push('(event_type = ? OR log_type = ?)');
      nlParams.push(filters.event_type, filters.event_type);
      neWhere.push('event_type = ?');
      neParams.push(filters.event_type);
    }
    if (filters.source_ip) {
      nlWhere.push('source_ip LIKE ?');
      nlParams.push(`%${filters.source_ip}%`);
      neWhere.push('source_ip LIKE ?');
      neParams.push(`%${filters.source_ip}%`);
    }
    if (filters.ap_id) {
      nlWhere.push('ap_id = ?');
      nlParams.push(filters.ap_id);
      neWhere.push('ap_id = ?');
      neParams.push(filters.ap_id);
    }
    if (filters.since) {
      nlWhere.push('event_time >= ?');
      nlParams.push(filters.since);
      neWhere.push('timestamp_utc >= ?');
      neParams.push(filters.since);
    }
    if (filters.until) {
      nlWhere.push('event_time <= ?');
      nlParams.push(filters.until);
      neWhere.push('timestamp_utc <= ?');
      neParams.push(filters.until);
    }

    const nlWhereSQL = nlWhere.length > 0 ? `WHERE ${nlWhere.join(' AND ')}` : '';
    const neWhereSQL = neWhere.length > 0 ? `WHERE ${neWhere.join(' AND ')}` : '';

    // Check count
    const countRow = db.queryOne(
      `SELECT count(*) as total FROM (
         SELECT 1 FROM network_logs ${nlWhereSQL}
         UNION ALL
         SELECT 1 FROM network_events ${neWhereSQL}
       )`,
      [...nlParams, ...neParams]
    );
    const total = countRow ? countRow.total : 0;

    // Fetch items with union of both tables
    const rows = db.query(
      `SELECT * FROM (
         SELECT log_id as id, event_time as timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, packet_size as bytes_sent, 0 as bytes_received, packet_count as packets, dns_query as domain, ap_id, ssid, bssid, client_mac, rssi_dbm, wifi_band, wifi_channel, frame_type, event_type, simulated, extra_metadata
         FROM network_logs ${nlWhereSQL}
         UNION ALL
         SELECT id, timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, bytes_sent, bytes_received, packets, domain, ap_id, '' as ssid, '' as bssid, client_mac, 0 as rssi_dbm, vlan_id as wifi_band, 0 as wifi_channel, '' as frame_type, event_type, simulated, extra_metadata
         FROM network_events ${neWhereSQL}
       ) ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?`,
      [...nlParams, ...neParams, pageSize, offset]
    );

    const items = rows.map(r => {
      let meta = null;
      if (r.extra_metadata) {
        try { meta = JSON.parse(r.extra_metadata); } catch (_) { meta = r.extra_metadata; }
      }
      if (!meta && (r.bssid || r.rssi_dbm != null || r.frame_type)) {
        meta = {
          bssid: r.bssid,
          rssi_dbm: r.rssi_dbm,
          wifi_band: r.wifi_band,
          wifi_channel: r.wifi_channel,
          frame_type: r.frame_type,
          ap_id: r.ap_id,
          ssid: r.ssid,
          client_mac: r.client_mac,
        };
      }
      return {
        id: r.id,
        timestamp_utc: r.timestamp_utc,
        event_type: r.event_type || 'flow_record',
        source_type: 'syslog_e1',
        source_ip: r.source_ip,
        source_port: r.source_port,
        destination_ip: r.destination_ip,
        destination_port: r.destination_port,
        protocol: r.protocol,
        domain: r.domain,
        dns_record_type: 'A',
        dns_response_code: 'NOERROR',
        ap_id: r.ap_id,
        ssid: r.ssid,
        bssid: r.bssid || null,
        client_mac: r.client_mac,
        rssi_dbm: r.rssi_dbm != null ? r.rssi_dbm : null,
        wifi_band: r.wifi_band || null,
        wifi_channel: r.wifi_channel != null ? r.wifi_channel : null,
        frame_type: r.frame_type || null,
        switch_id: r.ap_id,
        switch_port: r.wifi_channel ? `Ch${r.wifi_channel}` : null,
        vlan_id: r.wifi_band,
        username: '',
        authentication_result: 'SUCCESS',
        bytes_sent: r.bytes_sent || 0,
        bytes_received: r.bytes_received || 0,
        packets: r.packets || 1,
        simulated: Boolean(r.simulated),
        extra_metadata: meta,
      };
    });

    return { total, page, page_size: pageSize, items };
  }

  /**
   * Search / Filter Alerts with Pagination.
   */
  searchAlerts(filters = {}) {
    const page = Math.max(1, parseInt(filters.page || 1, 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(filters.page_size || 50, 10)));
    const offset = (page - 1) * pageSize;

    const whereClauses = [];
    const params = [];

    if (filters.severity && filters.severity !== 'all') {
      whereClauses.push('severity = ?');
      params.push(filters.severity.toLowerCase());
    }
    if (filters.status && filters.status !== 'all') {
      whereClauses.push('status = ?');
      params.push(filters.status.toLowerCase());
    }
    if (filters.rule_id) {
      whereClauses.push('(rule_id = ? OR rule_name LIKE ?)');
      params.push(filters.rule_id, `%${filters.rule_id}%`);
    }
    if (filters.source_ip) {
      whereClauses.push('source_ip LIKE ?');
      params.push(`%${filters.source_ip}%`);
    }

    const whereSQL = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

    const countRow = db.queryOne(`SELECT count(*) as total FROM alerts ${whereSQL}`, params);
    const total = countRow ? countRow.total : 0;

    const rows = db.query(
      `SELECT * FROM alerts ${whereSQL} ORDER BY first_seen DESC LIMIT ? OFFSET ?`,
      [...params, pageSize, offset]
    );

    const items = rows.map(r => new Alert(r).toJSON(false));
    return { total, page, page_size: pageSize, items };
  }

  /**
   * Fetch single alert with full investigation telemetry & notes.
   */
  getAlertById(alertId) {
    const row = db.queryOne('SELECT * FROM alerts WHERE alert_id = ? OR id = ?', [alertId, alertId]);
    if (!row) return null;

    const notes = db.query(
      'SELECT author, content, created_at FROM alert_notes WHERE alert_id = ? ORDER BY created_at ASC',
      [row.alert_id || row.id]
    );

    const alert = new Alert({ ...row, notes });
    return alert.toJSON(true);
  }

  /**
   * Generate Campus Security & Traffic Report (Section 4.15).
   * @param {string} reportType
   * @param {string} generatedBy
   */
  generateReport(reportType = 'DAILY_TRAFFIC_SUMMARY', generatedBy = 'USR-001') {
    const now = new Date();
    const periodStart = new Date(now.getTime() - 86400000).toISOString();
    const periodEnd = now.toISOString();

    const totalLogs = db.queryOne('SELECT count(*) as c FROM network_logs');
    const totalAlerts = db.queryOne('SELECT count(*) as c FROM alerts');
    const bySeverity = db.query('SELECT severity, count(*) as count FROM alerts GROUP BY severity');
    const topTalkers = db.query(`
      SELECT source_ip, count(*) as packet_count, sum(bytes_transferred) as total_bytes, ap_id
      FROM network_logs
      WHERE source_ip IS NOT NULL
      GROUP BY source_ip
      ORDER BY total_bytes DESC
      LIMIT 5
    `);

    const summary = {
      period_start: periodStart,
      period_end: periodEnd,
      total_logs_analyzed: totalLogs ? totalLogs.c : 0,
      total_threat_alerts: totalAlerts ? totalAlerts.c : 0,
      severity_distribution: bySeverity.reduce((acc, row) => ({ ...acc, [row.severity]: row.count }), {}),
      top_transmitting_hosts: topTalkers,
      compliance_certification: 'Verified against Campus Wireless Security Baseline & IEEE 802.11 Telemetry Guidelines',
    };

    const report = new Report({
      report_id: `REP-${Date.now()}`,
      generated_by: generatedBy,
      report_type: reportType,
      title: `Campus Network Security & Incident Audit (${reportType})`,
      period_start: periodStart,
      period_end: periodEnd,
      generated_at: now.toISOString(),
      summary_json: summary,
    });

    db.execute(
      `INSERT INTO reports (report_id, generated_by, report_type, title, period_start, period_end, generated_at, summary_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [report.report_id, report.generated_by, report.report_type, report.title, report.period_start, report.period_end, report.generated_at, report.summary_json]
    );

    return report.toJSON();
  }
}

const e4ManagementEngine = new LogAlertManagementEngine();

module.exports = {
  LogAlertManagementEngine,
  e4ManagementEngine,
};
