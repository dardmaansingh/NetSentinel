/**
 * E4 Module 2: Querying, Filtering (IP, Protocol, Severity, Status) & Lifecycle Management
 */

import { db } from '../../src/database/db';
import {
  Alert,
  NetworkLogRecord,
  PaginatedResponse,
  UserUploadRecord,
  WindowSummary,
} from '../../src/types';

export class StorageQueries {
  // Query logs using B+ Tree indexes, supporting filtering by source_ip, protocol, event_type, ap_id, time range
  searchLogs(filters: {
    page?: number | string;
    page_size?: number | string;
    event_type?: string;
    source_ip?: string;
    protocol?: string;
    ap_id?: string;
    since?: string;
    until?: string;
  } = {}): PaginatedResponse<NetworkLogRecord> {
    const page = Math.max(1, parseInt(String(filters.page || 1), 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(String(filters.page_size || 50), 10)));
    const offset = (page - 1) * pageSize;

    const nlWhere: string[] = [];
    const nlParams: (string | number)[] = [];
    const neWhere: string[] = [];
    const neParams: (string | number)[] = [];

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
    if (filters.protocol && filters.protocol !== 'all') {
      nlWhere.push('UPPER(protocol) = ?');
      nlParams.push(filters.protocol.toUpperCase());
      neWhere.push('UPPER(protocol) = ?');
      neParams.push(filters.protocol.toUpperCase());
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

    let total = 0;
    try {
      const countRow = db.queryOne<{ total: number }>(
        `SELECT (
          (SELECT count(*) FROM network_logs ${nlWhereSQL}) +
          (SELECT count(*) FROM (SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_events') WHERE 1=1) *
          (SELECT count(*) FROM network_events ${neWhereSQL})
        ) as total`,
        [...nlParams, ...neParams]
      );
      total = countRow ? countRow.total : 0;
    } catch (_) {
      const countRow = db.queryOne<{ total: number }>(`SELECT count(*) as total FROM network_logs ${nlWhereSQL}`, nlParams);
      total = countRow ? countRow.total : 0;
    }

    let rows: Record<string, unknown>[] = [];
    try {
      rows = db.query<Record<string, unknown>>(
        `SELECT * FROM (
           SELECT log_id as id, event_time as timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, packet_size as bytes_sent, 0 as bytes_received, packet_count as packets, dns_query as domain, ap_id, ssid, bssid, client_mac, rssi_dbm, wifi_band, wifi_channel, frame_type, event_type, simulated, extra_metadata
           FROM network_logs ${nlWhereSQL}
           UNION ALL
           SELECT id, timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, bytes_sent, bytes_received, packets, domain, ap_id, '' as ssid, '' as bssid, client_mac, 0 as rssi_dbm, vlan_id as wifi_band, 0 as wifi_channel, '' as frame_type, event_type, simulated, extra_metadata
           FROM network_events ${neWhereSQL}
         ) ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?`,
        [...nlParams, ...neParams, pageSize, offset]
      );
    } catch (_) {
      rows = db.query<Record<string, unknown>>(
        `SELECT log_id as id, event_time as timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, packet_size as bytes_sent, 0 as bytes_received, packet_count as packets, dns_query as domain, ap_id, ssid, bssid, client_mac, rssi_dbm, wifi_band, wifi_channel, frame_type, event_type, simulated, extra_metadata
         FROM network_logs ${nlWhereSQL}
         ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?`,
        [...nlParams, pageSize, offset]
      );
    }

    const items: NetworkLogRecord[] = rows.map(r => {
      let meta: Record<string, unknown> | null = null;
      if (typeof r.extra_metadata === 'string') {
        try { meta = JSON.parse(r.extra_metadata); } catch (_) { meta = null; }
      }
      if (!meta && (r.bssid || r.rssi_dbm != null || r.frame_type)) {
        meta = {
          bssid: r.bssid, rssi_dbm: r.rssi_dbm, wifi_band: r.wifi_band,
          wifi_channel: r.wifi_channel, frame_type: r.frame_type,
          ap_id: r.ap_id, ssid: r.ssid, client_mac: r.client_mac,
        };
      }
      return {
        id: String(r.id),
        log_id: String(r.id),
        timestamp_utc: String(r.timestamp_utc),
        event_time: String(r.timestamp_utc),
        event_type: String(r.event_type || 'flow_record'),
        source_type: 'syslog_e1',
        source_ip: r.source_ip ? String(r.source_ip) : null,
        source_port: r.source_port != null ? Number(r.source_port) : null,
        destination_ip: r.destination_ip ? String(r.destination_ip) : null,
        destination_port: r.destination_port != null ? Number(r.destination_port) : null,
        protocol: r.protocol ? String(r.protocol) : 'TCP',
        domain: r.domain ? String(r.domain) : null,
        dns_query: r.domain ? String(r.domain) : null,
        dns_record_type: 'A',
        dns_response_code: 'NOERROR',
        ap_id: r.ap_id ? String(r.ap_id) : null,
        ssid: r.ssid ? String(r.ssid) : null,
        bssid: r.bssid ? String(r.bssid) : null,
        client_mac: r.client_mac ? String(r.client_mac) : null,
        rssi_dbm: r.rssi_dbm != null ? Number(r.rssi_dbm) : null,
        wifi_band: r.wifi_band ? String(r.wifi_band) : null,
        wifi_channel: r.wifi_channel != null ? Number(r.wifi_channel) : null,
        frame_type: r.frame_type ? String(r.frame_type) : null,
        switch_id: r.ap_id ? String(r.ap_id) : null,
        switch_port: r.wifi_channel ? `Ch${r.wifi_channel}` : null,
        vlan_id: r.wifi_band ? String(r.wifi_band) : null,
        username: '',
        authentication_result: 'SUCCESS',
        bytes_sent: Number(r.bytes_sent || 0),
        bytes_received: Number(r.bytes_received || 0),
        bytes_transferred: Number(r.bytes_sent || 0),
        packets: Number(r.packets || 1),
        packet_count: Number(r.packets || 1),
        simulated: Boolean(r.simulated),
        extra_metadata: meta,
      };
    });

    return { total, page, page_size: pageSize, items };
  }

  // Search & filter alerts by severity, status, rule_id, or source_ip
  searchAlerts(filters: {
    page?: number | string;
    page_size?: number | string;
    severity?: string;
    status?: string;
    rule_id?: string;
    source_ip?: string;
  } = {}): PaginatedResponse<Alert> {
    const page = Math.max(1, parseInt(String(filters.page || 1), 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(String(filters.page_size || 50), 10)));
    const offset = (page - 1) * pageSize;

    const where: string[] = [];
    const params: string[] = [];

    if (filters.severity && filters.severity !== 'all') {
      where.push('severity = ?');
      params.push(filters.severity.toLowerCase());
    }
    if (filters.status && filters.status !== 'all') {
      where.push('status = ?');
      params.push(filters.status.toLowerCase());
    }
    if (filters.rule_id) {
      where.push('(rule_id = ? OR rule_name LIKE ?)');
      params.push(filters.rule_id, `%${filters.rule_id}%`);
    }
    if (filters.source_ip) {
      where.push('source_ip LIKE ?');
      params.push(`%${filters.source_ip}%`);
    }

    const whereSQL = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const countRow = db.queryOne<{ total: number }>(`SELECT count(*) as total FROM alerts ${whereSQL}`, params);
    const total = countRow ? countRow.total : 0;

    const rows = db.query<Record<string, unknown>>(
      `SELECT * FROM alerts ${whereSQL} ORDER BY first_seen DESC LIMIT ? OFFSET ?`,
      [...params, pageSize, offset]
    );

    const items: Alert[] = rows.map(r => {
      let ev: Record<string, unknown> | null = null;
      if (typeof r.evidence === 'string') {
        try { ev = JSON.parse(r.evidence); } catch (_) { ev = null; }
      }
      return {
        id: String(r.alert_id || r.id),
        alert_id: String(r.alert_id || r.id),
        rule_id: String(r.rule_id),
        rule_name: String(r.rule_name),
        log_id: r.log_id ? String(r.log_id) : null,
        viewed_by: r.viewed_by ? String(r.viewed_by) : null,
        alert_time: String(r.alert_time || r.first_seen),
        first_seen: String(r.first_seen),
        last_seen: String(r.last_seen || r.first_seen),
        alert_type: String(r.alert_type || 'THREAT'),
        title: String(r.title),
        description: String(r.description || ''),
        severity: (r.severity as any) || 'medium',
        confidence: (r.confidence as any) || 'high',
        status: (r.status as any) || 'new',
        source_ip: r.source_ip ? String(r.source_ip) : null,
        destination_ip: r.destination_ip ? String(r.destination_ip) : null,
        ap_id: r.ap_id ? String(r.ap_id) : null,
        switch_id: r.ap_id ? String(r.ap_id) : null,
        event_count: Number(r.event_count || 1),
        assigned_to: r.assigned_to ? String(r.assigned_to) : null,
        simulated: Boolean(r.simulated),
        evidence: ev,
        recommended_steps: r.recommended_steps ? String(r.recommended_steps) : null,
        acknowledged_at: r.acknowledged_at ? String(r.acknowledged_at) : null,
        resolved_at: r.resolved_at ? String(r.resolved_at) : null,
        created_at: String(r.created_at || r.first_seen),
        updated_at: String(r.updated_at || r.first_seen),
      };
    });

    return { total, page, page_size: pageSize, items };
  }

  // Get single alert + audit notes
  getAlertById(alertId: string): Alert | null {
    const row = db.queryOne<Record<string, unknown>>('SELECT * FROM alerts WHERE alert_id = ? OR id = ?', [alertId, alertId]);
    if (!row) return null;

    const notes = db.query<any>(
      'SELECT author, content, created_at FROM alert_notes WHERE alert_id = ? ORDER BY created_at ASC',
      [String(row.alert_id || row.id)]
    );

    let ev: Record<string, unknown> | null = null;
    if (typeof row.evidence === 'string') {
      try { ev = JSON.parse(row.evidence); } catch (_) { ev = null; }
    }

    return {
      id: String(row.alert_id || row.id),
      alert_id: String(row.alert_id || row.id),
      rule_id: String(row.rule_id),
      rule_name: String(row.rule_name),
      log_id: row.log_id ? String(row.log_id) : null,
      viewed_by: row.viewed_by ? String(row.viewed_by) : null,
      alert_time: String(row.alert_time || row.first_seen),
      first_seen: String(row.first_seen),
      last_seen: String(row.last_seen || row.first_seen),
      alert_type: String(row.alert_type || 'THREAT'),
      title: String(row.title),
      description: String(row.description || ''),
      severity: (row.severity as any) || 'medium',
      confidence: (row.confidence as any) || 'high',
      status: (row.status as any) || 'new',
      source_ip: row.source_ip ? String(row.source_ip) : null,
      destination_ip: row.destination_ip ? String(row.destination_ip) : null,
      ap_id: row.ap_id ? String(row.ap_id) : null,
      switch_id: row.ap_id ? String(row.ap_id) : null,
      event_count: Number(row.event_count || 1),
      assigned_to: row.assigned_to ? String(row.assigned_to) : null,
      simulated: Boolean(row.simulated),
      evidence: ev,
      recommended_steps: row.recommended_steps ? String(row.recommended_steps) : null,
      notes,
      acknowledged_at: row.acknowledged_at ? String(row.acknowledged_at) : null,
      resolved_at: row.resolved_at ? String(row.resolved_at) : null,
    };
  }

  // Update alert lifecycle status: STORED -> VIEWED -> CLOSED
  async updateAlertStatus(
    alertId: string,
    updates: { status?: string; assigned_to?: string; note?: string; author?: string }
  ): Promise<Alert | null> {
    const existing = db.queryOne<Alert>('SELECT * FROM alerts WHERE alert_id = ? OR id = ?', [alertId, alertId]);
    if (!existing) return null;

    const now = new Date().toISOString();
    const id = existing.alert_id || existing.id;
    const newStatus = updates.status || existing.status;
    let acknowledgedAt = existing.acknowledged_at;
    let resolvedAt = existing.resolved_at;
    const assignedTo = updates.assigned_to !== undefined ? updates.assigned_to : existing.assigned_to;

    if (newStatus === 'acknowledged' || newStatus === 'VIEWED' || newStatus === 'investigating') {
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

    if (updates.note && updates.note.trim()) {
      const noteId = `NOTE-${Date.now()}`;
      db.execute(
        `INSERT INTO alert_notes (id, alert_id, author, content, created_at)
         VALUES (?, ?, ?, ?, ?)`,
        [noteId, id, updates.author || 'analyst', updates.note.trim(), now]
      );
    }

    return this.getAlertById(id);
  }

  // Fetch E2 window summaries stored in DB
  getWindowSummaries(limit: number = 50, sourceIp?: string): WindowSummary[] {
    const where = sourceIp ? 'WHERE source_ip LIKE ?' : '';
    const params: (string | number)[] = sourceIp ? [`%${sourceIp}%`, limit] : [limit];
    const rows = db.query<any>(
      `SELECT * FROM window_summaries ${where} ORDER BY window_end DESC LIMIT ?`,
      params
    );
    return rows.map(r => ({
      summary_id: r.summary_id,
      source_ip: r.source_ip,
      window_start: r.window_start,
      window_end: r.window_end,
      window_seconds: r.window_seconds,
      connections: r.connections,
      distinct_ports: r.distinct_ports,
      ports_list: r.ports_json ? JSON.parse(r.ports_json) : [],
      bytes: r.bytes,
      failed_connections: r.failed_connections,
      dns_queries: r.dns_queries,
      fault_counts: r.fault_counts_json ? JSON.parse(r.fault_counts_json) : {},
      formatted_summary: r.formatted_summary,
      upload_id: r.upload_id,
    }));
  }

  getUserUploads(userId: string): UserUploadRecord[] {
    return db.query<UserUploadRecord>(
      `SELECT upload_id, user_id, filename, file_size_bytes, total_rows,
              valid_events, duplicates_removed, summaries_count, alerts_count,
              processing_ms, created_at
       FROM user_uploads
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 30`,
      [userId]
    );
  }

  getUserUploadDetail(uploadId: string, userId: string) {
    const upload = db.queryOne<any>(
      'SELECT * FROM user_uploads WHERE upload_id = ? AND user_id = ?',
      [uploadId, userId]
    );
    if (!upload) return null;

    const alerts = db.query<any>(
      'SELECT * FROM user_upload_alerts WHERE upload_id = ? AND user_id = ? ORDER BY event_count DESC',
      [uploadId, userId]
    ).map(a => ({
      ...a,
      evidence: a.evidence_json ? JSON.parse(a.evidence_json) : null,
    }));

    const events = db.query<any>(
      'SELECT * FROM user_upload_events WHERE upload_id = ? AND user_id = ? ORDER BY event_time DESC LIMIT 100',
      [uploadId, userId]
    );

    return {
      upload: {
        upload_id: upload.upload_id,
        filename: upload.filename,
        file_size_bytes: upload.file_size_bytes,
        total_rows: upload.total_rows,
        valid_events: upload.valid_events,
        duplicates_removed: upload.duplicates_removed,
        summaries_count: upload.summaries_count,
        alerts_count: upload.alerts_count,
        processing_ms: upload.processing_ms,
        created_at: upload.created_at,
      },
      summaries: upload.summaries_json ? JSON.parse(upload.summaries_json) : [],
      alerts,
      events,
    };
  }
}
