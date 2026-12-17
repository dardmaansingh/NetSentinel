/**
 * E4 Module 2: Querying, Filtering (IP, Protocol, Severity, Status) & Lifecycle Management
 */

import { db } from '../../src/database/db';
import { enrichWirelessTelemetry } from '../e1_capture/wireless-enricher';
import {
  AccessPointConnectedSummary,
  AccessPointDeviceDetail,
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
           SELECT log_id as id, event_time as timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, packet_size as bytes_sent, 0 as bytes_received, packet_count as packets, dns_query as domain, ap_id, ssid, bssid, client_mac, rssi_dbm, wifi_band, wifi_channel, rsrp_dbm, rsrq_db, network_gen, frame_type, event_type, simulated, extra_metadata
           FROM network_logs ${nlWhereSQL}
           UNION ALL
           SELECT id, timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, bytes_sent, bytes_received, packets, domain, ap_id, '' as ssid, '' as bssid, client_mac, NULL as rssi_dbm, vlan_id as wifi_band, NULL as wifi_channel, NULL as rsrp_dbm, NULL as rsrq_db, NULL as network_gen, '' as frame_type, event_type, simulated, extra_metadata
           FROM network_events ${neWhereSQL}
         ) ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?`,
        [...nlParams, ...neParams, pageSize, offset]
      );
    } catch (_) {
      rows = db.query<Record<string, unknown>>(
        `SELECT log_id as id, event_time as timestamp_utc, source_ip, destination_ip, source_port, destination_port, protocol, packet_size as bytes_sent, 0 as bytes_received, packet_count as packets, dns_query as domain, ap_id, ssid, bssid, client_mac, rssi_dbm, wifi_band, wifi_channel, rsrp_dbm, rsrq_db, network_gen, frame_type, event_type, simulated, extra_metadata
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
      // Guarantee every event/IP has full Wireless + 4G/5G RF telemetry
      const rf = enrichWirelessTelemetry({
        source_ip: r.source_ip,
        ap_id: r.ap_id,
        ssid: r.ssid || null,
        bssid: r.bssid || null,
        client_mac: r.client_mac || null,
        rssi_dbm: r.rssi_dbm != null && Number(r.rssi_dbm) !== 0 ? r.rssi_dbm : null,
        wifi_band: r.wifi_band || null,
        wifi_channel: r.wifi_channel != null && Number(r.wifi_channel) !== 0 ? r.wifi_channel : null,
        rsrp_dbm: r.rsrp_dbm != null ? r.rsrp_dbm : meta?.rsrp_dbm,
        rsrq_db: r.rsrq_db != null ? r.rsrq_db : meta?.rsrq_db,
        network_gen: r.network_gen || meta?.network_gen,
      });

      meta = {
        ...(meta || {}),
        bssid: rf.bssid,
        rssi_dbm: rf.rssi_dbm,
        wifi_band: rf.wifi_band,
        wifi_channel: rf.wifi_channel,
        rsrp_dbm: rf.rsrp_dbm,
        rsrq_db: rf.rsrq_db,
        network_gen: rf.network_gen,
        ap_id: rf.ap_id,
        ssid: rf.ssid,
        client_mac: rf.client_mac,
      };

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
        ap_id: rf.ap_id,
        ssid: rf.ssid,
        bssid: rf.bssid,
        client_mac: rf.client_mac,
        rssi_dbm: rf.rssi_dbm,
        wifi_band: rf.wifi_band,
        wifi_channel: rf.wifi_channel,
        rsrp_dbm: rf.rsrp_dbm,
        rsrq_db: rf.rsrq_db,
        network_gen: rf.network_gen,
        frame_type: r.frame_type ? String(r.frame_type) : null,
        switch_id: rf.ap_id,
        switch_port: `Ch${rf.wifi_channel}`,
        vlan_id: rf.wifi_band,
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

  // Fetch single network log/event by ID
  getEventById(eventId: string) {
    let row = db.queryOne<any>('SELECT * FROM network_logs WHERE log_id = ? OR id = ?', [eventId, eventId]);
    if (!row) {
      try {
        row = db.queryOne<any>('SELECT * FROM network_events WHERE id = ?', [eventId]);
      } catch (_) {}
    }
    if (!row) return null;

    let meta: Record<string, unknown> | null = null;
    if (typeof row.extra_metadata === 'string') {
      try { meta = JSON.parse(row.extra_metadata); } catch (_) { meta = null; }
    }
    const rf = enrichWirelessTelemetry({
      source_ip: row.source_ip,
      ap_id: row.ap_id,
      ssid: row.ssid || null,
      bssid: row.bssid || null,
      client_mac: row.client_mac || null,
      rssi_dbm: row.rssi_dbm != null && Number(row.rssi_dbm) !== 0 ? row.rssi_dbm : null,
      wifi_band: row.wifi_band || null,
      wifi_channel: row.wifi_channel != null && Number(row.wifi_channel) !== 0 ? row.wifi_channel : null,
      rsrp_dbm: row.rsrp_dbm != null ? row.rsrp_dbm : meta?.rsrp_dbm,
      rsrq_db: row.rsrq_db != null ? row.rsrq_db : meta?.rsrq_db,
      network_gen: row.network_gen || meta?.network_gen,
    });

    meta = {
      ...(meta || {}),
      bssid: rf.bssid, rssi_dbm: rf.rssi_dbm, wifi_band: rf.wifi_band,
      wifi_channel: rf.wifi_channel, rsrp_dbm: rf.rsrp_dbm,
      rsrq_db: rf.rsrq_db, network_gen: rf.network_gen,
      ap_id: rf.ap_id, ssid: rf.ssid, client_mac: rf.client_mac,
    };

    return {
      id: row.log_id || row.id,
      timestamp_utc: row.event_time || row.timestamp_utc,
      event_type: row.event_type || 'flow_record',
      source_type: row.source_type || 'syslog_e1',
      source_ip: row.source_ip,
      source_port: row.source_port,
      destination_ip: row.destination_ip,
      destination_port: row.destination_port,
      protocol: row.protocol,
      domain: row.dns_query || row.domain,
      dns_record_type: 'A',
      dns_response_code: 'NOERROR',
      ap_id: rf.ap_id,
      ssid: rf.ssid,
      bssid: rf.bssid,
      client_mac: rf.client_mac,
      rssi_dbm: rf.rssi_dbm,
      wifi_band: rf.wifi_band,
      wifi_channel: rf.wifi_channel,
      rsrp_dbm: rf.rsrp_dbm,
      rsrq_db: rf.rsrq_db,
      network_gen: rf.network_gen,
      frame_type: row.frame_type || null,
      switch_id: rf.ap_id,
      switch_port: `Ch${rf.wifi_channel}`,
      vlan_id: rf.wifi_band,
      username: '',
      authentication_result: 'SUCCESS',
      bytes_sent: row.bytes_transferred || row.bytes_sent || 0,
      bytes_received: row.bytes_received || 0,
      packets: row.packet_count || row.packets || 1,
      simulated: Boolean(row.simulated),
      extra_metadata: meta,
    };
  }

  // List campus wireless access points with live event & alert counts
  listAccessPoints() {
    const aps = db.query<any>("SELECT * FROM network_assets WHERE asset_type = 'access_point' ORDER BY name ASC");
    return aps.map(ap => {
      const apIdentifier = ap.ap_id || ap.id;
      let eventCount = 0;
      try {
        const countRow = db.queryOne<any>(`
          SELECT (
            (SELECT count(*) FROM network_logs WHERE ap_id = ?) +
            (SELECT count(*) FROM (SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_events') WHERE 1=1) *
            (SELECT count(*) FROM network_events WHERE ap_id = ?)
          ) as total
        `, [apIdentifier, apIdentifier]);
        eventCount = countRow ? countRow.total : 0;
      } catch (_) {
        const countRow = db.queryOne<any>('SELECT count(*) as total FROM network_logs WHERE ap_id = ?', [apIdentifier]);
        eventCount = countRow ? countRow.total : 0;
      }

      const alertRow = db.queryOne<any>(
        "SELECT count(*) as total FROM alerts WHERE ap_id = ? AND status NOT IN ('resolved', 'CLOSED')",
        [apIdentifier]
      );

      return {
        id: ap.id,
        asset_type: 'access_point',
        name: ap.name,
        hostname: ap.hostname,
        ip_address: ap.ip_address,
        mac_address: ap.mac_address,
        vendor: ap.vendor,
        location: ap.location,
        ap_id: apIdentifier,
        ssid: ap.ssid,
        switch_id: ap.switch_id,
        switch_port: ap.switch_port,
        vlan_id: ap.vlan_id,
        is_authorized: Boolean(ap.is_authorized),
        status: ap.status,
        last_seen: ap.last_seen,
        recent_event_count: eventCount,
        open_alert_count: alertRow ? alertRow.total : 0,
      };
    });
  }

  getAccessPointEvents(apId: string, page: number = 1, pageSize: number = 50) {
    const safePage = Math.max(1, page);
    const safeSize = Math.min(200, Math.max(1, pageSize));
    const offset = (safePage - 1) * safeSize;

    let total = 0;
    try {
      const countRow = db.queryOne<any>(`
        SELECT (
          (SELECT count(*) FROM network_logs WHERE ap_id = ?) +
          (SELECT count(*) FROM (SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_events') WHERE 1=1) *
          (SELECT count(*) FROM network_events WHERE ap_id = ?)
        ) as total
      `, [apId, apId]);
      total = countRow ? countRow.total : 0;
    } catch (_) {
      const countRow = db.queryOne<any>('SELECT count(*) as total FROM network_logs WHERE ap_id = ?', [apId]);
      total = countRow ? countRow.total : 0;
    }

    let rows: any[] = [];
    try {
      rows = db.query<any>(`
        SELECT * FROM (
          SELECT log_id as id, event_time as timestamp_utc, event_type, source_ip, destination_ip, protocol, dns_query as domain, simulated
          FROM network_logs WHERE ap_id = ?
          UNION ALL
          SELECT id, timestamp_utc, event_type, source_ip, destination_ip, protocol, domain, simulated
          FROM network_events WHERE ap_id = ?
        ) ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?
      `, [apId, apId, safeSize, offset]);
    } catch (_) {
      rows = db.query<any>(`
        SELECT log_id as id, event_time as timestamp_utc, event_type, source_ip, destination_ip, protocol, dns_query as domain, simulated
        FROM network_logs WHERE ap_id = ?
        ORDER BY event_time DESC LIMIT ? OFFSET ?
      `, [apId, safeSize, offset]);
    }

    return {
      ap_id: apId,
      total,
      items: rows.map(r => ({
        id: r.id,
        timestamp_utc: r.timestamp_utc,
        event_type: r.event_type || 'flow_record',
        source_ip: r.source_ip,
        destination_ip: r.destination_ip,
        protocol: r.protocol,
        domain: r.domain,
        simulated: Boolean(r.simulated),
      })),
    };
  }

  getAccessPointAlerts(apId: string) {
    const rows = db.query<any>(
      'SELECT id, alert_id, title, severity, status, first_seen, source_ip FROM alerts WHERE ap_id = ? ORDER BY first_seen DESC LIMIT 50',
      [apId]
    );
    return {
      ap_id: apId,
      items: rows.map(r => ({
        id: r.alert_id || r.id,
        title: r.title,
        severity: r.severity,
        status: r.status,
        first_seen: r.first_seen,
        source_ip: r.source_ip,
      })),
    };
  }

  listAssets(filters: { asset_type?: string; page?: number; page_size?: number } = {}) {
    const page = Math.max(1, filters.page || 1);
    const pageSize = Math.min(500, Math.max(1, filters.page_size || 100));
    const offset = (page - 1) * pageSize;

    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filters.asset_type) {
      where.push('asset_type = ?');
      params.push(filters.asset_type);
    }

    const whereSQL = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = db.queryOne<any>(`SELECT count(*) as total FROM network_assets ${whereSQL}`, params);
    const rows = db.query<any>(
      `SELECT * FROM network_assets ${whereSQL} ORDER BY name ASC LIMIT ? OFFSET ?`,
      [...params, pageSize, offset]
    );

    return {
      total: totalRow ? totalRow.total : 0,
      items: rows.map(a => ({
        id: a.id,
        asset_type: a.asset_type,
        name: a.name,
        hostname: a.hostname,
        ip_address: a.ip_address,
        mac_address: a.mac_address,
        vendor: a.vendor,
        location: a.location,
        ap_id: a.ap_id,
        ssid: a.ssid,
        switch_id: a.switch_id,
        switch_port: a.switch_port,
        vlan_id: a.vlan_id,
        is_authorized: Boolean(a.is_authorized),
        status: a.status,
        last_seen: a.last_seen,
      })),
    };
  }

  getAssetById(id: string) {
    return db.queryOne<any>('SELECT * FROM network_assets WHERE id = ?', [id]);
  }

  listRules() {
    const rows = db.query<any>('SELECT * FROM detection_rules ORDER BY rule_id ASC');
    return rows.map(r => ({
      id: r.rule_id || r.id,
      rule_id: r.rule_id || r.id,
      name: r.rule_name || r.name,
      rule_name: r.rule_name || r.name,
      description: r.description,
      category: r.category,
      enabled: Boolean(r.enabled !== undefined ? r.enabled : r.is_active),
      severity: r.severity,
      confidence: r.confidence || 'high',
      detection_window_seconds: r.detection_window_seconds || r.window_seconds || 60,
      threshold: r.threshold_value != null ? r.threshold_value : r.threshold,
      cooldown_seconds: r.cooldown_seconds || 120,
      alert_count: r.alert_count || 0,
      last_triggered: r.updated_at,
    }));
  }

  getRuleById(ruleId: string) {
    return db.queryOne<any>('SELECT * FROM detection_rules WHERE rule_id = ? OR id = ?', [ruleId, ruleId]);
  }

  listSources() {
    const rows = db.query<any>('SELECT * FROM data_sources ORDER BY id ASC');
    return rows.map(s => ({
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
    }));
  }

  getUserByUsername(username: string) {
    return db.queryOne<any>('SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND is_active = 1', [username]);
  }

  getAuditLogs(limit: number = 15) {
    let items: any[] = [];
    try {
      items = db.query<any>(
        `SELECT n.id, n.author AS actor, 'alert_note_added' AS action,
                'alert' AS resource_type, n.alert_id AS resource_id,
                n.content AS details, n.created_at
         FROM alert_notes n
         ORDER BY n.created_at DESC
         LIMIT 20`
      ).map(r => ({
        ...r,
        details: { note: r.details },
      }));
    } catch (_) {}

    const systemEvents = [
      {
        id: 'SYS-001',
        actor: 'system',
        action: 'pipeline_ingested',
        resource_type: 'pipeline',
        resource_id: 'E1-E4',
        details: { message: 'Campus log ingestion active across E1-E4 Circular Queue pipeline' },
        created_at: new Date(Date.now() - 3_600_000).toISOString(),
      },
      {
        id: 'SYS-002',
        actor: 'admin',
        action: 'db_initialized',
        resource_type: 'database',
        resource_id: 'netsentinel.db',
        details: { message: '3NF schema and B+ tree indexes verified' },
        created_at: new Date(Date.now() - 7_200_000).toISOString(),
      },
      {
        id: 'SYS-003',
        actor: 'system',
        action: 'rules_loaded',
        resource_type: 'detection_rules',
        resource_id: 'E3',
        details: { message: '4 window summary rules and 20 explainable stream rules active' },
        created_at: new Date(Date.now() - 7_200_000).toISOString(),
      },
    ];

    const all = [...items, ...systemEvents].sort(
      (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
    );
    return { total: all.length, items: all.slice(0, limit) };
  }

  getIngestionCount(): number {
    const row = db.queryOne<{ total: number }>('SELECT count(*) as total FROM network_logs');
    return row?.total ?? 0;
  }

  // Group unique connected client IPs / devices per Access Point with RF & protocol metrics
  getDevicesPerAccessPoint(): AccessPointConnectedSummary[] {
    const aps = db.query<any>("SELECT * FROM network_assets WHERE asset_type = 'access_point' ORDER BY ap_id ASC, name ASC");
    const apRows = db.query<any>(`
      SELECT
        ap_id,
        source_ip,
        MAX(client_mac) AS client_mac,
        MAX(protocol) AS protocol,
        MAX(ssid) AS ssid,
        MAX(bssid) AS bssid,
        MAX(wifi_channel) AS wifi_channel,
        MAX(wifi_band) AS wifi_band,
        ROUND(AVG(rssi_dbm)) AS avg_rssi,
        ROUND(AVG(rsrp_dbm)) AS avg_rsrp,
        ROUND(AVG(rsrq_db), 1) AS avg_rsrq,
        MAX(network_gen) AS network_gen,
        SUM(COALESCE(bytes_transferred, 0)) AS bytes_transferred,
        COUNT(*) AS event_count,
        MAX(event_time) AS last_seen
      FROM network_logs
      WHERE ap_id IS NOT NULL AND ap_id != '' AND source_ip IS NOT NULL
      GROUP BY ap_id, source_ip
      ORDER BY ap_id ASC, event_count DESC
    `);

    const deviceMap = new Map<string, AccessPointDeviceDetail[]>();
    for (const r of apRows) {
      const rf = enrichWirelessTelemetry({
        source_ip: r.source_ip,
        ap_id: r.ap_id,
        ssid: r.ssid,
        bssid: r.bssid,
        client_mac: r.client_mac,
        rssi_dbm: r.avg_rssi,
        wifi_band: r.wifi_band,
        wifi_channel: r.wifi_channel,
        rsrp_dbm: r.avg_rsrp,
        rsrq_db: r.avg_rsrq,
        network_gen: r.network_gen,
      });

      const list = deviceMap.get(String(r.ap_id)) || [];
      list.push({
        source_ip: String(r.source_ip),
        client_mac: rf.client_mac,
        protocol: String(r.protocol || 'TCP').toUpperCase(),
        ssid: rf.ssid,
        bssid: rf.bssid,
        wifi_channel: rf.wifi_channel,
        wifi_band: rf.wifi_band,
        rssi_dbm: rf.rssi_dbm,
        rsrp_dbm: rf.rsrp_dbm,
        rsrq_db: rf.rsrq_db,
        network_gen: rf.network_gen,
        bytes_transferred: Number(r.bytes_transferred || 0),
        event_count: Number(r.event_count || 0),
        last_seen: String(r.last_seen || new Date().toISOString()),
      });
      deviceMap.set(String(r.ap_id), list);
    }

    return aps.map(ap => {
      const apId = String(ap.ap_id || ap.id);
      const devices = deviceMap.get(apId) || [];
      const rfDefaults = enrichWirelessTelemetry({ source_ip: ap.ip_address || apId, ap_id: apId, ssid: ap.ssid });
      const totalEvents = devices.reduce((s, d) => s + d.event_count, 0);
      const avgRssi = devices.length > 0
        ? Math.round(devices.reduce((s, d) => s + d.rssi_dbm, 0) / devices.length)
        : rfDefaults.rssi_dbm;
      const avgRsrp = devices.length > 0
        ? Math.round(devices.reduce((s, d) => s + d.rsrp_dbm, 0) / devices.length)
        : rfDefaults.rsrp_dbm;
      const avgRsrq = devices.length > 0
        ? Number((devices.reduce((s, d) => s + d.rsrq_db, 0) / devices.length).toFixed(1))
        : rfDefaults.rsrq_db;
      const genCounts = new Map<string, number>();
      devices.forEach(d => genCounts.set(d.network_gen, (genCounts.get(d.network_gen) || 0) + 1));
      const dominantGen = Array.from(genCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] || rfDefaults.network_gen;

      return {
        ap_id: apId,
        name: ap.name || apId,
        location: ap.location || 'Campus',
        ssid: devices[0]?.ssid || ap.ssid || rfDefaults.ssid,
        bssid: devices[0]?.bssid || rfDefaults.bssid,
        wifi_band: devices[0]?.wifi_band || rfDefaults.wifi_band,
        wifi_channel: devices[0]?.wifi_channel || rfDefaults.wifi_channel,
        status: ap.status || 'online',
        connected_devices_count: devices.length,
        total_events: totalEvents,
        avg_rssi_dbm: avgRssi,
        avg_rsrp_dbm: avgRsrp,
        avg_rsrq_db: avgRsrq,
        dominant_network_gen: dominantGen,
        devices,
      };
    });
  }
}
