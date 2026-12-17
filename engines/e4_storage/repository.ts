/**
 * E4 Module 1: Database Repository (Writes & Transactions)
 * Saves raw structured logs, E2 window summaries, deduped fault records,
 * E3 security alerts, and user CSV upload analysis in indexed SQLite tables.
 */

import { db } from '../../src/database/db';
import {
  Alert,
  CleanTrafficEvent,
  FaultRecord,
  NetworkLogRecord,
  UserUploadRecord,
  WindowSummary,
} from '../../src/types';

export class StorageRepository {
  public logsStoredCount: number = 0;
  public summariesStoredCount: number = 0;
  public faultsStoredCount: number = 0;
  public alertsStoredCount: number = 0;

  // Store clean raw structured log record using parameterized SQL
  async storeLog(log: NetworkLogRecord): Promise<void> {
    if (!log) return;
    const now = new Date().toISOString();
    const metaStr = typeof log.extra_metadata === 'object' && log.extra_metadata !== null
      ? JSON.stringify(log.extra_metadata)
      : null;

    try {
      db.execute(
        `INSERT OR REPLACE INTO network_logs (
          log_id, id, event_time, timestamp_utc, source_ip, destination_ip,
          source_port, destination_port, protocol, packet_size, bytes_transferred,
          packet_count, dns_query, log_type, event_type, source_type, message,
          ap_id, ap_location, ssid, bssid, client_mac, source_mac, destination_mac,
          rssi_dbm, wifi_band, wifi_channel, rsrp_dbm, rsrq_db, network_gen, frame_type, frame_subtype,
          to_ds, from_ds, simulated, extra_metadata, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          log.log_id, log.id || log.log_id, log.event_time, log.timestamp_utc || log.event_time,
          log.source_ip, log.destination_ip, log.source_port, log.destination_port,
          log.protocol, log.packet_size || 0, log.bytes_transferred || log.bytes_sent || 0,
          log.packet_count || log.packets || 1, log.dns_query || log.domain, log.log_type,
          log.event_type, log.source_type || 'syslog_e1', log.message,
          log.ap_id, log.ap_location, log.ssid, log.bssid, log.client_mac,
          log.source_mac, log.destination_mac, log.rssi_dbm, log.wifi_band,
          log.wifi_channel, log.rsrp_dbm, log.rsrq_db, log.network_gen, log.frame_type, log.frame_subtype,
          log.to_ds || 0, log.from_ds || 0, log.simulated ? 1 : 0, metaStr, now,
        ]
      );
      this.logsStoredCount++;

      try {
        db.execute(
          `UPDATE data_sources
           SET events_total = events_total + 1,
               events_last_minute = events_last_minute + 1,
               last_event_at = ?
           WHERE id IN ('SRC-SYSLOG', 'SRC-SAMPLES')`,
          [now]
        );
      } catch (_) {}
    } catch (err: unknown) {
      console.error('[E4 Store Log Error]', err instanceof Error ? err.message : String(err));
    }
  }

  // Save E2 window summary batch atomically in a transaction
  async storeSummaries(summaries: WindowSummary[]): Promise<void> {
    if (!summaries || summaries.length === 0) return;
    const now = new Date().toISOString();

    db.transaction(() => {
      for (const s of summaries) {
        db.execute(
          `INSERT OR REPLACE INTO window_summaries (
            summary_id, source_ip, window_start, window_end, window_seconds,
            connections, distinct_ports, ports_json, bytes, failed_connections,
            dns_queries, fault_counts_json, formatted_summary, upload_id, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            s.summary_id, s.source_ip, s.window_start, s.window_end, s.window_seconds,
            s.connections, s.distinct_ports, JSON.stringify(s.ports_list || []),
            s.bytes, s.failed_connections, s.dns_queries, JSON.stringify(s.fault_counts || {}),
            s.formatted_summary, s.upload_id || null, now,
          ]
        );
        this.summariesStoredCount++;
      }
    });
  }

  // Save non-duplicate fault records detected by E2 modular handlers
  async storeFaults(faults: FaultRecord[], uploadId?: string | null): Promise<void> {
    if (!faults || faults.length === 0) return;
    const now = new Date().toISOString();

    db.transaction(() => {
      for (const f of faults) {
        db.execute(
          `INSERT OR IGNORE INTO fault_records (
            fault_id, event_id, timestamp, category, source_ip,
            severity, summary, worker_id, fingerprint, upload_id, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            f.fault_id, f.event_id, f.timestamp, f.category, f.source_ip,
            f.severity, f.summary, f.worker_id, f.fingerprint, uploadId || null, now,
          ]
        );
        this.faultsStoredCount++;
      }
    });
  }

  // Save E3 security alert (STORED state)
  async storeAlert(alert: Alert): Promise<void> {
    if (!alert) return;
    const now = new Date().toISOString();
    const evidenceStr = typeof alert.evidence === 'object' && alert.evidence !== null
      ? JSON.stringify(alert.evidence)
      : null;

    try {
      db.execute(
        `INSERT OR REPLACE INTO alerts (
          alert_id, id, rule_id, rule_name, log_id, viewed_by, alert_time,
          first_seen, last_seen, alert_type, title, severity, confidence,
          source_ip, destination_ip, ap_id, description, status, event_count,
          assigned_to, evidence, recommended_steps, simulated, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          alert.alert_id, alert.id || alert.alert_id, alert.rule_id, alert.rule_name,
          alert.log_id, alert.viewed_by, alert.alert_time, alert.first_seen, alert.last_seen,
          alert.alert_type, alert.title, alert.severity, alert.confidence || 'high',
          alert.source_ip, alert.destination_ip, alert.ap_id, alert.description,
          alert.status || 'new', alert.event_count || 1, alert.assigned_to,
          evidenceStr, alert.recommended_steps, alert.simulated ? 1 : 0, now, now,
        ]
      );
      this.alertsStoredCount++;
    } catch (err: unknown) {
      console.error('[E4 Store Alert Error]', err instanceof Error ? err.message : String(err));
    }
  }

  // Persist user historic CSV upload + its extracted events & alerts atomically
  async storeUserUploadAnalysis(params: {
    upload_id: string;
    user_id: string;
    filename: string;
    file_size_bytes: number;
    total_rows: number;
    clean_events: CleanTrafficEvent[];
    duplicates_removed: number;
    summaries: WindowSummary[];
    alerts: Alert[];
    processing_ms: number;
  }): Promise<UserUploadRecord> {
    const now = new Date().toISOString();

    db.transaction(() => {
      db.execute(
        `INSERT INTO user_uploads (
          upload_id, user_id, filename, file_size_bytes, total_rows,
          valid_events, duplicates_removed, summaries_count, alerts_count,
          processing_ms, summaries_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          params.upload_id, params.user_id, params.filename, params.file_size_bytes,
          params.total_rows, params.clean_events.length, params.duplicates_removed,
          params.summaries.length, params.alerts.length, params.processing_ms,
          JSON.stringify(params.summaries), now,
        ]
      );

      for (const ev of params.clean_events.slice(0, 2000)) {
        db.execute(
          `INSERT OR REPLACE INTO user_upload_events (
            event_id, upload_id, user_id, event_time, src_ip, dst_ip,
            src_port, dst_port, protocol, bytes, conn_state, log_type,
            ap_id, ssid, bssid, wifi_channel, wifi_band, rssi_dbm, rsrp_dbm, rsrq_db, network_gen,
            summary_line, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            ev.event_id, params.upload_id, params.user_id, ev.time,
            ev.src_ip, ev.dst_ip, ev.src_port, ev.dst_port,
            ev.protocol, ev.bytes, ev.conn_state, ev.log_type,
            ev.ap_id || null, ev.ssid || null, ev.bssid || null,
            ev.wifi_channel ?? null, ev.wifi_band || null, ev.rssi_dbm ?? null,
            ev.rsrp_dbm ?? null, ev.rsrq_db ?? null, ev.network_gen || null,
            ev.summary_line, now,
          ]
        );
      }

      for (const al of params.alerts) {
        db.execute(
          `INSERT OR REPLACE INTO user_upload_alerts (
            alert_id, upload_id, user_id, rule_id, rule_name, alert_type,
            severity, source_ip, title, description, event_count,
            evidence_json, recommended_steps, alert_time, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            al.alert_id, params.upload_id, params.user_id, al.rule_id, al.rule_name,
            al.alert_type, al.severity, al.source_ip, al.title, al.description || '',
            al.event_count || 1, JSON.stringify(al.evidence || {}),
            al.recommended_steps || '', al.alert_time, now,
          ]
        );
      }
    });

    db.saveImmediate();

    return {
      upload_id: params.upload_id,
      user_id: params.user_id,
      filename: params.filename,
      file_size_bytes: params.file_size_bytes,
      total_rows: params.total_rows,
      valid_events: params.clean_events.length,
      duplicates_removed: params.duplicates_removed,
      summaries_count: params.summaries.length,
      alerts_count: params.alerts.length,
      processing_ms: params.processing_ms,
      created_at: now,
    };
  }

  // Register a new asset device in 3NF network_assets table
  createAsset(body: Record<string, any>) {
    const id = String(body.id || `AST-${Date.now()}`);
    const now = new Date().toISOString();
    db.execute(
      `INSERT INTO network_assets (
        id, asset_type, name, hostname, ip_address, mac_address, vendor,
        location, description, ap_id, ssid, switch_id, switch_port, vlan_id,
        is_authorized, status, last_seen, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id, body.asset_type || 'station', body.name || 'Campus Device',
        body.hostname || null, body.ip_address || null, body.mac_address || null,
        body.vendor || null, body.location || 'Campus', body.description || null,
        body.ap_id || null, body.ssid || null, body.switch_id || null,
        body.switch_port || null, body.vlan_id || null,
        body.is_authorized !== undefined ? (body.is_authorized ? 1 : 0) : 1,
        body.status || 'online', now, now, now,
      ]
    );
    db.saveImmediate();
    return db.queryOne<any>('SELECT * FROM network_assets WHERE id = ?', [id]);
  }

  // Register user with salted PBKDF2 hash
  createUser(params: { username: string; passwordHash: string; fullName?: string; email?: string | null; role?: string }) {
    const id = `USR-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    const now = new Date().toISOString();
    db.execute(
      `INSERT INTO users (id, user_id, username, password_hash, hashed_password, role, full_name, email, is_active, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      [
        id, id, params.username, params.passwordHash, params.passwordHash,
        params.role || 'analyst', params.fullName || params.username, params.email || null, now,
      ]
    );
    db.saveImmediate();
    return {
      id,
      username: params.username,
      full_name: params.fullName || params.username,
      email: params.email || null,
      role: params.role || 'analyst',
      created_at: now,
    };
  }

  // Update detection rule state & thresholds
  updateRule(ruleId: string, body: Record<string, any>) {
    const existing = db.queryOne<any>('SELECT * FROM detection_rules WHERE rule_id = ? OR id = ?', [ruleId, ruleId]);
    if (!existing) return null;

    const now = new Date().toISOString();
    const enabled = body.enabled !== undefined ? (body.enabled ? 1 : 0) : existing.enabled;
    const severity = body.severity || existing.severity;
    const threshold = body.threshold !== undefined ? Number(body.threshold) : (existing.threshold_value ?? existing.threshold);
    const winSec = body.detection_window_seconds !== undefined
      ? Number(body.detection_window_seconds)
      : (existing.detection_window_seconds ?? existing.window_seconds ?? 60);
    const cooldown = body.cooldown_seconds !== undefined ? Number(body.cooldown_seconds) : (existing.cooldown_seconds ?? 120);

    db.execute(
      `UPDATE detection_rules
       SET enabled = ?, is_active = ?, severity = ?, threshold = ?, threshold_value = ?,
           detection_window_seconds = ?, window_seconds = ?, cooldown_seconds = ?, updated_at = ?
       WHERE rule_id = ? OR id = ?`,
      [enabled, enabled, severity, threshold, threshold, winSec, winSec, cooldown, now, ruleId, ruleId]
    );
    db.saveImmediate();

    const updated = db.queryOne<any>('SELECT * FROM detection_rules WHERE rule_id = ? OR id = ?', [ruleId, ruleId]);
    return {
      id: updated.rule_id || updated.id,
      rule_id: updated.rule_id || updated.id,
      name: updated.rule_name || updated.name,
      enabled: Boolean(updated.enabled !== undefined ? updated.enabled : updated.is_active),
      severity: updated.severity,
      threshold: updated.threshold_value != null ? updated.threshold_value : updated.threshold,
      detection_window_seconds: updated.detection_window_seconds || updated.window_seconds || 60,
      cooldown_seconds: updated.cooldown_seconds || 120,
    };
  }
}
