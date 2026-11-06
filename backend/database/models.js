/**
 * ==============================================================================
 * JavaScript Database Models (Object-Relational Mapping Layer)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine E4: Log & Alert Management Engine
 * Engine Owner: Dardmaan Singh
 * 
 * Provides clean, type-safe JavaScript classes for:
 * - NetworkLog (Section 4.15 NETWORK_LOG entity)
 * - Alert (Section 4.15 ALERT entity)
 * - Rule (Section 4.15 RULE entity)
 * - User (Section 4.15 USER entity)
 * - Report (Section 4.15 REPORT entity)
 * - NetworkAsset, DataSource, AuditLog, AlertNote
 * ==============================================================================
 */

const crypto = require('crypto');
const uuidv4 = () => (crypto.randomUUID ? crypto.randomUUID() : 'id-' + Date.now() + '-' + Math.random().toString(36).slice(2, 9));

/**
 * 1. NetworkLog Model
 * Represents a normalized network/syslog traffic event record.
 */
class NetworkLog {
  constructor(data = {}) {
    this.log_id = data.log_id || data.id || `LOG-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    this.event_time = data.event_time || data.timestamp_utc || (data.Timestamp ? new Date(data.Timestamp).toISOString() : null) || new Date().toISOString();
    this.source_ip = data.source_ip || null;
    this.destination_ip = data.destination_ip || null;
    this.source_port = data.source_port != null ? parseInt(data.source_port, 10) : null;
    this.destination_port = data.destination_port != null ? parseInt(data.destination_port, 10) : null;
    this.protocol = (data.protocol || 'TCP').toUpperCase();
    this.packet_size = data.packet_size != null ? parseInt(data.packet_size, 10) : 0;
    this.bytes_transferred = data.bytes_transferred != null ? parseInt(data.bytes_transferred, 10) : (this.packet_size || 0);
    this.packet_count = data.packet_count != null ? parseInt(data.packet_count, 10) : 1;
    this.dns_query = data.dns_query || data.domain || null;
    this.log_type = data.log_type || 'NORMAL_TRAFFIC';
    this.event_type = data.event_type || (this.dns_query ? 'dns_query' : 'flow_record');
    this.source_type = data.source_type || 'syslog_e1';
    this.message = data.message || '';

    // Wireless IEEE 802.11 Telemetry
    this.ap_id = data.ap_id || data.Access_Point_ID_SIMULATED || null;
    this.ap_location = data.ap_location || data.AP_Location_SIMULATED || null;
    this.ssid = data.ssid || data.SSID_SIMULATED || null;
    this.bssid = data.bssid || data.BSSID_SIMULATED || null;
    this.client_mac = data.client_mac || data.Client_MAC_SIMULATED || null;
    this.source_mac = data.source_mac || data.Source_MAC_SIMULATED || null;
    this.destination_mac = data.destination_mac || data.Destination_MAC_SIMULATED || null;
    this.rssi_dbm = data.rssi_dbm != null ? parseInt(data.rssi_dbm, 10) : null;
    this.wifi_band = data.wifi_band || data.WiFi_Band_SIMULATED || null;
    this.wifi_channel = data.wifi_channel != null ? parseInt(data.wifi_channel, 10) : null;
    this.frame_type = data.frame_type || data.IEEE80211_Frame_Type_SIMULATED || null;
    this.frame_subtype = data.frame_subtype || data.IEEE80211_Frame_Subtype_SIMULATED || null;
    this.to_ds = data.to_ds === true || data.to_ds === 1 || data.IEEE80211_To_DS_SIMULATED === 'True' ? 1 : 0;
    this.from_ds = data.from_ds === true || data.from_ds === 1 || data.IEEE80211_From_DS_SIMULATED === 'True' ? 1 : 0;
    this.simulated = data.simulated !== undefined ? (data.simulated ? 1 : 0) : 1;
    
    // Assemble comprehensive metadata for payload inspection
    if (typeof data.extra_metadata === 'object' && data.extra_metadata !== null) {
      this.extra_metadata = JSON.stringify(data.extra_metadata);
    } else if (data.extra_metadata) {
      this.extra_metadata = data.extra_metadata;
    } else if (data.Data_Provenance || data.Source_Report || data.Access_Type || data.IEEE80211_Frame_Subtype_SIMULATED) {
      this.extra_metadata = JSON.stringify({
        provenance: data.Data_Provenance,
        source_report: data.Source_Report,
        source_aggregate_value: data.Source_Aggregate_Value,
        access_type: data.Access_Type,
        wireless_provenance: data.Wireless_Metadata_Provenance,
        frame_type: this.frame_type,
        frame_subtype: this.frame_subtype,
        to_ds: this.to_ds,
        from_ds: this.from_ds,
        source_mac: this.source_mac,
        destination_mac: this.destination_mac,
        bssid: this.bssid,
        rssi_dbm: this.rssi_dbm,
        wifi_band: this.wifi_band,
        wifi_channel: this.wifi_channel,
      });
    } else {
      this.extra_metadata = null;
    }

    this.created_at = data.created_at || new Date().toISOString();
  }

  /** Formats object for REST API responses (frontend compatibility) */
  toJSON() {
    let parsedMetadata = null;
    if (this.extra_metadata) {
      try { parsedMetadata = JSON.parse(this.extra_metadata); } catch (_) { parsedMetadata = this.extra_metadata; }
    }
    return {
      id: this.log_id,
      log_id: this.log_id,
      timestamp_utc: this.event_time,
      event_time: this.event_time,
      event_type: this.event_type,
      source_type: this.source_type,
      source_ip: this.source_ip,
      source_port: this.source_port,
      destination_ip: this.destination_ip,
      destination_port: this.destination_port,
      protocol: this.protocol,
      domain: this.dns_query,
      dns_query: this.dns_query,
      dns_record_type: 'A',
      dns_response_code: 'NOERROR',
      ap_id: this.ap_id,
      ap_location: this.ap_location,
      ssid: this.ssid,
      bssid: this.bssid,
      client_mac: this.client_mac,
      rssi_dbm: this.rssi_dbm,
      wifi_band: this.wifi_band,
      wifi_channel: this.wifi_channel,
      frame_type: this.frame_type,
      frame_subtype: this.frame_subtype,
      switch_id: this.ap_id,
      switch_port: this.wifi_channel ? `Ch${this.wifi_channel}` : null,
      vlan_id: this.wifi_band,
      username: '',
      authentication_result: 'SUCCESS',
      bytes_sent: this.bytes_transferred,
      bytes_received: 0,
      packets: this.packet_count,
      log_type: this.log_type,
      message: this.message,
      simulated: Boolean(this.simulated),
      extra_metadata: parsedMetadata,
    };
  }
}

/**
 * 2. Alert Model
 * Represents a security incident triggered by Engine E3 rule evaluation.
 */
class Alert {
  constructor(data = {}) {
    this.alert_id = data.alert_id || data.id || `ALT-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    this.rule_id = data.rule_id || 'R1';
    this.rule_name = data.rule_name || 'Suspicious Activity Detected';
    this.log_id = data.log_id || null;
    this.viewed_by = data.viewed_by || null;
    this.alert_time = data.alert_time || data.first_seen || new Date().toISOString();
    this.first_seen = data.first_seen || this.alert_time;
    this.last_seen = data.last_seen || this.alert_time;
    this.alert_type = data.alert_type || 'SECURITY_ALERT';
    this.title = data.title || `${this.rule_name} [${this.alert_type}]`;
    this.severity = (data.severity || 'medium').toLowerCase();
    this.confidence = (data.confidence || 'high').toLowerCase();
    this.source_ip = data.source_ip || null;
    this.destination_ip = data.destination_ip || null;
    this.ap_id = data.ap_id || null;
    this.description = data.description || '';
    // Handbook State: GENERATED, STORED, VIEWED, CLOSED (or new, acknowledged, etc.)
    this.status = data.status || 'new';
    this.event_count = data.event_count != null ? parseInt(data.event_count, 10) : 1;
    this.assigned_to = data.assigned_to || null;
    this.acknowledged_at = data.acknowledged_at || null;
    this.resolved_at = data.resolved_at || null;
    this.evidence = typeof data.evidence === 'object' && data.evidence !== null
      ? JSON.stringify(data.evidence)
      : (data.evidence || null);
    this.recommended_steps = Array.isArray(data.recommended_steps)
      ? data.recommended_steps.join('\n')
      : (data.recommended_steps || '');
    this.simulated = data.simulated !== undefined ? (data.simulated ? 1 : 0) : 1;
    this.created_at = data.created_at || new Date().toISOString();
    this.updated_at = data.updated_at || new Date().toISOString();
    this.notes = Array.isArray(data.notes) ? data.notes : [];
  }

  toJSON(includeDetails = false) {
    let parsedEvidence = null;
    if (this.evidence) {
      try { parsedEvidence = JSON.parse(this.evidence); } catch (_) { parsedEvidence = this.evidence; }
    }

    const payload = {
      id: this.alert_id,
      alert_id: this.alert_id,
      rule_id: this.rule_id,
      rule_name: this.rule_name,
      title: this.title,
      severity: this.severity,
      confidence: this.confidence,
      status: this.status,
      alert_time: this.alert_time,
      first_seen: this.first_seen,
      last_seen: this.last_seen,
      source_ip: this.source_ip,
      destination_ip: this.destination_ip,
      ap_id: this.ap_id,
      switch_id: this.ap_id,
      event_count: this.event_count,
      assigned_to: this.assigned_to,
      simulated: Boolean(this.simulated),
    };

    if (includeDetails) {
      payload.description = this.description;
      payload.evidence = parsedEvidence;
      payload.recommended_steps = this.recommended_steps;
      payload.acknowledged_at = this.acknowledged_at;
      payload.resolved_at = this.resolved_at;
      payload.notes = this.notes.map(n => ({
        author: n.author,
        content: n.content,
        created_at: n.created_at,
      }));
    }

    return payload;
  }
}

/**
 * 3. Rule Model
 * Represents detection criteria used by Engine E3.
 */
class Rule {
  constructor(data = {}) {
    this.rule_id = data.rule_id || data.id || 'R1';
    this.rule_name = data.rule_name || data.name || 'Default Rule';
    this.rule_type = data.rule_type || 'sliding_window';
    this.threshold_value = data.threshold_value != null ? parseFloat(data.threshold_value) : (data.threshold || 50);
    this.window_seconds = data.window_seconds != null ? parseInt(data.window_seconds, 10) : (data.detection_window_seconds || 60);
    this.severity = (data.severity || 'medium').toLowerCase();
    this.category = data.category || 'traffic';
    this.description = data.description || '';
    this.cooldown_seconds = data.cooldown_seconds != null ? parseInt(data.cooldown_seconds, 10) : 300;
    this.alert_count = data.alert_count != null ? parseInt(data.alert_count, 10) : 0;
    this.last_triggered = data.last_triggered || null;
    this.is_active = data.is_active !== undefined ? (data.is_active ? 1 : 0) : (data.enabled !== undefined ? (data.enabled ? 1 : 0) : 1);
    this.extra_config = typeof data.extra_config === 'object' && data.extra_config !== null
      ? JSON.stringify(data.extra_config)
      : (data.extra_config || null);
    this.created_at = data.created_at || new Date().toISOString();
    this.updated_at = data.updated_at || new Date().toISOString();
  }

  toJSON() {
    let parsedConfig = null;
    if (this.extra_config) {
      try { parsedConfig = JSON.parse(this.extra_config); } catch (_) { parsedConfig = this.extra_config; }
    }
    return {
      id: this.rule_id,
      rule_id: this.rule_id,
      name: this.rule_name,
      rule_name: this.rule_name,
      rule_type: this.rule_type,
      description: this.description,
      category: this.category,
      enabled: Boolean(this.is_active),
      is_active: Boolean(this.is_active),
      severity: this.severity,
      confidence: 'high',
      threshold: this.threshold_value,
      threshold_value: this.threshold_value,
      detection_window_seconds: this.window_seconds,
      window_seconds: this.window_seconds,
      cooldown_seconds: this.cooldown_seconds,
      alert_count: this.alert_count,
      last_triggered: this.last_triggered,
      extra_config: parsedConfig,
    };
  }
}

/**
 * 4. User Model
 * User account with role-based access control.
 */
class User {
  constructor(data = {}) {
    this.user_id = data.user_id || data.id || `USR-${Date.now()}`;
    this.username = data.username || 'admin';
    this.password_hash = data.password_hash || '';
    this.role = (data.role || 'SECURITY').toUpperCase(); // ADMIN or SECURITY
    this.full_name = data.full_name || 'SOC Analyst';
    this.email = data.email || `${this.username}@campus.edu`;
    this.is_active = data.is_active !== undefined ? (data.is_active ? 1 : 0) : 1;
    this.created_at = data.created_at || new Date().toISOString();
    this.last_login = data.last_login || null;
  }

  toJSON() {
    return {
      user_id: this.user_id,
      username: this.username,
      role: this.role,
      full_name: this.full_name,
      email: this.email,
      is_active: Boolean(this.is_active),
      created_at: this.created_at,
      last_login: this.last_login,
    };
  }
}

/**
 * 5. Report Model
 * Management reporting entity (Handbook Section 4.15).
 */
class Report {
  constructor(data = {}) {
    this.report_id = data.report_id || `REP-${Date.now()}`;
    this.generated_by = data.generated_by || 'USR-ADMIN';
    this.report_type = data.report_type || 'DAILY_TRAFFIC_SUMMARY';
    this.title = data.title || 'Campus Wireless Network Security Audit';
    this.period_start = data.period_start || new Date(Date.now() - 86400000).toISOString();
    this.period_end = data.period_end || new Date().toISOString();
    this.generated_at = data.generated_at || new Date().toISOString();
    this.summary_json = typeof data.summary_json === 'object' && data.summary_json !== null
      ? JSON.stringify(data.summary_json)
      : (data.summary_json || '{}');
  }

  toJSON() {
    let summary = {};
    try { summary = JSON.parse(this.summary_json); } catch (_) {}
    return {
      report_id: this.report_id,
      generated_by: this.generated_by,
      report_type: this.report_type,
      title: this.title,
      period_start: this.period_start,
      period_end: this.period_end,
      generated_at: this.generated_at,
      summary,
    };
  }
}

module.exports = {
  NetworkLog,
  Alert,
  Rule,
  User,
  Report,
};
