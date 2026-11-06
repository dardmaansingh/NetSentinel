/**
 * ==============================================================================
 * Wireless Network Traffic Monitoring and Rule-Based Alerting System
 * Database Model Schema (Academic Handbook Specification - Section 4.15)
 * ==============================================================================
 * Engine E4: Log & Alert Management Engine
 * Engine Owner: Dardmaan Singh (Student D)
 * 
 * Based on the Entity-Relationship (ER) Diagram:
 * - RULE (rule_id PK) ---------[triggers]---------> ALERT (alert_id PK)
 * - NETWORK_LOG (log_id PK) ---[causes]------------> ALERT
 * - USER (user_id PK) ---------[views]-------------> ALERT
 * - USER (user_id PK) ---------[generates]---------> REPORT (report_id PK)
 * 
 * Schema Improvements for Wireless & IEEE 802.11 Telemetry:
 * 1. NETWORK_LOG enhanced with 802.11 wireless frames: SSID, BSSID, Client MAC,
 *    AP ID, AP Location, RSSI (dBm), WiFi Band, Channel, Frame Type & Subtype.
 * 2. ALERT enhanced with lifecycle status (GENERATED -> STORED -> VIEWED -> CLOSED),
 *    confidence level, evidence JSON payload, and SOC remediation steps.
 * 3. B+ Tree indexing on high-cardinality query columns (event_time, source_ip,
 *    ap_id, severity, status) for sub-millisecond retrieval under large log volume.
 * ==============================================================================
 */

const SCHEMA_DEFINITIONS = {
  /**
   * 1. NETWORK_LOG Table
   * Stores every captured & normalized wireless/wired network traffic event.
   * Feeds Engine E2 (Log Processing), Engine E3 (Rule Engine), and Engine E4 (Storage).
   */
  NETWORK_LOG: {
    tableName: 'network_logs',
    primaryKey: 'log_id',
    columns: {
      log_id: {
        type: 'TEXT',
        primaryKey: true,
        nullable: false,
        description: 'Unique event identifier (UUID or log ID)',
      },
      event_time: {
        type: 'TEXT',
        nullable: false,
        indexed: true,
        description: 'ISO-8601 UTC timestamp of packet capture / event occurrence',
      },
      source_ip: {
        type: 'TEXT',
        nullable: true,
        indexed: true,
        description: 'IPv4/IPv6 source address of transmitting host',
      },
      destination_ip: {
        type: 'TEXT',
        nullable: true,
        indexed: true,
        description: 'IPv4/IPv6 destination address of receiving host',
      },
      source_port: {
        type: 'INTEGER',
        nullable: true,
        description: 'Source transport layer port (TCP/UDP)',
      },
      destination_port: {
        type: 'INTEGER',
        nullable: true,
        indexed: true,
        description: 'Destination transport layer port (TCP/UDP/DNS 53/HTTP 80/HTTPS 443)',
      },
      protocol: {
        type: 'TEXT',
        nullable: true,
        description: 'Transport/Network protocol: TCP, UDP, ICMP',
      },
      packet_size: {
        type: 'INTEGER',
        nullable: true,
        defaultValue: 0,
        description: 'Size of network packet or payload in bytes',
      },
      bytes_transferred: {
        type: 'INTEGER',
        nullable: true,
        defaultValue: 0,
        description: 'Total volume of bytes transferred in the session',
      },
      packet_count: {
        type: 'INTEGER',
        nullable: true,
        defaultValue: 1,
        description: 'Number of packets counted in this event burst',
      },
      dns_query: {
        type: 'TEXT',
        nullable: true,
        description: 'Queried domain name for DNS resolution events (e.g. windowsupdate.com)',
      },
      log_type: {
        type: 'TEXT',
        nullable: true,
        defaultValue: 'NORMAL_TRAFFIC',
        description: 'Log classification: HIGH_TRAFFIC, DNS_ACTIVITY, PORT_SCAN_SIMULATION',
      },
      event_type: {
        type: 'TEXT',
        nullable: true,
        defaultValue: 'flow_record',
        description: 'Event taxonomy: flow_record, dns_query, auth_attempt, wireless_probe, syslog_entry',
      },
      source_type: {
        type: 'TEXT',
        nullable: true,
        defaultValue: 'syslog_e1',
        description: 'Telemetry ingest origin: syslog_e1, zeek, sophos_firewall, wireless_ap',
      },
      message: {
        type: 'TEXT',
        nullable: true,
        description: 'Original raw or RFC 5424 syslog formatted message string',
      },
      // ── Wireless & IEEE 802.11 Demonstration Telemetry ──────────────────────
      ap_id: {
        type: 'TEXT',
        nullable: true,
        indexed: true,
        description: 'Access Point ID (e.g., AP-LIB-01, AP-ACA-15, AP-COM-04)',
      },
      ap_location: {
        type: 'TEXT',
        nullable: true,
        description: 'Campus physical location: Library, Academic-Block-A, Computer-Lab, Hostel-Block',
      },
      ssid: {
        type: 'TEXT',
        nullable: true,
        description: 'Wireless Service Set Identifier (e.g. Engineering-Lab-WiFi, Campus-WiFi-Student)',
      },
      bssid: {
        type: 'TEXT',
        nullable: true,
        description: 'Basic Service Set Identifier / AP Radio MAC (e.g. 4E:CE:AD:65:28:56)',
      },
      client_mac: {
        type: 'TEXT',
        nullable: true,
        description: 'Station / Client MAC Address (e.g. CA:69:18:41:5E:03)',
      },
      source_mac: {
        type: 'TEXT',
        nullable: true,
        description: 'Source L2 MAC address',
      },
      destination_mac: {
        type: 'TEXT',
        nullable: true,
        description: 'Destination L2 MAC address',
      },
      rssi_dbm: {
        type: 'INTEGER',
        nullable: true,
        description: 'Received Signal Strength Indicator in dBm (-30 to -90 dBm)',
      },
      wifi_band: {
        type: 'TEXT',
        nullable: true,
        description: 'Operating radio band: 2.4GHz, 5GHz, 6GHz',
      },
      wifi_channel: {
        type: 'INTEGER',
        nullable: true,
        description: 'WiFi RF Channel (1, 6, 11 for 2.4GHz; 36, 40, 48, 149 for 5GHz)',
      },
      frame_type: {
        type: 'TEXT',
        nullable: true,
        description: 'IEEE 802.11 Frame Type: Management, Control, Data',
      },
      frame_subtype: {
        type: 'TEXT',
        nullable: true,
        description: 'IEEE 802.11 Subtype: Beacon, Probe Request, Probe Response, Association, ACK, Block Ack, QoS Data',
      },
      to_ds: {
        type: 'INTEGER',
        nullable: true,
        defaultValue: 0,
        description: '802.11 Distribution System To-DS flag (0 = false, 1 = true)',
      },
      from_ds: {
        type: 'INTEGER',
        nullable: true,
        defaultValue: 0,
        description: '802.11 Distribution System From-DS flag (0 = false, 1 = true)',
      },
      simulated: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 1,
        description: 'Flag indicating simulated / testbed telemetry provenance',
      },
      extra_metadata: {
        type: 'TEXT',
        nullable: true,
        description: 'JSON serialized supplemental telemetry & provenance headers',
      },
      created_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Record insertion timestamp',
      },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_network_logs_time ON network_logs(event_time DESC)',
      'CREATE INDEX IF NOT EXISTS idx_network_logs_src ON network_logs(source_ip)',
      'CREATE INDEX IF NOT EXISTS idx_network_logs_ap ON network_logs(ap_id)',
      'CREATE INDEX IF NOT EXISTS idx_network_logs_type ON network_logs(log_type)',
    ],
  },

  /**
   * 2. RULE Table
   * Stores configurable threat detection rules evaluated by Engine E3.
   */
  RULE: {
    tableName: 'detection_rules',
    primaryKey: 'rule_id',
    columns: {
      rule_id: {
        type: 'TEXT',
        primaryKey: true,
        nullable: false,
        description: 'Rule identifier: R1, R2, R3 or RULE-001 ... RULE-010',
      },
      rule_name: {
        type: 'TEXT',
        nullable: false,
        description: 'Human-readable rule name',
      },
      rule_type: {
        type: 'TEXT',
        nullable: false,
        defaultValue: 'sliding_window',
        description: 'Algorithmic mechanism: threshold, sliding_window, pattern, port_scan',
      },
      threshold_value: {
        type: 'REAL',
        nullable: true,
        description: 'Detection numeric trigger limit (e.g. 50 queries, 20 distinct ports, 100 MB)',
      },
      window_seconds: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 60,
        description: 'Sliding observation window duration in seconds (W = 60s)',
      },
      severity: {
        type: 'TEXT',
        nullable: false,
        defaultValue: 'medium',
        description: 'Alert severity level: critical, high, medium, low, informational',
      },
      category: {
        type: 'TEXT',
        nullable: true,
        defaultValue: 'traffic',
        description: 'Rule taxonomy: traffic, dns, network, auth, wireless, flow',
      },
      description: {
        type: 'TEXT',
        nullable: true,
        description: 'Detailed explanation of threat indicator and attack vector',
      },
      cooldown_seconds: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 300,
        description: 'Suppress duplicate alert window for same rule & source IP',
      },
      alert_count: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 0,
        description: 'Total number of alerts triggered by this rule',
      },
      last_triggered: {
        type: 'TEXT',
        nullable: true,
        description: 'Timestamp of most recent alert activation',
      },
      is_active: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 1,
        description: 'Rule activation status: 1 = Active / Enabled, 0 = Disabled',
      },
      extra_config: {
        type: 'TEXT',
        nullable: true,
        description: 'JSON encoded custom parameter overrides',
      },
      created_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Rule registration timestamp',
      },
      updated_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Rule last modified timestamp',
      },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_rules_active ON detection_rules(is_active)',
      'CREATE INDEX IF NOT EXISTS idx_rules_severity ON detection_rules(severity)',
    ],
  },

  /**
   * 3. ALERT Table
   * Stores alerts generated by Engine E3 when rules match suspicious patterns.
   * Tracks full Alert Lifecycle from State Diagram (Section 4.16):
   * GENERATED -> STORED -> VIEWED -> CLOSED
   */
  ALERT: {
    tableName: 'alerts',
    primaryKey: 'alert_id',
    columns: {
      alert_id: {
        type: 'TEXT',
        primaryKey: true,
        nullable: false,
        description: 'Unique alert identifier (e.g. ALT-20261105-001 or UUID)',
      },
      rule_id: {
        type: 'TEXT',
        nullable: false,
        references: 'detection_rules(rule_id)',
        description: 'Foreign key to triggering detection rule',
      },
      rule_name: {
        type: 'TEXT',
        nullable: false,
        description: 'Denormalized rule name for fast dashboard rendering',
      },
      log_id: {
        type: 'TEXT',
        nullable: true,
        references: 'network_logs(log_id)',
        description: 'Foreign key to the primary causative network log record',
      },
      viewed_by: {
        type: 'TEXT',
        nullable: true,
        references: 'users(user_id)',
        description: 'Foreign key to the SOC analyst or Admin who opened the alert',
      },
      alert_time: {
        type: 'TEXT',
        nullable: false,
        indexed: true,
        description: 'Timestamp when alert was generated (Section 4.15 field)',
      },
      first_seen: {
        type: 'TEXT',
        nullable: false,
        description: 'Timestamp of first detected matching packet in the burst',
      },
      last_seen: {
        type: 'TEXT',
        nullable: false,
        description: 'Timestamp of most recent detected packet in the burst',
      },
      alert_type: {
        type: 'TEXT',
        nullable: false,
        description: 'Alert classification: HIGH_TRAFFIC, HIGH_DNS_ACTIVITY, PORT_SCAN, etc.',
      },
      title: {
        type: 'TEXT',
        nullable: false,
        description: 'Summary heading displayed on SOC dashboard table',
      },
      severity: {
        type: 'TEXT',
        nullable: false,
        indexed: true,
        description: 'Severity level: critical, high, medium, low, informational',
      },
      confidence: {
        type: 'TEXT',
        nullable: false,
        defaultValue: 'high',
        description: 'Confidence rating: high, medium, low',
      },
      source_ip: {
        type: 'TEXT',
        nullable: true,
        indexed: true,
        description: 'Source IP address responsible for the suspicious activity',
      },
      destination_ip: {
        type: 'TEXT',
        nullable: true,
        description: 'Target IP address or scanned host',
      },
      ap_id: {
        type: 'TEXT',
        nullable: true,
        indexed: true,
        description: 'Access Point ID where the wireless client was associated',
      },
      description: {
        type: 'TEXT',
        nullable: true,
        description: 'Technical narrative describing the detected anomaly',
      },
      status: {
        type: 'TEXT',
        nullable: false,
        defaultValue: 'GENERATED',
        indexed: true,
        description: 'Alert lifecycle status: GENERATED, STORED, VIEWED, CLOSED (or new, acknowledged, investigating, resolved)',
      },
      event_count: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 1,
        description: 'Total number of correlated log events participating in this alert',
      },
      assigned_to: {
        type: 'TEXT',
        nullable: true,
        description: 'Investigating SOC analyst or security engineer',
      },
      acknowledged_at: {
        type: 'TEXT',
        nullable: true,
        description: 'Timestamp when analyst acknowledged investigation',
      },
      resolved_at: {
        type: 'TEXT',
        nullable: true,
        description: 'Timestamp when alert was mitigated and closed',
      },
      evidence: {
        type: 'TEXT',
        nullable: true,
        description: 'JSON object with packet samples, scanned port list, or DNS domains',
      },
      recommended_steps: {
        type: 'TEXT',
        nullable: true,
        description: 'Actionable SOC response and mitigation guidelines',
      },
      simulated: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 1,
        description: 'Provenance flag: 1 = synthetic/demonstration, 0 = authentic',
      },
      created_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Record insertion timestamp',
      },
      updated_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Record update timestamp',
      },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(alert_time DESC)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(source_ip)',
      'CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id)',
    ],
  },

  /**
   * 4. USER Table
   * Authentication and Role-Based Access Control (RBAC) for Network Admin and Security Team.
   */
  USER: {
    tableName: 'users',
    primaryKey: 'user_id',
    columns: {
      user_id: {
        type: 'TEXT',
        primaryKey: true,
        nullable: false,
        description: 'Unique user identifier',
      },
      username: {
        type: 'TEXT',
        nullable: false,
        unique: true,
        description: 'Login username (e.g. admin, secops)',
      },
      password_hash: {
        type: 'TEXT',
        nullable: false,
        description: 'Salted cryptographic password hash (SHA-256 / bcrypt)',
      },
      role: {
        type: 'TEXT',
        nullable: false,
        defaultValue: 'SECURITY',
        description: 'Role-based access: ADMIN (full control) or SECURITY (triage & monitoring)',
      },
      full_name: {
        type: 'TEXT',
        nullable: true,
        description: 'Display name of the user',
      },
      email: {
        type: 'TEXT',
        nullable: true,
        description: 'Contact email address for alert dispatches',
      },
      is_active: {
        type: 'INTEGER',
        nullable: false,
        defaultValue: 1,
        description: 'Active status flag (1 = active, 0 = disabled)',
      },
      created_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Account creation timestamp',
      },
      last_login: {
        type: 'TEXT',
        nullable: true,
        description: 'Last successful authentication timestamp',
      },
    },
    indexes: [
      'CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)',
    ],
  },

  /**
   * 5. REPORT Table
   * Records formal security and traffic audit reports generated by users via E4.
   */
  REPORT: {
    tableName: 'reports',
    primaryKey: 'report_id',
    columns: {
      report_id: {
        type: 'TEXT',
        primaryKey: true,
        nullable: false,
        description: 'Unique report identifier (e.g. REP-20261105-01)',
      },
      generated_by: {
        type: 'TEXT',
        nullable: false,
        references: 'users(user_id)',
        description: 'Foreign key to user who generated the report',
      },
      report_type: {
        type: 'TEXT',
        nullable: false,
        description: 'Report taxonomy: DAILY_TRAFFIC_SUMMARY, INCIDENT_AUDIT, WIRELESS_AP_UTILIZATION',
      },
      title: {
        type: 'TEXT',
        nullable: false,
        description: 'Human-readable title of the generated report',
      },
      period_start: {
        type: 'TEXT',
        nullable: false,
        description: 'Start of the audit evaluation window',
      },
      period_end: {
        type: 'TEXT',
        nullable: false,
        description: 'End of the audit evaluation window',
      },
      generated_at: {
        type: 'TEXT',
        nullable: false,
        description: 'Timestamp when report generation completed',
      },
      summary_json: {
        type: 'TEXT',
        nullable: true,
        description: 'Aggregated metrics, totals, top talkers, and incident breakdown in JSON format',
      },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_reports_time ON reports(generated_at DESC)',
      'CREATE INDEX IF NOT EXISTS idx_reports_user ON reports(generated_by)',
    ],
  },

  /**
   * 6. NETWORK_ASSET Table (Access Points, Switches & Infrastructure)
   * Supports WiFi & Controller views and Asset Inventory page.
   */
  NETWORK_ASSET: {
    tableName: 'network_assets',
    primaryKey: 'id',
    columns: {
      id: { type: 'TEXT', primaryKey: true, nullable: false },
      asset_type: { type: 'TEXT', nullable: false, defaultValue: 'access_point' },
      name: { type: 'TEXT', nullable: false },
      hostname: { type: 'TEXT', nullable: true },
      ip_address: { type: 'TEXT', nullable: true },
      mac_address: { type: 'TEXT', nullable: true },
      vendor: { type: 'TEXT', nullable: true },
      location: { type: 'TEXT', nullable: true },
      description: { type: 'TEXT', nullable: true },
      ap_id: { type: 'TEXT', nullable: true, indexed: true },
      ssid: { type: 'TEXT', nullable: true },
      switch_id: { type: 'TEXT', nullable: true },
      switch_port: { type: 'TEXT', nullable: true },
      vlan_id: { type: 'TEXT', nullable: true },
      is_authorized: { type: 'INTEGER', nullable: false, defaultValue: 1 },
      status: { type: 'TEXT', nullable: false, defaultValue: 'online' },
      last_seen: { type: 'TEXT', nullable: true },
      extra_metadata: { type: 'TEXT', nullable: true },
      created_at: { type: 'TEXT', nullable: false },
      updated_at: { type: 'TEXT', nullable: false },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_assets_type ON network_assets(asset_type)',
      'CREATE INDEX IF NOT EXISTS idx_assets_ap ON network_assets(ap_id)',
    ],
  },

  /**
   * 7. DATA_SOURCE Table
   * Tracks telemetry ingestion feeds (Syslog E1, CSV Replay, Zeek, etc.)
   */
  DATA_SOURCE: {
    tableName: 'data_sources',
    primaryKey: 'id',
    columns: {
      id: { type: 'TEXT', primaryKey: true, nullable: false },
      name: { type: 'TEXT', nullable: false },
      source_type: { type: 'TEXT', nullable: false },
      is_simulated: { type: 'INTEGER', nullable: false, defaultValue: 1 },
      is_enabled: { type: 'INTEGER', nullable: false, defaultValue: 1 },
      status: { type: 'TEXT', nullable: false, defaultValue: 'active' },
      host: { type: 'TEXT', nullable: true },
      port: { type: 'INTEGER', nullable: true },
      config: { type: 'TEXT', nullable: true },
      last_event_at: { type: 'TEXT', nullable: true },
      events_total: { type: 'INTEGER', nullable: false, defaultValue: 0 },
      events_last_minute: { type: 'INTEGER', nullable: false, defaultValue: 0 },
      parse_failures: { type: 'INTEGER', nullable: false, defaultValue: 0 },
      heartbeat_interval_seconds: { type: 'INTEGER', nullable: false, defaultValue: 30 },
      created_at: { type: 'TEXT', nullable: false },
      updated_at: { type: 'TEXT', nullable: false },
    },
  },

  /**
   * 8. AUDIT_LOG Table
   * SOC analyst actions, policy changes, and system access trail.
   */
  AUDIT_LOG: {
    tableName: 'audit_logs',
    primaryKey: 'id',
    columns: {
      id: { type: 'TEXT', primaryKey: true, nullable: false },
      actor: { type: 'TEXT', nullable: false },
      action: { type: 'TEXT', nullable: false },
      resource_type: { type: 'TEXT', nullable: true },
      resource_id: { type: 'TEXT', nullable: true },
      details: { type: 'TEXT', nullable: true },
      ip_address: { type: 'TEXT', nullable: true },
      created_at: { type: 'TEXT', nullable: false },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at DESC)',
    ],
  },

  /**
   * 9. ALERT_NOTE Table
   * Analyst notes attached to alerts during SOC triage and investigation.
   */
  ALERT_NOTE: {
    tableName: 'alert_notes',
    primaryKey: 'id',
    columns: {
      id: { type: 'TEXT', primaryKey: true, nullable: false },
      alert_id: { type: 'TEXT', nullable: false, references: 'alerts(alert_id)' },
      author: { type: 'TEXT', nullable: false },
      content: { type: 'TEXT', nullable: false },
      created_at: { type: 'TEXT', nullable: false },
    },
    indexes: [
      'CREATE INDEX IF NOT EXISTS idx_notes_alert ON alert_notes(alert_id)',
    ],
  },
};

/**
 * Generate DDL CREATE TABLE statements for SQLite / MySQL.
 * @param {'sqlite' | 'mysql'} dialect
 * @returns {string[]} Array of CREATE TABLE statements
 */
function generateDDL(dialect = 'sqlite') {
  const ddlStatements = [];

  for (const [entityName, tableDef] of Object.entries(SCHEMA_DEFINITIONS)) {
    const colDefs = [];
    const foreignKeys = [];

    for (const [colName, col] of Object.entries(tableDef.columns)) {
      let type = col.type;
      if (dialect === 'mysql') {
        if (col.primaryKey) type = 'VARCHAR(64)';
        else if (col.type === 'TEXT' && col.indexed) type = 'VARCHAR(191)';
        else if (col.type === 'INTEGER') type = 'INT';
      }

      let line = `  ${colName} ${type}`;
      if (col.primaryKey) line += ' PRIMARY KEY';
      if (!col.nullable && !col.primaryKey) line += ' NOT NULL';
      if (col.unique && !col.primaryKey) line += ' UNIQUE';
      if (col.defaultValue !== undefined) {
        if (typeof col.defaultValue === 'string') {
          line += ` DEFAULT '${col.defaultValue}'`;
        } else {
          line += ` DEFAULT ${col.defaultValue}`;
        }
      }

      if (col.references) {
        foreignKeys.push(`  FOREIGN KEY (${colName}) REFERENCES ${col.references} ON DELETE CASCADE`);
      }

      colDefs.push(line);
    }

    const allLines = [...colDefs, ...foreignKeys];
    const sql = `CREATE TABLE IF NOT EXISTS ${tableDef.tableName} (\n${allLines.join(',\n')}\n);`;
    ddlStatements.push(sql);
  }

  // Add all performance index statements
  for (const tableDef of Object.values(SCHEMA_DEFINITIONS)) {
    if (tableDef.indexes) {
      ddlStatements.push(...tableDef.indexes);
    }
  }

  // Create convenience view 'network_events' pointing to 'network_logs' for full backward compatibility
  ddlStatements.push(`
    CREATE VIEW IF NOT EXISTS network_events AS
    SELECT
      log_id AS id,
      event_time AS timestamp_utc,
      event_time AS received_at,
      event_type,
      source_type,
      source_ip,
      source_port,
      destination_ip,
      destination_port,
      protocol,
      client_mac,
      ap_id,
      ap_id AS switch_id,
      wifi_channel AS switch_port,
      wifi_band AS vlan_id,
      dns_query AS domain,
      'A' AS dns_record_type,
      'NOERROR' AS dns_response_code,
      bytes_transferred AS bytes_sent,
      0 AS bytes_received,
      packet_count AS packets,
      0 AS duration_ms,
      '' AS username,
      'SUCCESS' AS authentication_result,
      simulated,
      message AS raw_event_reference,
      extra_metadata,
      'source-syslog' AS ingestion_source_id
    FROM network_logs;
  `);

  return ddlStatements;
}

module.exports = {
  SCHEMA_DEFINITIONS,
  generateDDL,
};

