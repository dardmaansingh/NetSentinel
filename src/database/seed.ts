/**
 * ==============================================================================
 * Initial Seed Data Generator (TypeScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Populates 3NF baseline Rules, Users (Salted Hash), 60 Access Points, and Data Sources.
 * ==============================================================================
 */

import { db, DatabaseManager } from './db';
import { TWENTY_EXPLAINABLE_RULES } from '../../engines/e3_detection/stream-rules';

export const RULES = [
  {
    rule_id: 'R1',
    rule_name: 'High Traffic Volume Anomaly',
    rule_type: 'sliding_window',
    threshold_value: 30,
    window_seconds: 60,
    severity: 'high',
    category: 'traffic',
    description: 'Detects a single source IP transmitting unusually high volume of traffic/packets within sliding window.',
    cooldown_seconds: 120,
    is_active: 1,
  },
  {
    rule_id: 'R2',
    rule_name: 'High DNS Activity Anomaly',
    rule_type: 'sliding_window',
    threshold_value: 20,
    window_seconds: 60,
    severity: 'medium',
    category: 'dns',
    description: 'Detects elevated DNS query rates to destination port 53 or suspicious domain queries within window.',
    cooldown_seconds: 120,
    is_active: 1,
  },
  {
    rule_id: 'R3',
    rule_name: 'Port Scan Detected',
    rule_type: 'sliding_window',
    threshold_value: 12,
    window_seconds: 60,
    severity: 'high',
    category: 'network',
    description: 'Detects a source IP contacting many distinct destination ports in a short sliding window.',
    cooldown_seconds: 180,
    is_active: 1,
  },
  {
    rule_id: 'RULE-001',
    rule_name: 'DNS Query Rate Anomaly (SOC Profile)',
    rule_type: 'sliding_window',
    threshold_value: 50,
    window_seconds: 60,
    severity: 'medium',
    category: 'dns',
    description: 'Detects IPs generating unusually high DNS query rates.',
    cooldown_seconds: 300,
    is_active: 1,
  },
  {
    rule_id: 'RULE-002',
    rule_name: 'Port Scan Detected (SOC Profile)',
    rule_type: 'sliding_window',
    threshold_value: 20,
    window_seconds: 60,
    severity: 'high',
    category: 'network',
    description: 'Detects a source contacting many distinct ports in a short window.',
    cooldown_seconds: 300,
    is_active: 1,
  },
  {
    rule_id: 'RULE-003',
    rule_name: 'Repeated Authentication Failures',
    rule_type: 'threshold',
    threshold_value: 5,
    window_seconds: 60,
    severity: 'medium',
    category: 'auth',
    description: 'Detects brute force or 802.1X credential stuffing patterns.',
    cooldown_seconds: 300,
    is_active: 1,
  },
  {
    rule_id: 'RULE-004',
    rule_name: 'Bandwidth Anomaly',
    rule_type: 'threshold',
    threshold_value: 100,
    window_seconds: 60,
    severity: 'medium',
    category: 'flow',
    description: 'Detects unusual increases in data transfer volume across campus subnets.',
    cooldown_seconds: 600,
    is_active: 1,
  },
  {
    rule_id: 'RULE-005',
    rule_name: 'Suspicious Outbound Communication',
    rule_type: 'pattern',
    threshold_value: null,
    window_seconds: 60,
    severity: 'high',
    category: 'threat_intel',
    description: 'Flags connections to known or suspected malicious destinations.',
    cooldown_seconds: 600,
    is_active: 1,
  },
];

export const USERS = [
  {
    user_id: 'USR-001',
    username: 'admin',
    password_plain: 'Admin@123',
    role: 'admin',
    full_name: 'SOC Administrator',
    email: 'soc-admin@campus.edu',
    is_active: 1,
  },
  {
    user_id: 'USR-002',
    username: 'analyst',
    password_plain: 'Analyst@123',
    role: 'analyst',
    full_name: 'Security Analyst 1',
    email: 'analyst@campus.edu',
    is_active: 1,
  },
];

export const DATA_SOURCES = [
  {
    id: 'SRC-SYSLOG',
    name: 'FortiGate / Campus Syslog Feed (RFC 5424)',
    source_type: 'syslog_udp',
    is_simulated: 0,
    is_enabled: 1,
    status: 'active',
    host: '0.0.0.0',
    port: 514,
    config: '{"facility": "local0", "encoding": "utf-8", "buffer_queue": "circular_ring_buffer"}',
  },
  {
    id: 'SRC-SAMPLES',
    name: 'IEEE 802.11 Wireless CSV Log Collector',
    source_type: 'csv_telemetry',
    is_simulated: 1,
    is_enabled: 1,
    status: 'active',
    host: '127.0.0.1',
    port: 8000,
    config: '{"dataset": "campus_alerting_final_logs_with_wireless_80211", "parser": "rfc4180"}',
  },
  {
    id: 'SRC-CONTROLLER',
    name: 'FortiAP Wireless Controller Poller',
    source_type: 'snmp_poll',
    is_simulated: 1,
    is_enabled: 1,
    status: 'active',
    host: '10.10.0.1',
    port: 161,
    config: '{"poll_interval_sec": 30, "controller": "WLC-CAMPUS-CORE"}',
  },
];

/**
 * Generates all 60 Campus Access Points across the 4 zones.
 */
export function generateCampusAPs() {
  const zones = [
    { prefix: 'AP-ACA', name: 'Academic Block', loc: 'Academic-Block', vlan: '20', band: '5GHz' },
    { prefix: 'AP-COM', name: 'Computer Lab', loc: 'Computer-Lab', vlan: '30', band: '5GHz' },
    { prefix: 'AP-HOS', name: 'Hostel Block', loc: 'Hostel-Block', vlan: '40', band: '2.4GHz' },
    { prefix: 'AP-LIB', name: 'Library', loc: 'Library', vlan: '10', band: '5GHz' },
  ];

  const aps: Array<{
    id: string;
    name: string;
    ip: string;
    loc: string;
    sw: string;
    port: string;
    vlan: string;
    ssid: string;
  }> = [];

  for (const z of zones) {
    for (let i = 1; i <= 15; i++) {
      const pad = String(i).padStart(2, '0');
      const apId = `${z.prefix}-${pad}`;
      const ssid = i % 3 === 0 ? 'Campus-WiFi-Staff' : (i % 2 === 0 ? 'Engineering-Lab-WiFi' : 'Campus-WiFi-Student');
      aps.push({
        id: apId,
        name: `${z.name} AP ${pad}`,
        ip: `10.10.${z.vlan.slice(0, 1)}.${100 + i}`,
        loc: z.loc,
        sw: `SW-${z.prefix.slice(3)}`,
        port: `Gi0/${i}`,
        vlan: z.vlan,
        ssid,
      });
    }
  }
  return aps;
}

export async function seedInitialData(): Promise<void> {
  await db.initialize();
  const now = new Date().toISOString();

  // 1. Seed 20 Explainable E3 Rules + Legacy Profiles
  const combinedRules = [
    ...TWENTY_EXPLAINABLE_RULES.map(r => ({
      rule_id: r.rule_id,
      rule_name: r.rule_name,
      rule_type: 'explainable',
      threshold_value: r.threshold_value,
      window_seconds: 60,
      severity: r.severity,
      category: r.category,
      description: r.explanation,
      cooldown_seconds: 120,
      is_active: 1,
    })),
    ...RULES,
  ];
  for (const r of combinedRules) {
    const existing = db.queryOne('SELECT id FROM detection_rules WHERE id = ? OR rule_id = ?', [r.rule_id, r.rule_id]);
    if (!existing) {
      db.execute(
        `INSERT INTO detection_rules (
          id, rule_id, name, rule_name, rule_type, threshold, threshold_value,
          detection_window_seconds, window_seconds, severity, confidence, category, description,
          cooldown_seconds, alert_count, false_positive_count, enabled, is_active, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'high', ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
        [
          r.rule_id, r.rule_id, r.rule_name, r.rule_name, r.rule_type,
          r.threshold_value, r.threshold_value, r.window_seconds, r.window_seconds,
          r.severity, r.category, r.description, r.cooldown_seconds,
          r.is_active, r.is_active, now, now
        ]
      );
    }
  }

  // 2. Seed Users with Salted Password Hash
  for (const u of USERS) {
    const existing = db.queryOne('SELECT id FROM users WHERE username = ? OR id = ? OR user_id = ?', [u.username, u.user_id, u.user_id]);
    if (!existing) {
      const { hash } = DatabaseManager.hashPassword(u.password_plain);
      db.execute(
        `INSERT OR REPLACE INTO users (id, user_id, username, password_hash, hashed_password, role, full_name, email, is_active, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [u.user_id, u.user_id, u.username, hash, hash, u.role, u.full_name, u.email, u.is_active, now]
      );
    }
  }

  // 3. Seed 60 Access Points
  const aps = generateCampusAPs();
  for (const ap of aps) {
    const existing = db.queryOne('SELECT id FROM network_assets WHERE ap_id = ? OR id = ?', [ap.id, ap.id]);
    if (!existing) {
      db.execute(
        `INSERT INTO network_assets (id, asset_type, name, ip_address, location, ap_id, ssid, switch_id, switch_port, vlan_id, is_authorized, status, last_seen, created_at, updated_at)
         VALUES (?, 'access_point', ?, ?, ?, ?, ?, ?, ?, ?, 1, 'online', ?, ?, ?)`,
        [ap.id, ap.name, ap.ip, ap.loc, ap.id, ap.ssid, ap.sw, ap.port, ap.vlan, now, now, now]
      );
    }
  }

  // 4. Seed Data Sources
  for (const src of DATA_SOURCES) {
    const existing = db.queryOne('SELECT id FROM data_sources WHERE id = ?', [src.id]);
    if (!existing) {
      db.execute(
        `INSERT INTO data_sources (id, name, source_type, is_simulated, is_enabled, status, host, port, config, last_event_at, events_total, events_last_minute, parse_failures, heartbeat_interval_seconds, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 30, ?, ?)`,
        [src.id, src.name, src.source_type, src.is_simulated, src.is_enabled, src.status, src.host, src.port, src.config, now, now, now]
      );
    }
  }

  db.saveImmediate();
  console.log('[Seed] Database baseline records ensured successfully (Rules, Users, 60 APs, Data Sources).');
}
