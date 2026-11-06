-- ==============================================================================
-- Wireless Network Traffic Monitoring and Rule-Based Alerting System
-- Relational Database Schema (Handbook Section 4.15 & Sprint 1 Gate 2 Defense)
-- Engine E4: Log & Alert Management Engine
-- Student Owner: Dardmaan Singh (01FE24BCS087)
-- ==============================================================================

-- 1. RULE Table (Detection rules used by Engine E3)
CREATE TABLE IF NOT EXISTS detection_rules (
  rule_id VARCHAR(32) PRIMARY KEY,
  id VARCHAR(64),
  rule_name VARCHAR(100) NOT NULL,
  name VARCHAR(255),
  rule_type VARCHAR(50) NOT NULL DEFAULT 'sliding_window',
  threshold_value REAL,
  threshold REAL,
  window_seconds INT NOT NULL DEFAULT 60,
  detection_window_seconds INT DEFAULT 60,
  severity VARCHAR(20) NOT NULL DEFAULT 'medium',
  confidence VARCHAR(20) DEFAULT 'high',
  category VARCHAR(50) DEFAULT 'traffic',
  description TEXT,
  cooldown_seconds INT NOT NULL DEFAULT 300,
  alert_count INT NOT NULL DEFAULT 0,
  false_positive_count INT DEFAULT 0,
  is_active INT NOT NULL DEFAULT 1,
  enabled INT DEFAULT 1,
  extra_config TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_rules_active ON detection_rules(is_active);
CREATE INDEX IF NOT EXISTS idx_rules_severity ON detection_rules(severity);

-- 2. USER Table (Role-based access: ADMIN / SECURITY)
CREATE TABLE IF NOT EXISTS users (
  user_id VARCHAR(64) PRIMARY KEY,
  id VARCHAR(64),
  username VARCHAR(50) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  hashed_password VARCHAR(255),
  role VARCHAR(20) NOT NULL DEFAULT 'SECURITY',
  full_name VARCHAR(100),
  email VARCHAR(100),
  is_active INT NOT NULL DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  last_login DATETIME
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username);

-- 3. NETWORK_LOG Table (Captured wireless & network events from E1/E2)
CREATE TABLE IF NOT EXISTS network_logs (
  log_id VARCHAR(64) PRIMARY KEY,
  id VARCHAR(64),
  event_time DATETIME NOT NULL,
  timestamp_utc DATETIME,
  source_ip VARCHAR(45),
  destination_ip VARCHAR(45),
  source_port INT,
  destination_port INT,
  protocol VARCHAR(10),
  packet_size INT DEFAULT 0,
  bytes_transferred INT DEFAULT 0,
  packet_count INT DEFAULT 1,
  dns_query VARCHAR(255),
  log_type VARCHAR(50) DEFAULT 'NORMAL_TRAFFIC',
  event_type VARCHAR(50) DEFAULT 'flow_record',
  source_type VARCHAR(50) DEFAULT 'syslog_e1',
  message TEXT,
  -- IEEE 802.11 Wireless Telemetry
  ap_id VARCHAR(50),
  ap_location VARCHAR(100),
  ssid VARCHAR(100),
  bssid VARCHAR(50),
  client_mac VARCHAR(50),
  source_mac VARCHAR(50),
  destination_mac VARCHAR(50),
  rssi_dbm INT,
  wifi_band VARCHAR(20),
  wifi_channel INT,
  frame_type VARCHAR(50),
  frame_subtype VARCHAR(50),
  to_ds INT DEFAULT 0,
  from_ds INT DEFAULT 0,
  simulated INT DEFAULT 1,
  extra_metadata TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_netlogs_time ON network_logs(event_time DESC);
CREATE INDEX IF NOT EXISTS idx_netlogs_src ON network_logs(source_ip);
CREATE INDEX IF NOT EXISTS idx_netlogs_ap ON network_logs(ap_id);
CREATE INDEX IF NOT EXISTS idx_netlogs_type ON network_logs(log_type);

-- 4. ALERT Table (Alert records raised by Engine E3)
-- Lifecycle: GENERATED -> STORED -> VIEWED -> CLOSED
CREATE TABLE IF NOT EXISTS alerts (
  alert_id VARCHAR(64) PRIMARY KEY,
  id VARCHAR(64),
  rule_id VARCHAR(32) NOT NULL,
  rule_name VARCHAR(100) NOT NULL,
  log_id VARCHAR(64),
  viewed_by VARCHAR(64),
  alert_time DATETIME NOT NULL,
  first_seen DATETIME NOT NULL,
  last_seen DATETIME NOT NULL,
  alert_type VARCHAR(100) NOT NULL,
  title VARCHAR(255) NOT NULL,
  severity VARCHAR(20) NOT NULL,
  confidence VARCHAR(20) DEFAULT 'high',
  source_ip VARCHAR(45),
  destination_ip VARCHAR(45),
  source_port INT,
  destination_port INT,
  ap_id VARCHAR(50),
  description TEXT,
  status VARCHAR(30) NOT NULL DEFAULT 'new',
  event_count INT NOT NULL DEFAULT 1,
  assigned_to VARCHAR(100),
  acknowledged_at DATETIME,
  resolved_at DATETIME,
  evidence TEXT,
  recommended_steps TEXT,
  simulated INT DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (rule_id) REFERENCES detection_rules(rule_id) ON DELETE CASCADE,
  FOREIGN KEY (log_id) REFERENCES network_logs(log_id) ON DELETE SET NULL,
  FOREIGN KEY (viewed_by) REFERENCES users(user_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);

-- 5. REPORT Table (Generated audit reports from E4)
CREATE TABLE IF NOT EXISTS reports (
  report_id VARCHAR(64) PRIMARY KEY,
  generated_by VARCHAR(64) NOT NULL,
  report_type VARCHAR(50) NOT NULL,
  title VARCHAR(255) NOT NULL,
  period_start DATETIME NOT NULL,
  period_end DATETIME NOT NULL,
  generated_at DATETIME NOT NULL,
  summary_json TEXT,
  FOREIGN KEY (generated_by) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_reports_time ON reports(generated_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_user ON reports(generated_by);

-- 6. Auxiliary UI & SOC Infrastructure Tables
CREATE TABLE IF NOT EXISTS network_assets (
  id VARCHAR(64) PRIMARY KEY,
  asset_type VARCHAR(50) NOT NULL DEFAULT 'access_point',
  name VARCHAR(100) NOT NULL,
  hostname VARCHAR(100),
  ip_address VARCHAR(45),
  mac_address VARCHAR(45),
  vendor VARCHAR(100),
  location VARCHAR(100),
  description TEXT,
  ap_id VARCHAR(50),
  ssid VARCHAR(100),
  switch_id VARCHAR(50),
  switch_port VARCHAR(50),
  vlan_id VARCHAR(20),
  is_authorized INT NOT NULL DEFAULT 1,
  status VARCHAR(20) NOT NULL DEFAULT 'online',
  last_seen DATETIME,
  extra_metadata TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS data_sources (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  source_type VARCHAR(50) NOT NULL,
  is_simulated INT NOT NULL DEFAULT 1,
  is_enabled INT NOT NULL DEFAULT 1,
  status VARCHAR(20) NOT NULL DEFAULT 'active',
  host VARCHAR(100),
  port INT,
  config TEXT,
  last_event_at DATETIME,
  events_total INT NOT NULL DEFAULT 0,
  events_last_minute INT NOT NULL DEFAULT 0,
  parse_failures INT NOT NULL DEFAULT 0,
  heartbeat_interval_seconds INT NOT NULL DEFAULT 30,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id VARCHAR(64) PRIMARY KEY,
  actor VARCHAR(100) NOT NULL,
  action VARCHAR(100) NOT NULL,
  resource_type VARCHAR(50),
  resource_id VARCHAR(100),
  details TEXT,
  ip_address VARCHAR(45),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alert_notes (
  id VARCHAR(64) PRIMARY KEY,
  alert_id VARCHAR(64) NOT NULL,
  author VARCHAR(100) NOT NULL,
  content TEXT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

