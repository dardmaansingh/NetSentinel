/**
 * ==============================================================================
 * NetSentinel Core TypeScript Type Definitions
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'resolved' | 'false_positive';
export type Confidence = 'high' | 'medium' | 'low';

export interface NetworkLogRecord {
  id: string;
  log_id: string;
  timestamp_utc: string;
  event_time: string;
  event_type: string;
  source_type: string;
  source_ip?: string | null;
  source_port?: number | null;
  destination_ip?: string | null;
  destination_port?: number | null;
  protocol?: string | null;
  domain?: string | null;
  dns_query?: string | null;
  dns_record_type?: string;
  dns_response_code?: string;
  log_type?: string;
  message?: string;
  
  // IEEE 802.11 Wireless Telemetry
  ap_id?: string | null;
  ap_location?: string | null;
  ssid?: string | null;
  bssid?: string | null;
  client_mac?: string | null;
  source_mac?: string | null;
  destination_mac?: string | null;
  rssi_dbm?: number | null;
  wifi_band?: string | null;
  wifi_channel?: number | null;
  rsrp_dbm?: number | null;
  rsrq_db?: number | null;
  network_gen?: string | null;
  frame_type?: string | null;
  frame_subtype?: string | null;
  to_ds?: number;
  from_ds?: number;

  switch_id?: string | null;
  switch_port?: string | null;
  vlan_id?: string | null;
  username?: string;
  authentication_result?: string;
  bytes_sent?: number;
  bytes_received?: number;
  bytes_transferred?: number;
  packet_size?: number;
  packets?: number;
  packet_count?: number;
  simulated: boolean;
  extra_metadata?: Record<string, unknown> | null;
}

export interface WsMessage {
  type: 'event.new' | 'alert.new' | 'alert.updated';
  data: Partial<NetworkEvent & Alert>;
}

export interface AlertSummary {
  total: number;
  high_critical_unresolved: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  top_rules: { rule: string; count: number }[];
}

export interface NetworkEvent extends NetworkLogRecord {}

export interface Alert {
  id: string;
  alert_id: string;
  rule_id: string;
  rule_name: string;
  log_id?: string | null;
  viewed_by?: string | null;
  alert_time: string;
  first_seen: string;
  last_seen: string;
  alert_type: string;
  title: string;
  description?: string;
  severity: Severity;
  confidence?: Confidence;
  status: AlertStatus;
  source_ip?: string | null;
  destination_ip?: string | null;
  ap_id?: string | null;
  switch_id?: string | null;
  event_count: number;
  assigned_to?: string | null;
  simulated: boolean;
  evidence?: Record<string, unknown> | null;
  recommended_steps?: string | null;
  notes?: AlertNote[];
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface AlertNote {
  id?: string;
  alert_id?: string;
  author: string;
  content: string;
  created_at: string;
}

export interface NetworkAsset {
  id: string;
  asset_type: string;
  name: string;
  hostname?: string | null;
  ip_address?: string | null;
  mac_address?: string | null;
  vendor?: string | null;
  location?: string | null;
  ap_id?: string | null;
  ssid?: string | null;
  switch_id?: string | null;
  switch_port?: string | null;
  vlan_id?: string | null;
  is_authorized: boolean;
  status: string;
  last_seen?: string | null;
  recent_event_count?: number;
  open_alert_count?: number;
}

export interface DetectionRule {
  id: string;
  rule_id: string;
  name: string;
  rule_name: string;
  rule_type: string;
  threshold?: number | null;
  threshold_value?: number | null;
  detection_window_seconds: number;
  window_seconds: number;
  severity: Severity;
  confidence: Confidence;
  category?: string;
  description?: string;
  cooldown_seconds: number;
  alert_count: number;
  false_positive_count: number;
  enabled: boolean;
  is_active: number;
  last_triggered?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface DataSource {
  id: string;
  name: string;
  source_type: string;
  is_simulated: boolean;
  is_enabled: boolean;
  status: string;
  host?: string | null;
  port?: number | null;
  config?: string | null;
  last_event_at?: string | null;
  events_total: number;
  events_last_minute: number;
  parse_failures: number;
  heartbeat_interval_seconds?: number;
}

export interface Report {
  report_id: string;
  generated_by: string;
  report_type: string;
  title: string;
  period_start: string;
  period_end: string;
  generated_at: string;
  summary_json: Record<string, unknown> | string;
}

export interface OverviewMetrics {
  total_events: number;
  events_per_minute: number;
  new_alerts: number;
  high_critical_alerts: number;
  monitored_aps: number;
  monitored_switches: number;
  event_volume_24h: { hour: string; count: number }[];
  protocol_distribution: { protocol: string; count: number; total_bytes: number }[];
  wireless_tech_distribution: { network_gen: string; count: number }[];
  recent_alerts: Partial<Alert>[];
}

export interface PaginatedResponse<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

export interface RawPacket {
  Timestamp?: string;
  timestamp_utc?: string;
  Source_IP?: string;
  source_ip?: string;
  Destination_IP?: string;
  destination_ip?: string;
  Source_Port?: number | string;
  source_port?: number | string;
  Destination_Port?: number | string;
  destination_port?: number | string;
  Protocol?: string;
  protocol?: string;
  Bytes_Transferred?: number | string;
  bytes_transferred?: number | string;
  Packet_Count?: number | string;
  packet_count?: number | string;
  DNS_Query?: string;
  dns_query?: string;
  Log_Type?: string;
  log_type?: string;

  // Wireless IEEE 802.11 Fields
  Access_Point_ID_SIMULATED?: string;
  ap_id?: string;
  AP_Location_SIMULATED?: string;
  ap_location?: string;
  SSID_SIMULATED?: string;
  ssid?: string;
  BSSID_SIMULATED?: string;
  bssid?: string;
  Client_MAC_SIMULATED?: string;
  client_mac?: string;
  Source_MAC_SIMULATED?: string;
  source_mac?: string;
  Destination_MAC_SIMULATED?: string;
  destination_mac?: string;
  RSSI_dBm_SIMULATED?: number | string;
  rssi_dbm?: number | string;
  WiFi_Band_SIMULATED?: string;
  wifi_band?: string;
  WiFi_Channel_SIMULATED?: number | string;
  wifi_channel?: number | string;
  RSRP_dBm_SIMULATED?: number | string;
  rsrp_dbm?: number | string;
  RSRQ_dB_SIMULATED?: number | string;
  rsrq_db?: number | string;
  Network_Gen_SIMULATED?: string;
  network_gen?: string;
  IEEE80211_Frame_Type_SIMULATED?: string;
  frame_type?: string;
  IEEE80211_Frame_Subtype_SIMULATED?: string;
  frame_subtype?: string;
  IEEE80211_To_DS_SIMULATED?: string | boolean;
  to_ds?: boolean | number;
  IEEE80211_From_DS_SIMULATED?: string | boolean;
  from_ds?: boolean | number;
  Data_Provenance?: string;
  Source_Report?: string;
  Source_Aggregate_Value?: string;
  Access_Type?: string;
  Wireless_Metadata_Provenance?: string;
  Connection_State?: string;
  conn_state?: string;
  [key: string]: unknown;
}

// E1 clean structured event output (one clean event per valid non-duplicate connection)
export interface CleanTrafficEvent {
  event_id: string;
  time: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  bytes: number;
  packets: number;
  conn_state: string;
  dns_query?: string | null;
  log_type: string;
  ap_id?: string | null;
  ssid?: string | null;
  bssid?: string | null;
  wifi_channel?: number | null;
  wifi_band?: string | null;
  rssi_dbm?: number | null;
  rsrp_dbm?: number | null;
  rsrq_db?: number | null;
  network_gen?: string | null;
  summary_line: string; // e.g. "10.0.0.5 -> 8.8.8.8, port 53, UDP, 120 bytes"
  syslog_message: string;
  raw_packet: RawPacket;
}

export interface AccessPointDeviceDetail {
  source_ip: string;
  client_mac: string;
  protocol: string;
  ssid: string;
  bssid: string;
  wifi_channel: number;
  wifi_band: string;
  rssi_dbm: number;
  rsrp_dbm: number;
  rsrq_db: number;
  network_gen: string;
  bytes_transferred: number;
  event_count: number;
  last_seen: string;
}

export interface AccessPointConnectedSummary {
  ap_id: string;
  name: string;
  location: string;
  ssid: string;
  bssid: string;
  wifi_band: string;
  wifi_channel: number;
  status: string;
  connected_devices_count: number;
  total_events: number;
  avg_rssi_dbm: number;
  avg_rsrp_dbm: number;
  avg_rsrq_db: number;
  dominant_network_gen: string;
  devices: AccessPointDeviceDetail[];
}

// E2 modular fault/log handler categories
export type FaultCategory =
  | 'link_failure'
  | 'interface_crc_error'
  | 'packet_drop'
  | 'interface_flapping'
  | 'routing_failure'
  | 'cpu_memory_alert'
  | 'security_event';

export interface FaultRecord {
  fault_id: string;
  event_id: string;
  timestamp: string;
  category: FaultCategory;
  source_ip: string;
  severity: Severity;
  summary: string;
  worker_id: number;
  fingerprint: string; // Used to avoid duplicate fault records during aggregation
}

// E2 timer-closed window summary per source IP
export interface WindowSummary {
  summary_id: string;
  source_ip: string;
  window_start: string;
  window_end: string;
  window_seconds: number;
  connections: number;
  distinct_ports: number;
  ports_list: number[];
  bytes: number;
  failed_connections: number;
  dns_queries: number;
  fault_counts: Partial<Record<FaultCategory, number>>;
  sample_ap_id?: string | null;
  sample_ssid?: string | null;
  formatted_summary: string; // e.g. "10.0.0.5: 40 distinct ports, 312 connections, 18 failed, 5 min window"
  upload_id?: string | null;
}

export interface WorkerBenchmarkRun {
  mode: 'sequential' | 'multithreaded';
  workers: number;
  records_processed: number;
  faults_detected: number;
  duplicates_skipped: number;
  duration_ms: number;
  events_per_sec: number;
}

export interface UserAccount {
  id: string;
  username: string;
  email?: string | null;
  full_name?: string | null;
  role: string;
  created_at?: string;
}

export interface UserUploadRecord {
  upload_id: string;
  user_id: string;
  filename: string;
  file_size_bytes: number;
  total_rows: number;
  valid_events: number;
  duplicates_removed: number;
  summaries_count: number;
  alerts_count: number;
  processing_ms: number;
  created_at: string;
}

