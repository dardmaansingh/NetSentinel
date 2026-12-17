/**
 * E1 Module: Packet Header Decoder, CSV/Log Parser & Syslog Formatter
 * Parses raw packets or CSV/Zeek historical logs into clean structured events.
 */

import { CleanTrafficEvent, RawPacket } from '../../src/types';
import { isValidIpAddress } from './deduplicator';
import { enrichWirelessTelemetry } from './wireless-enricher';

export interface DecodedHeaders {
  ethernet: {
    source_mac: string;
    destination_mac: string;
    ether_type: string;
  };
  ipv4: {
    version: number;
    header_length_bytes: number;
    tos: number;
    total_length: number;
    ttl: number;
    protocol: string;
    source_ip: string;
    destination_ip: string;
  };
  transport: {
    protocol: string;
    source_port: number;
    destination_port: number;
  };
}

// Decode Ethernet II / IPv4 / TCP-UDP header fields from raw packet
export function decodePacketHeaders(packet: RawPacket): DecodedHeaders {
  const proto = String(packet.Protocol || packet.protocol || 'TCP').toUpperCase();
  return {
    ethernet: {
      source_mac: String(packet.Source_MAC_SIMULATED || packet.source_mac || packet.Client_MAC_SIMULATED || '00:00:00:00:00:00'),
      destination_mac: String(packet.Destination_MAC_SIMULATED || packet.destination_mac || packet.BSSID_SIMULATED || 'FF:FF:FF:FF:FF:FF'),
      ether_type: '0x0800 (IPv4)',
    },
    ipv4: {
      version: 4,
      header_length_bytes: 20,
      tos: 0,
      total_length: Number(packet.Bytes_Transferred ?? packet.bytes_transferred ?? packet.bytes ?? 64),
      ttl: 64,
      protocol: proto,
      source_ip: String(packet.Source_IP || packet.source_ip || packet.src_ip || '0.0.0.0'),
      destination_ip: String(packet.Destination_IP || packet.destination_ip || packet.dst_ip || '0.0.0.0'),
    },
    transport: {
      protocol: proto,
      source_port: Number(packet.Source_Port ?? packet.source_port ?? packet.src_port ?? 0),
      destination_port: Number(packet.Destination_Port ?? packet.destination_port ?? packet.dst_port ?? 0),
    },
  };
}

// Normalize arbitrary historical CSV/log row aliases into standard RawPacket keys
export function normalizeRawPacketAliases(raw: Record<string, unknown>): RawPacket {
  const get = (...keys: string[]): unknown => {
    const lowerMap = new Map<string, unknown>();
    for (const [k, v] of Object.entries(raw)) {
      lowerMap.set(k.trim().toLowerCase(), v);
    }
    for (const key of keys) {
      const val = lowerMap.get(key.toLowerCase());
      if (val !== undefined && val !== null && String(val).trim() !== '') {
        return val;
      }
    }
    return undefined;
  };

  const ts = get('timestamp', 'timestamp_utc', 'event_time', 'time', 'date', 'ts');
  const srcIp = get('source_ip', 'src_ip', 'srcip', 'src', 'ip', 'client_ip', 'orig_h', 'id.orig_h');
  const dstIp = get('destination_ip', 'dst_ip', 'dstip', 'dst', 'dest_ip', 'resp_h', 'id.resp_h');
  const srcPort = get('source_port', 'src_port', 'sport', 'orig_p', 'id.orig_p');
  const dstPort = get('destination_port', 'dst_port', 'dport', 'port', 'resp_p', 'id.resp_p');
  const proto = get('protocol', 'proto', 'transport');
  const bytes = get('bytes_transferred', 'bytes', 'bytes_sent', 'packet_size', 'size', 'length', 'orig_bytes');
  const packets = get('packet_count', 'packets', 'pkts');
  const connState = get('connection_state', 'conn_state', 'state', 'status', 'action', 'authentication_result');
  const dnsQuery = get('dns_query', 'query', 'domain', 'hostname');
  const logType = get('log_type', 'event_type', 'type', 'category', 'fault_type');

  const normalized: RawPacket = {
    ...raw,
    Timestamp: ts ? String(ts) : new Date().toISOString(),
    Source_IP: srcIp ? String(srcIp).trim() : '',
    Destination_IP: dstIp ? String(dstIp).trim() : '0.0.0.0',
    Source_Port: srcPort !== undefined ? Number(srcPort) : 0,
    Destination_Port: dstPort !== undefined ? Number(dstPort) : 0,
    Protocol: proto ? String(proto).trim().toUpperCase() : 'TCP',
    Bytes_Transferred: bytes !== undefined ? Number(bytes) : 0,
    Packet_Count: packets !== undefined ? Number(packets) : 1,
    Connection_State: connState ? String(connState).trim().toUpperCase() : 'ESTABLISHED',
    DNS_Query: dnsQuery ? String(dnsQuery).trim() : '',
    Log_Type: logType ? String(logType).trim() : 'NORMAL_TRAFFIC',
  };

  // Enrich any missing wireless / 4G-5G RF telemetry fields automatically
  const rf = enrichWirelessTelemetry({
    ...normalized,
    RSRP_dBm_SIMULATED: get('rsrp_dbm_simulated', 'rsrp_dbm', 'rsrp'),
    RSRQ_dB_SIMULATED: get('rsrq_db_simulated', 'rsrq_db', 'rsrq'),
    Network_Gen_SIMULATED: get('network_gen_simulated', 'network_gen', '4g_5g', 'radio_tech'),
    RSSI_dBm_SIMULATED: get('rssi_dbm_simulated', 'rssi_dbm', 'rssi'),
    SSID_SIMULATED: get('ssid_simulated', 'ssid'),
    BSSID_SIMULATED: get('bssid_simulated', 'bssid'),
    WiFi_Channel_SIMULATED: get('wifi_channel_simulated', 'wifi_channel', 'channel'),
    WiFi_Band_SIMULATED: get('wifi_band_simulated', 'wifi_band', 'band'),
    Access_Point_ID_SIMULATED: get('access_point_id_simulated', 'ap_id'),
    Client_MAC_SIMULATED: get('client_mac_simulated', 'client_mac'),
  });

  return {
    ...normalized,
    Access_Point_ID_SIMULATED: rf.ap_id,
    AP_Location_SIMULATED: rf.ap_location,
    SSID_SIMULATED: rf.ssid,
    BSSID_SIMULATED: rf.bssid,
    Client_MAC_SIMULATED: rf.client_mac,
    RSSI_dBm_SIMULATED: rf.rssi_dbm,
    WiFi_Band_SIMULATED: rf.wifi_band,
    WiFi_Channel_SIMULATED: rf.wifi_channel,
    RSRP_dBm_SIMULATED: rf.rsrp_dbm,
    RSRQ_dB_SIMULATED: rf.rsrq_db,
    Network_Gen_SIMULATED: rf.network_gen,
  };
}

// Format normalized packet into RFC 5424 syslog string + wireless metadata
export function formatToSyslog(packet: RawPacket): string {
  const pri = 134; // Facility local0 (16) * 8 + Informational (6)
  const version = 1;
  const rawTs = packet.Timestamp || packet.timestamp_utc;
  const parsedTs = rawTs ? new Date(String(rawTs)) : new Date();
  const ts = Number.isNaN(parsedTs.getTime()) ? new Date().toISOString() : parsedTs.toISOString();

  const hostname = 'campus-sensor-01';
  const appName = 'netsentinel-e1';
  const msgId = String(packet.Log_Type || packet.log_type || 'TRAFFIC');

  // Optional IEEE 802.11 wireless structured-data fields
  const metaParts: string[] = [];
  const apId = packet.Access_Point_ID_SIMULATED || packet.ap_id;
  if (apId) metaParts.push(`ap_id="${apId}"`);
  const ssid = packet.SSID_SIMULATED || packet.ssid;
  if (ssid) metaParts.push(`ssid="${ssid}"`);
  const bssid = packet.BSSID_SIMULATED || packet.bssid;
  if (bssid) metaParts.push(`bssid="${bssid}"`);
  const clientMac = packet.Client_MAC_SIMULATED || packet.client_mac;
  if (clientMac) metaParts.push(`client_mac="${clientMac}"`);
  const rssi = packet.RSSI_dBm_SIMULATED ?? packet.rssi_dbm;
  if (rssi != null && rssi !== '') metaParts.push(`rssi="${rssi}"`);
  const band = packet.WiFi_Band_SIMULATED || packet.wifi_band;
  if (band) metaParts.push(`band="${band}"`);
  const channel = packet.WiFi_Channel_SIMULATED ?? packet.wifi_channel;
  if (channel != null && channel !== '') metaParts.push(`channel="${channel}"`);
  const rsrp = packet.RSRP_dBm_SIMULATED ?? packet.rsrp_dbm;
  if (rsrp != null && rsrp !== '') metaParts.push(`rsrp="${rsrp}"`);
  const rsrq = packet.RSRQ_dB_SIMULATED ?? packet.rsrq_db;
  if (rsrq != null && rsrq !== '') metaParts.push(`rsrq="${rsrq}"`);
  const netGen = packet.Network_Gen_SIMULATED || packet.network_gen;
  if (netGen) metaParts.push(`net_gen="${netGen}"`);
  const frameType = packet.IEEE80211_Frame_Type_SIMULATED || packet.frame_type;
  if (frameType) metaParts.push(`frame_type="${frameType}"`);

  const structuredData = metaParts.length > 0 ? `[wireless@campus ${metaParts.join(' ')}]` : '-';

  const sIp = packet.Source_IP || packet.source_ip || '0.0.0.0';
  const sPort = packet.Source_Port ?? packet.source_port ?? 0;
  const dIp = packet.Destination_IP || packet.destination_ip || '0.0.0.0';
  const dPort = packet.Destination_Port ?? packet.destination_port ?? 0;
  const proto = String(packet.Protocol || packet.protocol || 'TCP').toUpperCase();
  const bytes = packet.Bytes_Transferred ?? packet.bytes_transferred ?? 0;
  const packets = packet.Packet_Count ?? packet.packet_count ?? 1;
  const state = packet.Connection_State || packet.conn_state || 'ESTABLISHED';
  const dnsQuery = packet.DNS_Query || packet.dns_query;

  const payload = [
    `src=${sIp}`,
    `sport=${sPort}`,
    `dst=${dIp}`,
    `dport=${dPort}`,
    `proto=${proto}`,
    `bytes=${bytes}`,
    `packets=${packets}`,
    `state=${state}`,
    dnsQuery ? `query=${dnsQuery}` : null,
    `type=${msgId}`,
  ].filter(Boolean).join(' ');

  return `<${pri}>${version} ${ts} ${hostname} ${appName} - ${msgId} ${structuredData} ${payload}`;
}

// Parse raw packet into E1 clean structured event
export function parsePacketToCleanEvent(packet: RawPacket, seqIndex: number): CleanTrafficEvent {
  const norm = normalizeRawPacketAliases(packet);
  const rawTs = norm.Timestamp || norm.timestamp_utc;
  const parsedDate = rawTs ? new Date(String(rawTs)) : new Date();
  const isoTime = Number.isNaN(parsedDate.getTime()) ? new Date().toISOString() : parsedDate.toISOString();

  const srcIp = String(norm.Source_IP || '0.0.0.0').trim();
  const dstIp = String(norm.Destination_IP || '0.0.0.0').trim();
  const srcPort = Number(norm.Source_Port || 0);
  const dstPort = Number(norm.Destination_Port || 0);
  const protocol = String(norm.Protocol || 'TCP').toUpperCase();
  const bytes = Number(norm.Bytes_Transferred || 0);
  const packets = Number(norm.Packet_Count || 1);
  const connState = String(norm.Connection_State || 'ESTABLISHED').toUpperCase();
  const logType = String(norm.Log_Type || 'NORMAL_TRAFFIC');
  const dnsQuery = norm.DNS_Query ? String(norm.DNS_Query) : null;

  const syslogMsg = formatToSyslog({ ...packet, ...norm, Timestamp: isoTime });
  const summaryLine = `${srcIp} -> ${dstIp}, port ${dstPort}, ${protocol.toLowerCase()}, ${bytes} bytes`;

  return {
    event_id: `EVT-${Date.now()}-${seqIndex}`,
    time: isoTime,
    src_ip: srcIp,
    dst_ip: dstIp,
    src_port: Number.isNaN(srcPort) ? 0 : srcPort,
    dst_port: Number.isNaN(dstPort) ? 0 : dstPort,
    protocol,
    bytes: Number.isNaN(bytes) ? 0 : bytes,
    packets: Number.isNaN(packets) ? 1 : packets,
    conn_state: connState,
    dns_query: dnsQuery,
    log_type: logType,
    ap_id: norm.Access_Point_ID_SIMULATED ? String(norm.Access_Point_ID_SIMULATED) : null,
    ssid: norm.SSID_SIMULATED ? String(norm.SSID_SIMULATED) : null,
    bssid: norm.BSSID_SIMULATED ? String(norm.BSSID_SIMULATED) : null,
    wifi_channel: norm.WiFi_Channel_SIMULATED != null ? Number(norm.WiFi_Channel_SIMULATED) : null,
    wifi_band: norm.WiFi_Band_SIMULATED ? String(norm.WiFi_Band_SIMULATED) : null,
    rssi_dbm: norm.RSSI_dBm_SIMULATED != null ? Number(norm.RSSI_dBm_SIMULATED) : null,
    rsrp_dbm: norm.RSRP_dBm_SIMULATED != null ? Number(norm.RSRP_dBm_SIMULATED) : null,
    rsrq_db: norm.RSRQ_dB_SIMULATED != null ? Number(norm.RSRQ_dB_SIMULATED) : null,
    network_gen: norm.Network_Gen_SIMULATED ? String(norm.Network_Gen_SIMULATED) : null,
    summary_line: summaryLine,
    syslog_message: syslogMsg,
    raw_packet: { ...packet, ...norm, Timestamp: isoTime },
  };
}

// RFC 4180 compliant CSV parser
export function parseCSV(csvText: string): { headers: string[]; records: RawPacket[] } {
  const lines = csvText.trim().split(/\r?\n/);
  if (lines.length < 2) return { headers: [], records: [] };

  const parseLine = (line: string): string[] => {
    const result: string[] = [];
    let current = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          current += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        result.push(current.trim());
        current = '';
      } else {
        current += ch;
      }
    }
    result.push(current.trim());
    return result;
  };

  const headers = parseLine(lines[0]).map(h => h.replace(/^\uFEFF/, '').trim());
  const records: RawPacket[] = [];

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const values = parseLine(line);
    const row: Record<string, string> = {};
    for (let j = 0; j < headers.length; j++) {
      row[headers[j]] = values[j] !== undefined ? values[j] : '';
    }
    records.push(row as RawPacket);
  }

  return { headers, records };
}

// Strict validator for user-uploaded files: rejects images, binaries, and non-historical-event CSVs
export const INVALID_HISTORICAL_EVENTS_MSG = 'Please enter the valid historical events.';

const ACCEPTED_EXTENSIONS = new Set(['.csv', '.tsv', '.log', '.txt']);
const EXPECTED_HEADER_TOKENS = new Set([
  'timestamp', 'timestamp_utc', 'event_time', 'time', 'date', 'ts',
  'source_ip', 'src_ip', 'srcip', 'src', 'ip', 'client_ip', 'orig_h', 'id.orig_h',
  'destination_ip', 'dst_ip', 'dstip', 'dst', 'dest_ip', 'resp_h', 'id.resp_h',
  'source_port', 'src_port', 'sport', 'destination_port', 'dst_port', 'dport', 'port',
  'protocol', 'proto', 'bytes_transferred', 'bytes', 'bytes_sent', 'packet_count', 'packets',
  'dns_query', 'domain', 'log_type', 'event_type', 'type', 'conn_state', 'state', 'status', 'message',
]);

export function validateAndParseUploadedFile(
  filename: string,
  contentBuffer: Buffer
): { valid: true; records: RawPacket[]; headers: string[] } | { valid: false; error: string } {
  const lowerName = (filename || '').toLowerCase();
  const extIdx = lowerName.lastIndexOf('.');
  const ext = extIdx >= 0 ? lowerName.slice(extIdx) : '';

  // 1. Reject disallowed extensions (images, PDFs, zip, audio, video, executables)
  if (!ACCEPTED_EXTENSIONS.has(ext)) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  // 2. Reject empty files or binary content (null bytes, PNG/JPEG/PDF/ZIP magic headers)
  if (!contentBuffer || contentBuffer.length < 10) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  // Check magic bytes for common non-text files renamed to .csv
  const magicHex = contentBuffer.subarray(0, 8).toString('hex').toLowerCase();
  if (
    magicHex.startsWith('89504e47') || // PNG
    magicHex.startsWith('ffd8ff') ||   // JPEG
    magicHex.startsWith('47494638') || // GIF
    magicHex.startsWith('25504446') || // PDF
    magicHex.startsWith('504b0304') || // ZIP/DOCX/XLSX
    magicHex.startsWith('424d')        // BMP
  ) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  // Reject binary buffers containing null bytes or excessive control characters
  const sampleSlice = contentBuffer.subarray(0, Math.min(contentBuffer.length, 4096));
  let controlChars = 0;
  for (let i = 0; i < sampleSlice.length; i++) {
    const byte = sampleSlice[i];
    if (byte === 0) {
      return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
    }
    if (byte < 32 && byte !== 9 && byte !== 10 && byte !== 13) {
      controlChars++;
    }
  }
  if (controlChars / sampleSlice.length > 0.05) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  const text = contentBuffer.toString('utf-8').trim();
  if (!text) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  // 3. Parse CSV and verify historical network event schema columns + actual row data
  const { headers, records } = parseCSV(text);
  if (headers.length < 2 || records.length === 0) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  const normalizedHeaders = headers.map(h => h.toLowerCase());
  const matchedHeaders = normalizedHeaders.filter(h => EXPECTED_HEADER_TOKENS.has(h));
  const hasIpOrEventColumn = normalizedHeaders.some(h =>
    ['source_ip', 'src_ip', 'srcip', 'src', 'ip', 'client_ip', 'orig_h', 'id.orig_h', 'log_type', 'event_type', 'message'].includes(h)
  );

  // Must match at least 2 recognized historical event columns and an IP/event field
  if (matchedHeaders.length < 2 || !hasIpOrEventColumn) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  // 4. Verify at least one row actually contains a valid IP or valid network event fields
  let validEventRows = 0;
  const checkLimit = Math.min(records.length, 50);
  for (let i = 0; i < checkLimit; i++) {
    const norm = normalizeRawPacketAliases(records[i]);
    if (norm.Source_IP && isValidIpAddress(String(norm.Source_IP))) {
      validEventRows++;
    }
  }

  if (validEventRows === 0) {
    return { valid: false, error: INVALID_HISTORICAL_EVENTS_MSG };
  }

  return { valid: true, headers, records };
}
