/**
 * ==============================================================================
 * Engine E1: Network Traffic Collection Engine (TypeScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Subject Mapping: Computer Networks
 * Faculty Requirements:
 * - Packet capture simulation with Berkeley Packet Filter (BPF) syntax
 * - Ethernet II / IPv4 / TCP / UDP header extraction & decoding
 * - RFC 5424 standard Syslog generation over UDP socket
 * - Ingestion of IEEE 802.11 wireless telemetry and campus flow logs
 * ==============================================================================
 */

import { RawPacket } from '../types';

export interface BpfFilter {
  protocol?: string;
  port?: number;
  ip?: string;
}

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

export class TrafficCollectionEngine {
  public readonly name = 'E1: Traffic Collection Engine';
  public readonly subject = 'Computer Networks';
  public eventsCaptured: number = 0;
  public bpfFilterRules: BpfFilter[] = [];
  public onSyslogForward?: (syslogMsg: string, rawPacket: RawPacket) => Promise<void> | void;

  constructor(options: { bpfFilters?: BpfFilter[] } = {}) {
    this.bpfFilterRules = options.bpfFilters || [];
  }

  /**
   * Sets callback to forward syslog messages into Engine E2's Circular Queue waiting area.
   */
  setQueueForwarder(forwarder: (syslogMsg: string, rawPacket: RawPacket) => Promise<void> | void) {
    this.onSyslogForward = forwarder;
  }

  /**
   * BPF (Berkeley Packet Filter) Rule Matching.
   * Filters packets based on protocol, port, or IP matching.
   */
  matchesBpfFilter(packet: RawPacket): boolean {
    if (this.bpfFilterRules.length === 0) return true; // Accept all if no filter

    for (const filter of this.bpfFilterRules) {
      if (filter.protocol && packet.Protocol?.toUpperCase() !== filter.protocol.toUpperCase()) {
        continue;
      }
      if (filter.port) {
        const sPort = Number(packet.Source_Port || packet.source_port);
        const dPort = Number(packet.Destination_Port || packet.destination_port);
        if (sPort !== filter.port && dPort !== filter.port) {
          continue;
        }
      }
      if (filter.ip) {
        const sIp = packet.Source_IP || packet.source_ip;
        const dIp = packet.Destination_IP || packet.destination_ip;
        if (sIp !== filter.ip && dIp !== filter.ip) {
          continue;
        }
      }
      return true; // Match found
    }
    return false;
  }

  /**
   * Header Extraction & Decoding (Ethernet II, IPv4, TCP/UDP).
   * Demonstrates Computer Networks header parsing.
   */
  decodeHeaders(packet: RawPacket): DecodedHeaders {
    const proto = (packet.Protocol || packet.protocol || 'TCP').toUpperCase();
    return {
      ethernet: {
        source_mac: packet.Source_MAC_SIMULATED || packet.source_mac || packet.Client_MAC_SIMULATED || '00:00:00:00:00:00',
        destination_mac: packet.Destination_MAC_SIMULATED || packet.destination_mac || packet.BSSID_SIMULATED || 'FF:FF:FF:FF:FF:FF',
        ether_type: '0x0800 (IPv4)',
      },
      ipv4: {
        version: 4,
        header_length_bytes: 20,
        tos: 0,
        total_length: Number(packet.Bytes_Transferred || packet.bytes_transferred || 64),
        ttl: 64,
        protocol: proto,
        source_ip: packet.Source_IP || packet.source_ip || '0.0.0.0',
        destination_ip: packet.Destination_IP || packet.destination_ip || '0.0.0.0',
      },
      transport: {
        protocol: proto,
        source_port: Number(packet.Source_Port || packet.source_port || 0),
        destination_port: Number(packet.Destination_Port || packet.destination_port || 0),
      },
    };
  }

  /**
   * Formats raw network telemetry into RFC 5424 standard Syslog format.
   * <PRI>VERSION TIMESTAMP HOSTNAME APPNAME PROCID MSGID [STRUCTURED-DATA] MSG
   */
  formatToSyslog(packet: RawPacket): string {
    const pri = 134; // Facility 16 (local0) * 8 + Severity 6 (Informational)
    const version = 1;
    const ts = packet.Timestamp
      ? new Date(packet.Timestamp).toISOString()
      : (packet.timestamp_utc || new Date().toISOString());
    const hostname = 'campus-sensor-01';
    const appName = 'netsentinel-e1';
    const procId = '-';
    const msgId = packet.Log_Type || packet.log_type || 'TRAFFIC';

    // Structured wireless IEEE 802.11 metadata
    const metaParts: string[] = [];
    const apId = packet.Access_Point_ID_SIMULATED || packet.ap_id;
    if (apId) metaParts.push(`ap_id="${apId}"`);
    const ssid = packet.SSID_SIMULATED || packet.ssid;
    if (ssid) metaParts.push(`ssid="${ssid}"`);
    const bssid = packet.BSSID_SIMULATED || packet.bssid;
    if (bssid) metaParts.push(`bssid="${bssid}"`);
    const clientMac = packet.Client_MAC_SIMULATED || packet.client_mac;
    if (clientMac) metaParts.push(`client_mac="${clientMac}"`);
    const rssi = packet.RSSI_dBm_SIMULATED || packet.rssi_dbm;
    if (rssi != null) metaParts.push(`rssi="${rssi}"`);
    const band = packet.WiFi_Band_SIMULATED || packet.wifi_band;
    if (band) metaParts.push(`band="${band}"`);
    const channel = packet.WiFi_Channel_SIMULATED || packet.wifi_channel;
    if (channel != null) metaParts.push(`channel="${channel}"`);
    const frameType = packet.IEEE80211_Frame_Type_SIMULATED || packet.frame_type;
    if (frameType) metaParts.push(`frame_type="${frameType}"`);

    const structuredData = metaParts.length > 0 ? `[wireless@campus ${metaParts.join(' ')}]` : '-';

    // Syslog payload parameters
    const sIp = packet.Source_IP || packet.source_ip || '0.0.0.0';
    const sPort = packet.Source_Port || packet.source_port || 0;
    const dIp = packet.Destination_IP || packet.destination_ip || '0.0.0.0';
    const dPort = packet.Destination_Port || packet.destination_port || 0;
    const proto = (packet.Protocol || packet.protocol || 'TCP').toUpperCase();
    const bytes = packet.Bytes_Transferred || packet.bytes_transferred || 0;
    const packets = packet.Packet_Count || packet.packet_count || 1;
    const dnsQuery = packet.DNS_Query || packet.dns_query;

    const payload = [
      `src=${sIp}`,
      `sport=${sPort}`,
      `dst=${dIp}`,
      `dport=${dPort}`,
      `proto=${proto}`,
      `bytes=${bytes}`,
      `packets=${packets}`,
      dnsQuery ? `query=${dnsQuery}` : null,
      `type=${msgId}`,
    ].filter(Boolean).join(' ');

    return `<${pri}>${version} ${ts} ${hostname} ${appName} ${procId} ${msgId} ${structuredData} ${payload}`;
  }

  /**
   * Forwards a raw telemetry packet as an RFC 5424 syslog event into E2's Circular Queue.
   */
  async captureAndForward(packet: RawPacket): Promise<string | null> {
    if (!this.matchesBpfFilter(packet)) {
      return null;
    }

    const syslogString = this.formatToSyslog(packet);
    this.eventsCaptured++;

    if (this.onSyslogForward) {
      await this.onSyslogForward(syslogString, packet);
    }
    return syslogString;
  }

  /**
   * RFC 4180 compliant CSV parser for telemetry files.
   */
  static parseCSV(csvText: string): RawPacket[] {
    const lines = csvText.trim().split(/\r?\n/);
    if (lines.length < 2) return [];

    const parseLine = (line: string): string[] => {
      const result: string[] = [];
      let current = '';
      let inQuotes = false;
      for (let i = 0; i < line.length; i++) {
        const char = line[i];
        if (char === '"') {
          if (inQuotes && line[i + 1] === '"') {
            current += '"';
            i++;
          } else {
            inQuotes = !inQuotes;
          }
        } else if (char === ',' && !inQuotes) {
          result.push(current.trim());
          current = '';
        } else {
          current += char;
        }
      }
      result.push(current.trim());
      return result;
    };

    const headers = parseLine(lines[0]);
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

    return records;
  }
}

export const e1TrafficCollector = new TrafficCollectionEngine();
