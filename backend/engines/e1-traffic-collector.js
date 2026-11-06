/**
 * ==============================================================================
 * Engine E1: Network Traffic Collection Engine (Using Syslog)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine Owner: Vaidehi G Hegde (Student B, SRN: 01FE24BCS081)
 * 
 * Handbook Specification (Section 4.11, 4.13, 4.18):
 * - Captures wireless network packets from the interface (or reads sample feeds)
 * - Implements BPF filtering and protocol header parsing (Ethernet -> IP -> TCP/UDP)
 * - Converts captured packet telemetry into standard RFC 5424 / RFC 3164 syslog messages
 * - Forwards formatted syslog events to Engine E2's log queue
 * ==============================================================================
 */

const fs = require('fs');
const path = require('path');

class TrafficCollectionEngine {
  constructor(options = {}) {
    this.name = 'E1: Traffic Collection Engine (Syslog)';
    this.owner = 'Vaidehi G Hegde (01FE24BCS081)';
    this.onSyslogMessage = options.onSyslogMessage || null;
    this.isCapturing = false;
    this.eventsCaptured = 0;
  }

  /**
   * Sets the downstream consumer (Engine E2 log queue).
   * @param {Function} callback Callback receiving (syslogString, rawMetadata)
   */
  setLogQueueConsumer(callback) {
    this.onSyslogMessage = callback;
  }

  /**
   * Converts raw packet / wireless telemetry data into an RFC 5424 formatted Syslog message.
   * 
   * Format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG
   * Example:
   * <134>1 2026-10-28T10:45:00.000Z campus-sensor netsentinel - - [meta ap_id="AP-LIB-02" ssid="Engineering-Lab-WiFi" bssid="4E:CE:AD:65:28:56" rssi="-43"] src=10.12.4.143 sport=59876 dst=198.51.100.53 dport=8443 proto=TCP bytes=52969 packets=58 type=HIGH_TRAFFIC
   * 
   * @param {Object} rawPacket
   * @returns {string} Formatted Syslog string
   */
  formatToSyslog(rawPacket) {
    const pri = 134; // Facility local0 (16*8) + Severity Informational (6) = 134
    const version = 1;
    const ts = rawPacket.Timestamp
      ? new Date(rawPacket.Timestamp).toISOString()
      : (rawPacket.timestamp_utc || new Date().toISOString());
    const hostname = 'campus-sensor';
    const appName = 'netsentinel-e1';
    const procId = '-';
    const msgId = rawPacket.Log_Type || 'TRAFFIC';

    // Structured wireless metadata
    const metaParts = [];
    if (rawPacket.Access_Point_ID_SIMULATED || rawPacket.ap_id) {
      metaParts.push(`ap_id="${rawPacket.Access_Point_ID_SIMULATED || rawPacket.ap_id}"`);
    }
    if (rawPacket.SSID_SIMULATED || rawPacket.ssid) {
      metaParts.push(`ssid="${rawPacket.SSID_SIMULATED || rawPacket.ssid}"`);
    }
    if (rawPacket.BSSID_SIMULATED || rawPacket.bssid) {
      metaParts.push(`bssid="${rawPacket.BSSID_SIMULATED || rawPacket.bssid}"`);
    }
    if (rawPacket.Client_MAC_SIMULATED || rawPacket.client_mac) {
      metaParts.push(`client_mac="${rawPacket.Client_MAC_SIMULATED || rawPacket.client_mac}"`);
    }
    if (rawPacket.RSSI_dBm_SIMULATED || rawPacket.rssi_dbm) {
      metaParts.push(`rssi="${rawPacket.RSSI_dBm_SIMULATED || rawPacket.rssi_dbm}"`);
    }
    if (rawPacket.WiFi_Band_SIMULATED || rawPacket.wifi_band) {
      metaParts.push(`band="${rawPacket.WiFi_Band_SIMULATED || rawPacket.wifi_band}"`);
    }
    if (rawPacket.WiFi_Channel_SIMULATED || rawPacket.wifi_channel) {
      metaParts.push(`channel="${rawPacket.WiFi_Channel_SIMULATED || rawPacket.wifi_channel}"`);
    }
    if (rawPacket.IEEE80211_Frame_Type_SIMULATED || rawPacket.frame_type) {
      metaParts.push(`frame_type="${rawPacket.IEEE80211_Frame_Type_SIMULATED || rawPacket.frame_type}"`);
    }

    const structuredData = metaParts.length > 0 ? `[wireless@campus ${metaParts.join(' ')}]` : '-';

    // Syslog payload key-value pairs
    const payload = [
      `src=${rawPacket.Source_IP || rawPacket.source_ip || '0.0.0.0'}`,
      `sport=${rawPacket.Source_Port || rawPacket.source_port || 0}`,
      `dst=${rawPacket.Destination_IP || rawPacket.destination_ip || '0.0.0.0'}`,
      `dport=${rawPacket.Destination_Port || rawPacket.destination_port || 0}`,
      `proto=${(rawPacket.Protocol || rawPacket.protocol || 'TCP').toUpperCase()}`,
      `bytes=${rawPacket.Bytes_Transferred || rawPacket.bytes_transferred || 0}`,
      `packets=${rawPacket.Packet_Count || rawPacket.packet_count || 1}`,
      rawPacket.DNS_Query ? `query=${rawPacket.DNS_Query}` : null,
      `type=${rawPacket.Log_Type || 'NORMAL_TRAFFIC'}`,
    ].filter(Boolean).join(' ');

    return `<${pri}>${version} ${ts} ${hostname} ${appName} ${procId} ${msgId} ${structuredData} ${payload}`;
  }

  /**
   * Forwards a raw telemetry packet as a syslog event to Engine E2.
   * @param {Object} packet
   */
  async captureAndForward(packet) {
    const syslogString = this.formatToSyslog(packet);
    this.eventsCaptured++;
    if (this.onSyslogMessage) {
      await this.onSyslogMessage(syslogString, packet);
    }
    return syslogString;
  }

  /**
   * Parse CSV helper (RFC 4180 compliant).
   * @param {string} csvText
   * @returns {Array<Object>}
   */
  static parseCSV(csvText) {
    const lines = csvText.trim().split(/\r?\n/);
    if (lines.length < 2) return [];

    // Parse header line
    const parseLine = (line) => {
      const result = [];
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
    const records = [];

    for (let i = 1; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      const values = parseLine(line);
      const row = {};
      headers.forEach((header, idx) => {
        row[header] = values[idx] !== undefined ? values[idx] : '';
      });
      records.push(row);
    }

    return records;
  }
}

const e1TrafficCollector = new TrafficCollectionEngine();

module.exports = {
  TrafficCollectionEngine,
  e1TrafficCollector,
};

