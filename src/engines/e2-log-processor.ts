/**
 * ==============================================================================
 * Engine E2: Multi-Threaded / Worker Log Processing Engine (TypeScript)
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Subject Mapping: Operating Systems
 * Faculty Requirements:
 * - Bounded FIFO Queue / Circular Queue (Ring Buffer) as the Waiting Area
 * - Fixed worker thread pool (Producer-Consumer architecture)
 * - Process synchronization using Mutex and Condition Variables
 * - Syslog parsing and normalization into relational NetworkLog structures
 * ==============================================================================
 */

import { CircularQueue } from '../lib/circular-queue';
import { NetworkLogRecord, RawPacket } from '../types';

export interface LogQueueItem {
  id: string;
  syslogMessage: string;
  rawPacket?: RawPacket;
  enqueuedAt: number;
}

export class LogProcessingEngine {
  public readonly name = 'E2: Log Processing Engine';
  public readonly subject = 'Operating Systems';

  // Explicit Circular Queue (Ring Buffer) waiting area
  public readonly circularQueue: CircularQueue<LogQueueItem>;
  public readonly numWorkers: number;
  public activeWorkers: number = 0;
  public isRunning: boolean = false;

  public totalProcessed: number = 0;
  public onProcessedLog?: (log: NetworkLogRecord) => Promise<void> | void;

  constructor(options: { queueCapacity?: number; numWorkers?: number } = {}) {
    const capacity = options.queueCapacity || 512;
    this.numWorkers = options.numWorkers || 4;
    // Instantiate bounded circular queue
    this.circularQueue = new CircularQueue<LogQueueItem>(capacity);
  }

  /**
   * Register downstream consumer (Engine E3 Detection & Engine E4 Persistence).
   */
  setProcessedLogHandler(handler: (log: NetworkLogRecord) => Promise<void> | void) {
    this.onProcessedLog = handler;
  }

  /**
   * Producer Operation: Enqueues an incoming syslog string and telemetry packet
   * into the Circular Queue (Ring Buffer) waiting area.
   */
  async enqueue(syslogMessage: string, rawPacket?: RawPacket): Promise<boolean> {
    const item: LogQueueItem = {
      id: `ITEM-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
      syslogMessage,
      rawPacket,
      enqueuedAt: Date.now(),
    };

    // Thread-safe enqueue into bounded circular queue
    const success = await this.circularQueue.enqueue(item, false);
    if (success) {
      this._scheduleWorker();
    }
    return success;
  }

  /**
   * Consumer Operation / Worker Dispatcher:
   * Dispatches free worker threads to consume items from the circular queue.
   */
  private _scheduleWorker() {
    while (this.activeWorkers < this.numWorkers && !this.circularQueue.isEmpty()) {
      const item = this.circularQueue.dequeueSync();
      if (!item) break;

      this.activeWorkers++;
      this._runWorker(item)
        .catch(err => {
          console.error('[E2 Worker Error]', err);
        })
        .finally(() => {
          this.activeWorkers--;
          this.totalProcessed++;
          if (!this.circularQueue.isEmpty()) {
            this._scheduleWorker();
          }
        });
    }
  }

  /**
   * Worker task: Parses syslog payload and normalizes into NetworkLogRecord.
   */
  private async _runWorker(item: LogQueueItem) {
    const normalized = this.parseSyslog(item.syslogMessage, item.rawPacket);
    if (this.onProcessedLog) {
      await this.onProcessedLog(normalized);
    }
  }

  /**
   * Parses an RFC 5424 syslog string and extracts network & IEEE 802.11 fields.
   */
  parseSyslog(syslogMsg: string, fallbackPacket?: RawPacket): NetworkLogRecord {
    const nowIso = new Date().toISOString();
    const data: Record<string, any> = fallbackPacket ? { ...fallbackPacket } : {};

    try {
      // 1. Extract structured wireless metadata: [wireless@campus key="val" ...]
      const metaMatch = syslogMsg.match(/\[wireless@campus\s+([^\]]+)\]/);
      if (metaMatch && metaMatch[1]) {
        const metaStr = metaMatch[1];
        const kvRegex = /(\w+)="([^"]+)"/g;
        let match: RegExpExecArray | null;
        while ((match = kvRegex.exec(metaStr)) !== null) {
          const [, key, val] = match;
          if (key === 'ap_id') data.ap_id = val;
          else if (key === 'ssid') data.ssid = val;
          else if (key === 'bssid') data.bssid = val;
          else if (key === 'client_mac') data.client_mac = val;
          else if (key === 'rssi') data.rssi_dbm = parseInt(val, 10);
          else if (key === 'band') data.wifi_band = val;
          else if (key === 'channel') data.wifi_channel = parseInt(val, 10);
          else if (key === 'frame_type') data.frame_type = val;
        }
      }

      // 2. Extract payload parameters (src=... sport=... dst=... dport=...)
      const kvMatches = syslogMsg.match(/(\w+)=([^\s]+)/g);
      if (kvMatches) {
        for (const kv of kvMatches) {
          const [k, v] = kv.split('=');
          if (k === 'src') data.source_ip = v;
          else if (k === 'sport') data.source_port = parseInt(v, 10);
          else if (k === 'dst') data.destination_ip = v;
          else if (k === 'dport') data.destination_port = parseInt(v, 10);
          else if (k === 'proto') data.protocol = v.toUpperCase();
          else if (k === 'bytes') data.bytes_transferred = parseInt(v, 10);
          else if (k === 'packets') data.packet_count = parseInt(v, 10);
          else if (k === 'query') data.dns_query = v;
          else if (k === 'type') data.log_type = v;
        }
      }

      // 3. Extract timestamp from syslog header
      const tsMatch = syslogMsg.match(/<\d+>\d+\s+([^\s]+)/);
      if (tsMatch && tsMatch[1]) {
        data.event_time = tsMatch[1];
      } else if (fallbackPacket?.Timestamp) {
        data.event_time = new Date(fallbackPacket.Timestamp).toISOString();
      }
    } catch (err: unknown) {
      console.warn('[E2 Syslog Parse Warning]', err instanceof Error ? err.message : String(err));
    }

    const eventTime = data.event_time || fallbackPacket?.timestamp_utc || (fallbackPacket?.Timestamp ? new Date(fallbackPacket.Timestamp).toISOString() : nowIso);
    const logId = `LOG-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const dnsQuery = data.dns_query || data.domain || fallbackPacket?.DNS_Query || null;

    // Assemble rich IEEE 802.11 metadata
    const extraMeta = {
      bssid: data.bssid || fallbackPacket?.BSSID_SIMULATED || null,
      rssi_dbm: data.rssi_dbm != null ? data.rssi_dbm : (fallbackPacket?.RSSI_dBm_SIMULATED != null ? Number(fallbackPacket.RSSI_dBm_SIMULATED) : null),
      wifi_band: data.wifi_band || fallbackPacket?.WiFi_Band_SIMULATED || null,
      wifi_channel: data.wifi_channel != null ? data.wifi_channel : (fallbackPacket?.WiFi_Channel_SIMULATED != null ? Number(fallbackPacket.WiFi_Channel_SIMULATED) : null),
      frame_type: data.frame_type || fallbackPacket?.IEEE80211_Frame_Type_SIMULATED || null,
      frame_subtype: fallbackPacket?.IEEE80211_Frame_Subtype_SIMULATED || null,
      ap_id: data.ap_id || fallbackPacket?.Access_Point_ID_SIMULATED || null,
      ap_location: fallbackPacket?.AP_Location_SIMULATED || null,
      ssid: data.ssid || fallbackPacket?.SSID_SIMULATED || null,
      client_mac: data.client_mac || fallbackPacket?.Client_MAC_SIMULATED || null,
      source_mac: fallbackPacket?.Source_MAC_SIMULATED || null,
      destination_mac: fallbackPacket?.Destination_MAC_SIMULATED || null,
      provenance: fallbackPacket?.Data_Provenance || null,
      source_report: fallbackPacket?.Source_Report || null,
      source_aggregate_value: fallbackPacket?.Source_Aggregate_Value || null,
      access_type: fallbackPacket?.Access_Type || null,
      to_ds: fallbackPacket?.IEEE80211_To_DS_SIMULATED === 'True' || fallbackPacket?.IEEE80211_To_DS_SIMULATED === true ? 1 : 0,
      from_ds: fallbackPacket?.IEEE80211_From_DS_SIMULATED === 'True' || fallbackPacket?.IEEE80211_From_DS_SIMULATED === true ? 1 : 0,
    };

    return {
      id: logId,
      log_id: logId,
      timestamp_utc: eventTime,
      event_time: eventTime,
      event_type: dnsQuery ? 'dns_query' : 'flow_record',
      source_type: 'syslog_e1',
      source_ip: data.source_ip || fallbackPacket?.Source_IP || '0.0.0.0',
      source_port: data.source_port != null ? data.source_port : Number(fallbackPacket?.Source_Port || 0),
      destination_ip: data.destination_ip || fallbackPacket?.Destination_IP || '0.0.0.0',
      destination_port: data.destination_port != null ? data.destination_port : Number(fallbackPacket?.Destination_Port || 0),
      protocol: (data.protocol || fallbackPacket?.Protocol || 'TCP').toUpperCase(),
      domain: dnsQuery,
      dns_query: dnsQuery,
      dns_record_type: 'A',
      dns_response_code: 'NOERROR',
      log_type: data.log_type || fallbackPacket?.Log_Type || 'NORMAL_TRAFFIC',
      message: syslogMsg,

      // Wireless fields
      ap_id: extraMeta.ap_id,
      ap_location: extraMeta.ap_location,
      ssid: extraMeta.ssid,
      bssid: extraMeta.bssid,
      client_mac: extraMeta.client_mac,
      source_mac: extraMeta.source_mac,
      destination_mac: extraMeta.destination_mac,
      rssi_dbm: extraMeta.rssi_dbm,
      wifi_band: extraMeta.wifi_band,
      wifi_channel: extraMeta.wifi_channel,
      frame_type: extraMeta.frame_type,
      frame_subtype: extraMeta.frame_subtype,
      to_ds: extraMeta.to_ds,
      from_ds: extraMeta.from_ds,

      switch_id: extraMeta.ap_id,
      switch_port: extraMeta.wifi_channel ? `Ch${extraMeta.wifi_channel}` : null,
      vlan_id: extraMeta.wifi_band,
      username: '',
      authentication_result: 'SUCCESS',
      bytes_sent: data.bytes_transferred != null ? data.bytes_transferred : Number(fallbackPacket?.Bytes_Transferred || 0),
      bytes_received: 0,
      bytes_transferred: data.bytes_transferred != null ? data.bytes_transferred : Number(fallbackPacket?.Bytes_Transferred || 0),
      packets: data.packet_count != null ? data.packet_count : Number(fallbackPacket?.Packet_Count || 1),
      packet_count: data.packet_count != null ? data.packet_count : Number(fallbackPacket?.Packet_Count || 1),
      simulated: true,
      extra_metadata: extraMeta,
    };
  }

  /**
   * Waiting area circular queue telemetry metrics for SOC dashboard.
   */
  getMetrics() {
    return {
      circular_queue: this.circularQueue.getStats(),
      active_workers: this.activeWorkers,
      num_workers: this.numWorkers,
      total_processed: this.totalProcessed,
    };
  }
}

export const e2LogProcessor = new LogProcessingEngine();
