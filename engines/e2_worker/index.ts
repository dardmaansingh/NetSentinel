/**
 * ==============================================================================
 * Engine E2: Multithreaded Worker Model & Circular Queue Waiting Area
 * Folder: src/engines/e2_worker/
 * ==============================================================================
 * 1. Receiver/Producer puts syslog messages into a bounded Circular Queue
 * 2. Configurable worker pool (1, 2, 4, 8, 16) consumes events in parallel
 * 3. Workers run 7 modular fault handlers + update Mutex-protected source IP counters
 *    (connections, distinct ports, bytes, failed connections)
 * 4. Timer closes the window (e.g. 5 minutes) & emits WindowSummaries to E3 (JSON batch / POST /api/detect)
 * 5. Also forwards raw structured logs + faults + summaries to E4 for persistence
 * ==============================================================================
 */

import { CircularQueue } from './circular-queue';
import { runModularHandlers } from './handlers';
import { WindowAggregator } from './window-aggregator';
import { runSequentialBaseline } from './sequential-baseline';
import { ALLOWED_WORKER_COUNTS, normalizeWorkerCount, runMultithreadedWorkerPool } from './worker-pool';
import { enrichWirelessTelemetry } from '../e1_capture/wireless-enricher';
import { FaultRecord, NetworkLogRecord, RawPacket, WindowSummary } from '../../src/types';

export { CircularQueue, runModularHandlers, runSequentialBaseline, runMultithreadedWorkerPool, normalizeWorkerCount, ALLOWED_WORKER_COUNTS, WindowAggregator };

export interface LogQueueItem {
  id: string;
  syslogMessage: string;
  rawPacket?: RawPacket;
  enqueuedAt: number;
}

export class LogProcessingEngine {
  public readonly name = 'E2: Worker & Log Processing Engine';
  public readonly subject = 'Operating Systems';

  // Bounded FIFO Circular Queue waiting area
  public readonly circularQueue: CircularQueue<LogQueueItem>;
  public readonly numWorkers: number;
  public readonly aggregator: WindowAggregator;

  public activeWorkers: number = 0;
  public totalProcessed: number = 0;

  // Downstream handlers: E4 raw logs/faults, and E3 window summary batch detection
  public onProcessedLog?: (log: NetworkLogRecord, faults?: FaultRecord[]) => Promise<void> | void;
  public onWindowSummaries?: (summaries: WindowSummary[]) => Promise<void> | void;

  constructor(options: { queueCapacity?: number; numWorkers?: number; windowSeconds?: number } = {}) {
    const capacity = options.queueCapacity || 512;
    this.numWorkers = normalizeWorkerCount(options.numWorkers || 4);
    this.circularQueue = new CircularQueue<LogQueueItem>(capacity);
    this.aggregator = new WindowAggregator(options.windowSeconds || 300); // 5 min default window
  }

  // Register handler for each raw processed log (forwarded to E4 + optionally E3 streaming)
  setProcessedLogHandler(handler: (log: NetworkLogRecord, faults?: FaultRecord[]) => Promise<void> | void) {
    this.onProcessedLog = handler;
  }

  // Register handler when E2 closes a window and sends JSON summary batch to E3
  setWindowSummaryHandler(handler: (summaries: WindowSummary[]) => Promise<void> | void) {
    this.onWindowSummaries = handler;
    this.aggregator.onWindowClose = handler;
  }

  // Start automatic 5-minute window closing timer
  startWindowTimer() {
    this.aggregator.startTimer(this.onWindowSummaries);
  }

  stopWindowTimer() {
    this.aggregator.stopTimer();
  }

  // Producer / Receiver: pushes incoming RFC 5424 syslog message into bounded queue
  async enqueue(syslogMessage: string, rawPacket?: RawPacket): Promise<boolean> {
    const item: LogQueueItem = {
      id: `ITEM-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
      syslogMessage,
      rawPacket,
      enqueuedAt: Date.now(),
    };

    const success = await this.circularQueue.enqueue(item, false);
    if (success) {
      this._scheduleWorker();
    }
    return success;
  }

  // Parallel worker dispatcher draining from the circular queue
  private _scheduleWorker() {
    while (this.activeWorkers < this.numWorkers && !this.circularQueue.isEmpty()) {
      const item = this.circularQueue.dequeueSync();
      if (!item) break;

      const workerSlot = (this.activeWorkers % this.numWorkers) + 1;
      this.activeWorkers++;
      this._runWorker(item, workerSlot)
        .catch(err => console.error('[E2 Worker Error]', err))
        .finally(() => {
          this.activeWorkers--;
          this.totalProcessed++;
          if (!this.circularQueue.isEmpty()) {
            this._scheduleWorker();
          }
        });
    }
  }

  // Worker execution: parse syslog -> run 7 modular fault handlers -> update Mutex counters -> forward raw log
  private async _runWorker(item: LogQueueItem, workerId: number) {
    const normalized = this.parseSyslog(item.syslogMessage, item.rawPacket);
    const faults = runModularHandlers(normalized, workerId);
    const uniqueFaults = await this.aggregator.recordEvent(normalized, faults);

    if (this.onProcessedLog) {
      await this.onProcessedLog(normalized, uniqueFaults);
    }
  }

  // Close current time window and return summaries (also triggers E3 batch callback)
  async flushWindow(uploadId?: string | null): Promise<WindowSummary[]> {
    return this.aggregator.flushWindow(uploadId);
  }

  // Parse RFC 5424 syslog line + IEEE 802.11 structured data into relational NetworkLogRecord
  parseSyslog(syslogMsg: string, fallbackPacket?: RawPacket): NetworkLogRecord {
    const nowIso = new Date().toISOString();
    const data: Record<string, any> = fallbackPacket ? { ...fallbackPacket } : {};

    try {
      const metaMatch = syslogMsg.match(/\[wireless@campus\s+([^\]]+)\]/);
      if (metaMatch && metaMatch[1]) {
        const kvRegex = /(\w+)="([^"]+)"/g;
        let match: RegExpExecArray | null;
        while ((match = kvRegex.exec(metaMatch[1])) !== null) {
          const [, key, val] = match;
          if (key === 'ap_id') data.ap_id = val;
          else if (key === 'ssid') data.ssid = val;
          else if (key === 'bssid') data.bssid = val;
          else if (key === 'client_mac') data.client_mac = val;
          else if (key === 'rssi') data.rssi_dbm = parseInt(val, 10);
          else if (key === 'band') data.wifi_band = val;
          else if (key === 'channel') data.wifi_channel = parseInt(val, 10);
          else if (key === 'rsrp') data.rsrp_dbm = parseInt(val, 10);
          else if (key === 'rsrq') data.rsrq_db = parseFloat(val);
          else if (key === 'net_gen') data.network_gen = val;
          else if (key === 'frame_type') data.frame_type = val;
        }
      }

      const payloadPairs = syslogMsg.match(/(\w+)=([^\s]+)/g);
      if (payloadPairs) {
        for (const pair of payloadPairs) {
          const eqIdx = pair.indexOf('=');
          if (eqIdx === -1) continue;
          const key = pair.slice(0, eqIdx);
          const val = pair.slice(eqIdx + 1);
          if (key === 'src') data.source_ip = val;
          else if (key === 'dst') data.destination_ip = val;
          else if (key === 'sport') data.source_port = parseInt(val, 10);
          else if (key === 'dport') data.destination_port = parseInt(val, 10);
          else if (key === 'proto') data.protocol = val;
          else if (key === 'bytes') data.bytes_transferred = parseInt(val, 10);
          else if (key === 'packets') data.packet_count = parseInt(val, 10);
          else if (key === 'state') data.conn_state = val;
          else if (key === 'query') data.dns_query = val;
          else if (key === 'type') data.log_type = val;
        }
      }

      const tsMatch = syslogMsg.match(/^<\d+>\d+\s+(\S+)\s+/);
      if (tsMatch && tsMatch[1]) {
        data.event_time = new Date(tsMatch[1]).toISOString();
      } else if (fallbackPacket?.Timestamp) {
        data.event_time = new Date(String(fallbackPacket.Timestamp)).toISOString();
      }
    } catch (err: unknown) {
      console.warn('[E2 Syslog Parse Warning]', err instanceof Error ? err.message : String(err));
    }

    const eventTime = data.event_time || fallbackPacket?.timestamp_utc || nowIso;
    const logId = `LOG-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const dnsQuery = data.dns_query || data.domain || fallbackPacket?.DNS_Query || null;
    const connState = String(data.conn_state || fallbackPacket?.Connection_State || fallbackPacket?.conn_state || 'SUCCESS').toUpperCase();

    const rf = enrichWirelessTelemetry({
      source_ip: data.source_ip || fallbackPacket?.Source_IP || '0.0.0.0',
      ap_id: data.ap_id || fallbackPacket?.Access_Point_ID_SIMULATED,
      ap_location: fallbackPacket?.AP_Location_SIMULATED,
      ssid: data.ssid || fallbackPacket?.SSID_SIMULATED,
      bssid: data.bssid || fallbackPacket?.BSSID_SIMULATED,
      client_mac: data.client_mac || fallbackPacket?.Client_MAC_SIMULATED,
      rssi_dbm: data.rssi_dbm ?? fallbackPacket?.RSSI_dBm_SIMULATED,
      wifi_band: data.wifi_band || fallbackPacket?.WiFi_Band_SIMULATED,
      wifi_channel: data.wifi_channel ?? fallbackPacket?.WiFi_Channel_SIMULATED,
      rsrp_dbm: data.rsrp_dbm ?? fallbackPacket?.RSRP_dBm_SIMULATED,
      rsrq_db: data.rsrq_db ?? fallbackPacket?.RSRQ_dB_SIMULATED,
      network_gen: data.network_gen || fallbackPacket?.Network_Gen_SIMULATED,
    });

    const extraMeta = {
      bssid: rf.bssid,
      rssi_dbm: rf.rssi_dbm,
      wifi_band: rf.wifi_band,
      wifi_channel: rf.wifi_channel,
      rsrp_dbm: rf.rsrp_dbm,
      rsrq_db: rf.rsrq_db,
      network_gen: rf.network_gen,
      frame_type: data.frame_type || fallbackPacket?.IEEE80211_Frame_Type_SIMULATED || null,
      frame_subtype: fallbackPacket?.IEEE80211_Frame_Subtype_SIMULATED || null,
      ap_id: rf.ap_id,
      ap_location: rf.ap_location,
      ssid: rf.ssid,
      client_mac: rf.client_mac,
      source_mac: fallbackPacket?.Source_MAC_SIMULATED || null,
      destination_mac: fallbackPacket?.Destination_MAC_SIMULATED || null,
      provenance: fallbackPacket?.Data_Provenance || null,
      source_report: fallbackPacket?.Source_Report || null,
      source_aggregate_value: fallbackPacket?.Source_Aggregate_Value || null,
      access_type: fallbackPacket?.Access_Type || null,
      conn_state: connState,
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
      protocol: String(data.protocol || fallbackPacket?.Protocol || 'TCP').toUpperCase(),
      domain: dnsQuery,
      dns_query: dnsQuery,
      dns_record_type: 'A',
      dns_response_code: 'NOERROR',
      log_type: data.log_type || fallbackPacket?.Log_Type || 'NORMAL_TRAFFIC',
      message: syslogMsg,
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
      rsrp_dbm: extraMeta.rsrp_dbm,
      rsrq_db: extraMeta.rsrq_db,
      network_gen: extraMeta.network_gen,
      frame_type: extraMeta.frame_type,
      frame_subtype: extraMeta.frame_subtype,
      to_ds: extraMeta.to_ds,
      from_ds: extraMeta.from_ds,
      switch_id: extraMeta.ap_id,
      switch_port: extraMeta.wifi_channel ? `Ch${extraMeta.wifi_channel}` : null,
      vlan_id: extraMeta.wifi_band,
      username: '',
      authentication_result: connState,
      bytes_sent: data.bytes_transferred != null ? data.bytes_transferred : Number(fallbackPacket?.Bytes_Transferred || 0),
      bytes_received: 0,
      bytes_transferred: data.bytes_transferred != null ? data.bytes_transferred : Number(fallbackPacket?.Bytes_Transferred || 0),
      packets: data.packet_count != null ? data.packet_count : Number(fallbackPacket?.Packet_Count || 1),
      packet_count: data.packet_count != null ? data.packet_count : Number(fallbackPacket?.Packet_Count || 1),
      simulated: true,
      extra_metadata: extraMeta,
    };
  }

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
