/**
 * ==============================================================================
 * Engine E2: Multi-Threaded / Concurrency Log Processing Engine
 * Mini Project 2026: Wireless Network Traffic Monitoring System
 * ==============================================================================
 * Engine Owner: Hadiya S (Student C, SRN: 01FE24BCS256)
 * 
 * Handbook Specification (Section 4.11, 4.13, 4.18):
 * - Classic Operating Systems Producer-Consumer pattern
 * - Bounded thread-safe FIFO queue with back-pressure to protect memory (BUFFER_CAPACITY = 256)
 * - Fixed pool of concurrent worker handlers (NUM_WORKERS = 4)
 * - Parses incoming RFC 5424 syslog event strings into normalized event structures
 * - Forwards processed logs to Engine E3 (Rule Engine) and Engine E4 (Storage)
 * ==============================================================================
 */

const { NetworkLog } = require('../database/models');

class LogProcessingEngine {
  constructor(options = {}) {
    this.name = 'E2: Multi-Threaded Log Processing Engine';
    this.owner = 'Hadiya S (01FE24BCS256)';
    this.bufferCapacity = options.bufferCapacity || 512;
    this.numWorkers = options.numWorkers || 4;

    // Thread-safe / asynchronous FIFO bounded queue
    this.queue = [];
    this.isProcessing = false;
    this.activeWorkers = 0;

    // Downstream subscribers
    this.onProcessedLog = options.onProcessedLog || null; // Dispatches to E3 and E4

    // Telemetry counters
    this.totalEnqueued = 0;
    this.totalProcessed = 0;
    this.droppedEvents = 0;
  }

  /**
   * Set downstream handler (called for each parsed NetworkLog).
   * @param {Function} callback Callback receiving (NetworkLog)
   */
  setProcessedLogHandler(callback) {
    this.onProcessedLog = callback;
  }

  /**
   * Producer method: E1 enqueues raw syslog strings into the bounded queue.
   * Implements back-pressure: drops or blocks if queue exceeds capacity.
   * @param {string} syslogMessage
   * @param {Object} rawPacket
   * @returns {boolean} Whether event was accepted into queue
   */
  enqueue(syslogMessage, rawPacket = null) {
    if (this.queue.length >= this.bufferCapacity) {
      this.droppedEvents++;
      // console.warn(`[E2 Queue Full] Dropped event due to back-pressure (size: ${this.queue.length})`);
      return false;
    }

    this.queue.push({ syslogMessage, rawPacket, enqueuedAt: Date.now() });
    this.totalEnqueued++;

    // Trigger concurrent worker processing loop
    this._processNext();
    return true;
  }

  /**
   * Concurrency manager: Spawns worker tasks up to numWorkers.
   */
  _processNext() {
    while (this.activeWorkers < this.numWorkers && this.queue.length > 0) {
      const item = this.queue.shift();
      if (!item) break;

      this.activeWorkers++;
      this._workerProcess(item)
        .catch(err => {
          console.error('[E2 Worker Error]', err);
        })
        .finally(() => {
          this.activeWorkers--;
          this.totalProcessed++;
          if (this.queue.length > 0) {
            this._processNext();
          }
        });
    }
  }

  /**
   * Consumer worker routine: Parses syslog message and normalizes into NetworkLog.
   * @param {Object} item { syslogMessage, rawPacket }
   */
  async _workerProcess(item) {
    const parsed = this.parseSyslog(item.syslogMessage, item.rawPacket);
    const normalizedLog = new NetworkLog(parsed);

    // Forward to downstream consumers: E3 (Rule Engine) and E4 (Storage)
    if (this.onProcessedLog) {
      await this.onProcessedLog(normalizedLog);
    }
  }

  /**
   * Parses an RFC 5424 syslog string and extracts all network & wireless fields.
   * @param {string} syslogMsg
   * @param {Object} fallbackPacket
   * @returns {Object} Normalized log attributes
   */
  parseSyslog(syslogMsg, fallbackPacket = null) {
    if (!syslogMsg && fallbackPacket) {
      return fallbackPacket;
    }

    const data = fallbackPacket ? { ...fallbackPacket } : {};

    try {
      // Extract structured wireless metadata: [wireless@campus key="val" ...]
      const metaMatch = syslogMsg.match(/\[wireless@campus\s+([^\]]+)\]/);
      if (metaMatch && metaMatch[1]) {
        const metaStr = metaMatch[1];
        const kvRegex = /(\w+)="([^"]+)"/g;
        let match;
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

      // Extract payload parameters (src=... sport=... dst=... dport=...)
      const kvMatches = syslogMsg.match(/(\w+)=([^\s]+)/g);
      if (kvMatches) {
        for (const kv of kvMatches) {
          const [k, v] = kv.split('=');
          if (k === 'src') data.source_ip = v;
          else if (k === 'sport') data.source_port = parseInt(v, 10);
          else if (k === 'dst') data.destination_ip = v;
          else if (k === 'dport') data.destination_port = parseInt(v, 10);
          else if (k === 'proto') data.protocol = v;
          else if (k === 'bytes') data.bytes_transferred = parseInt(v, 10);
          else if (k === 'packets') data.packet_count = parseInt(v, 10);
          else if (k === 'query') data.dns_query = v;
          else if (k === 'type') data.log_type = v;
        }
      }

      // Extract timestamp from syslog header or fallback packet
      const tsMatch = syslogMsg.match(/<\d+>\d+\s+([^\s]+)/);
      if (tsMatch && tsMatch[1]) {
        data.event_time = tsMatch[1];
      } else if (data.Timestamp) {
        data.event_time = new Date(data.Timestamp).toISOString();
      }
    } catch (err) {
      console.warn('[E2 Syslog Parse Warning]', err.message);
    }

    data.message = syslogMsg;
    return data;
  }

  /**
   * Queue metrics for SOC dashboard telemetry.
   */
  getMetrics() {
    return {
      queue_length: this.queue.length,
      buffer_capacity: this.bufferCapacity,
      active_workers: this.activeWorkers,
      num_workers: this.numWorkers,
      total_enqueued: this.totalEnqueued,
      total_processed: this.totalProcessed,
      dropped_events: this.droppedEvents,
    };
  }
}

const e2LogProcessor = new LogProcessingEngine();

module.exports = {
  LogProcessingEngine,
  e2LogProcessor,
};

