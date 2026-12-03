/**
 * ==============================================================================
 * Engine E1: Capture & Clean (Single-Threaded, No Threads Needed)
 * Folder: src/engines/e1_capture/
 * ==============================================================================
 * 1. Captures raw traffic / telemetry records
 * 2. Applies BPF filter early to drop unwanted packets
 * 3. Parses packets into structured fields (time, src_ip, dst_ip, ports, protocol, bytes, state)
 * 4. Validates each record & removes duplicates
 * 5. Sends clean record + RFC 5424 syslog message to Engine E2
 * Output example: "10.0.0.5 -> 8.8.8.8, port 53, udp, 120 bytes"
 * ==============================================================================
 */

import { CleanTrafficEvent, RawPacket } from '../../src/types';
import { BpfFilter, matchesBpfFilter } from './bpf-filter';
import { DecodedHeaders, decodePacketHeaders, formatToSyslog, parseCSV, parsePacketToCleanEvent, validateAndParseUploadedFile, INVALID_HISTORICAL_EVENTS_MSG } from './parser';
import { RecordDeduplicator } from './deduplicator';

export type { BpfFilter, DecodedHeaders };
export { INVALID_HISTORICAL_EVENTS_MSG, validateAndParseUploadedFile };

export class TrafficCollectionEngine {
  public readonly name = 'E1: Capture and Clean Engine';
  public readonly subject = 'Computer Networks';
  public eventsCaptured: number = 0;
  public droppedByBpf: number = 0;
  public bpfFilterRules: BpfFilter[] = [];
  public deduplicator: RecordDeduplicator = new RecordDeduplicator();
  public onSyslogForward?: (syslogMsg: string, rawPacket: RawPacket, cleanEvent?: CleanTrafficEvent) => Promise<void> | void;

  constructor(options: { bpfFilters?: BpfFilter[] } = {}) {
    this.bpfFilterRules = options.bpfFilters || [];
  }

  // Register E2 receiver forwarder callback
  setQueueForwarder(forwarder: (syslogMsg: string, rawPacket: RawPacket, cleanEvent?: CleanTrafficEvent) => Promise<void> | void) {
    this.onSyslogForward = forwarder;
  }

  // Expose BPF filter matching for unit tests and inspection
  matchesBpfFilter(packet: RawPacket): boolean {
    return matchesBpfFilter(packet, this.bpfFilterRules);
  }

  // Expose Ethernet/IPv4/Transport header extraction
  decodeHeaders(packet: RawPacket): DecodedHeaders {
    return decodePacketHeaders(packet);
  }

  // Expose RFC 5424 syslog generation
  formatToSyslog(packet: RawPacket): string {
    return formatToSyslog(packet);
  }

  // Parse CSV text into RawPacket[]
  static parseCSV(csvText: string): RawPacket[] {
    return parseCSV(csvText).records;
  }

  // Capture -> BPF filter -> Parse -> Validate & Dedupe -> Forward to E2
  async captureAndForward(packet: RawPacket, options: { skipDedup?: boolean } = {}): Promise<CleanTrafficEvent | null> {
    // Step 1: Drop unwanted packets early using BPF filter
    if (!this.matchesBpfFilter(packet)) {
      this.droppedByBpf++;
      return null;
    }

    // Step 2: Parse packet into structured fields & RFC 5424 syslog
    this.eventsCaptured++;
    const cleanEvent = parsePacketToCleanEvent(packet, this.eventsCaptured);

    // Step 3: Validate fields & drop duplicates
    if (!this.deduplicator.validate(cleanEvent)) {
      return null;
    }
    if (!options.skipDedup && this.deduplicator.isDuplicate(cleanEvent)) {
      return null;
    }

    // Step 4: Forward clean event & syslog message to Engine E2
    if (this.onSyslogForward) {
      await this.onSyslogForward(cleanEvent.syslog_message, cleanEvent.raw_packet, cleanEvent);
    }

    return cleanEvent;
  }

  // Helper to capture an entire batch cleanly
  async captureBatch(packets: RawPacket[], options: { skipDedup?: boolean } = {}): Promise<{
    cleanEvents: CleanTrafficEvent[];
    stats: { captured: number; bpf_dropped: number; invalid_dropped: number; duplicates_dropped: number };
  }> {
    this.deduplicator.reset();
    const startCaptured = this.eventsCaptured;
    const startBpf = this.droppedByBpf;
    const cleanEvents: CleanTrafficEvent[] = [];

    for (const pkt of packets) {
      const evt = await this.captureAndForward(pkt, options);
      if (evt) cleanEvents.push(evt);
    }

    return {
      cleanEvents,
      stats: {
        captured: this.eventsCaptured - startCaptured,
        bpf_dropped: this.droppedByBpf - startBpf,
        invalid_dropped: this.deduplicator.invalidDropped,
        duplicates_dropped: this.deduplicator.duplicatesDropped,
      },
    };
  }
}

export const e1TrafficCollector = new TrafficCollectionEngine();
