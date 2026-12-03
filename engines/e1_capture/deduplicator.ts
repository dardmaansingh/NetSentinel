/**
 * E1 Module: Record Validator & Deduplicator
 * Validates structured fields and suppresses duplicate records early.
 */

import { CleanTrafficEvent } from '../../src/types';

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6_REGEX = /^[0-9a-fA-F:]{2,39}$/;

export function isValidIpAddress(ip?: string | null): boolean {
  if (!ip || typeof ip !== 'string') return false;
  const trimmed = ip.trim();
  return IPV4_REGEX.test(trimmed) || (trimmed.includes(':') && IPV6_REGEX.test(trimmed));
}

export class RecordDeduplicator {
  private seenKeys: Set<string> = new Set();
  public duplicatesDropped: number = 0;
  public invalidDropped: number = 0;
  private readonly maxCacheSize: number;

  constructor(maxCacheSize: number = 100_000) {
    this.maxCacheSize = maxCacheSize;
  }

  // Validate required network/syslog fields before passing downstream
  validate(event: CleanTrafficEvent): boolean {
    if (!event.time || !event.src_ip) {
      this.invalidDropped++;
      return false;
    }
    if (!isValidIpAddress(event.src_ip) && event.src_ip !== '0.0.0.0') {
      this.invalidDropped++;
      return false;
    }
    if (event.bytes < 0 || Number.isNaN(event.bytes)) {
      this.invalidDropped++;
      return false;
    }
    if (event.dst_port < 0 || event.dst_port > 65535 || Number.isNaN(event.dst_port)) {
      this.invalidDropped++;
      return false;
    }
    return true;
  }

  // Deduplicate using exact tuple fingerprint (time + src + dst + dport + proto + bytes + type)
  isDuplicate(event: CleanTrafficEvent): boolean {
    const key = `${event.time}|${event.src_ip}|${event.dst_ip}|${event.dst_port}|${event.protocol}|${event.bytes}|${event.log_type}`;
    if (this.seenKeys.has(key)) {
      this.duplicatesDropped++;
      return true;
    }
    if (this.seenKeys.size >= this.maxCacheSize) {
      this.seenKeys.clear();
    }
    this.seenKeys.add(key);
    return false;
  }

  reset(): void {
    this.seenKeys.clear();
    this.duplicatesDropped = 0;
    this.invalidDropped = 0;
  }
}
