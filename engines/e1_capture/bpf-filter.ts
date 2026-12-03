/**
 * E1 Module: Berkeley Packet Filter (BPF)
 * Drops unwanted packets early before deeper parsing or queueing.
 */

import { RawPacket } from '../../src/types';

export interface BpfFilter {
  protocol?: string;
  port?: number;
  ip?: string;
}

// Check if a raw packet satisfies at least one configured BPF filter rule
export function matchesBpfFilter(packet: RawPacket, filters: BpfFilter[]): boolean {
  if (!filters || filters.length === 0) return true;

  const proto = String(packet.Protocol || packet.protocol || '').toUpperCase();
  const sPort = Number(packet.Source_Port ?? packet.source_port ?? 0);
  const dPort = Number(packet.Destination_Port ?? packet.destination_port ?? packet.dst_port ?? 0);
  const sIp = String(packet.Source_IP || packet.source_ip || packet.src_ip || '');
  const dIp = String(packet.Destination_IP || packet.destination_ip || packet.dst_ip || '');

  for (const rule of filters) {
    if (rule.protocol && proto !== rule.protocol.toUpperCase()) continue;
    if (rule.port && sPort !== rule.port && dPort !== rule.port) continue;
    if (rule.ip && sIp !== rule.ip && dIp !== rule.ip) continue;
    return true;
  }
  return false;
}
