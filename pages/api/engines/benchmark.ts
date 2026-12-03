/**
 * E2 Multithreading Benchmark Endpoint: GET / POST /api/engines/benchmark
 * Compares E2 Sequential Baseline vs Real OS Worker Threads (1, 2, 4, 8, 16 workers).
 */

import type { NextApiRequest, NextApiResponse } from 'next';
import { runSequentialBaseline, runMultithreadedWorkerPool, ALLOWED_WORKER_COUNTS } from '@/engines/e2_worker';
import { NetworkLogRecord, WorkerBenchmarkRun } from '@/types';

// Generate realistic fault + security workload records for benchmarking
function buildBenchmarkWorkload(count: number): NetworkLogRecord[] {
  const types = [
    'LINK_DOWN',
    'CRC_ERROR',
    'PACKET_DROP',
    'INTERFACE_FLAPPING',
    'ROUTING_FAIL',
    'CPU_HIGH',
    'PORT_SCAN_SIMULATION',
    'HIGH_TRAFFIC',
  ];
  const baseMs = Date.now();
  const records: NetworkLogRecord[] = [];
  for (let i = 0; i < count; i++) {
    const logType = types[i % types.length];
    records.push({
      id: `BENCH-${i}`,
      log_id: `BENCH-${i}`,
      timestamp_utc: new Date(baseMs + i * 1000).toISOString(),
      event_time: new Date(baseMs + i * 1000).toISOString(),
      event_type: 'flow_record',
      source_type: 'benchmark',
      source_ip: `10.10.${(i % 4) + 1}.${(i % 50) + 1}`,
      destination_ip: '198.51.100.53',
      destination_port: 8000 + (i % 30),
      protocol: 'TCP',
      bytes_transferred: 512 + (i % 1024),
      packet_count: 1,
      log_type: logType,
      message: `${logType} simulated event #${i}`,
      simulated: true,
    });
  }
  return records;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    const count = Math.min(5000, Math.max(50, Number(req.body?.record_count || req.query.record_count || 500)));
    const requestedWorkers: number[] = Array.isArray(req.body?.worker_counts)
      ? req.body.worker_counts
      : [...ALLOWED_WORKER_COUNTS];

    const workload = buildBenchmarkWorkload(count);
    const seq = runSequentialBaseline(workload);
    const parallelRuns: WorkerBenchmarkRun[] = [];

    for (const w of requestedWorkers) {
      const result = await runMultithreadedWorkerPool(workload, Number(w));
      parallelRuns.push(result.benchmark);
    }

    return res.status(200).json({
      record_count: count,
      sequential: seq.benchmark,
      multithreaded_runs: parallelRuns,
    });
  } catch (err: unknown) {
    console.error('[Benchmark Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
