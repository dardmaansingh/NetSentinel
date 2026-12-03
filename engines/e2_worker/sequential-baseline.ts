/**
 * E2 Module: Sequential Log Processing Baseline
 * Single-threaded reference baseline used to measure speedup vs 1, 2, 4, 8, 16 worker threads.
 */

import { FaultRecord, NetworkLogRecord, WorkerBenchmarkRun } from '../../src/types';
import { runModularHandlers } from './handlers';

export function runSequentialBaseline(logs: NetworkLogRecord[]): {
  results: FaultRecord[];
  benchmark: WorkerBenchmarkRun;
} {
  const start = performance.now();
  const seenFingerprints = new Set<string>();
  const results: FaultRecord[] = [];
  let duplicatesSkipped = 0;

  for (const log of logs) {
    const faults = runModularHandlers(log, 0);
    for (const flt of faults) {
      if (seenFingerprints.has(flt.fingerprint)) {
        duplicatesSkipped++;
        continue;
      }
      seenFingerprints.add(flt.fingerprint);
      results.push(flt);
    }
  }

  const durationMs = Math.max(0.1, Number((performance.now() - start).toFixed(3)));
  return {
    results,
    benchmark: {
      mode: 'sequential',
      workers: 1,
      records_processed: logs.length,
      faults_detected: results.length,
      duplicates_skipped: duplicatesSkipped,
      duration_ms: durationMs,
      events_per_sec: Math.round((logs.length / durationMs) * 1000),
    },
  };
}
