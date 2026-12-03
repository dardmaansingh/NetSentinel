/**
 * E2 Module: Real Multithreaded Worker Pool (Node.js worker_threads)
 * Supports configurable worker counts (1, 2, 4, 8, 16), parallel queue consumption,
 * thread-safe result aggregation without duplicate fault records, and clean shutdown.
 */

import path from 'path';
import { Worker } from 'worker_threads';
import { FaultRecord, NetworkLogRecord, WorkerBenchmarkRun } from '../../src/types';

export const ALLOWED_WORKER_COUNTS = [1, 2, 4, 8, 16] as const;

export function normalizeWorkerCount(count: number): number {
  if (ALLOWED_WORKER_COUNTS.includes(count as any)) return count;
  if (count <= 1) return 1;
  if (count <= 2) return 2;
  if (count <= 4) return 4;
  if (count <= 8) return 8;
  return 16;
}

// Execute a batch of structured logs across N real OS worker threads
export async function runMultithreadedWorkerPool(
  logs: NetworkLogRecord[],
  requestedWorkers: number = 4
): Promise<{
  results: FaultRecord[];
  benchmark: WorkerBenchmarkRun;
}> {
  const numWorkers = normalizeWorkerCount(requestedWorkers);
  const start = performance.now();

  if (logs.length === 0) {
    return {
      results: [],
      benchmark: {
        mode: 'multithreaded',
        workers: numWorkers,
        records_processed: 0,
        faults_detected: 0,
        duplicates_skipped: 0,
        duration_ms: 0.1,
        events_per_sec: 0,
      },
    };
  }

  const workerScriptPath = path.resolve(process.cwd(), 'engines/e2_worker/worker-thread.js');

  // Split logs into bounded chunks for the producer-consumer task queue
  const chunkSize = Math.max(1, Math.ceil(logs.length / (numWorkers * 2)));
  const taskQueue: NetworkLogRecord[][] = [];
  for (let i = 0; i < logs.length; i += chunkSize) {
    taskQueue.push(logs.slice(i, i + chunkSize));
  }

  const rawFaults: FaultRecord[] = [];
  let totalProcessed = 0;

  await new Promise<void>((resolve, reject) => {
    let activeWorkers = 0;
    let settled = false;

    const launchWorker = (workerId: number) => {
      const worker = new Worker(workerScriptPath, { workerData: { workerId } });
      activeWorkers++;

      const dispatchNextOrShutdown = () => {
        if (taskQueue.length > 0) {
          const batch = taskQueue.shift()!;
          worker.postMessage({ type: 'PROCESS_BATCH', batch });
        } else {
          // Queue drained -> signal clean shutdown
          worker.postMessage({ type: 'SHUTDOWN' });
        }
      };

      worker.on('message', (msg) => {
        if (msg.type === 'BATCH_RESULT') {
          totalProcessed += msg.processed;
          if (Array.isArray(msg.faults)) {
            for (const f of msg.faults) rawFaults.push(f);
          }
          dispatchNextOrShutdown();
        } else if (msg.type === 'ERROR') {
          console.error(`[E2 OS Worker #${workerId} Error]`, msg.error);
          dispatchNextOrShutdown();
        }
      });

      worker.on('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      });

      worker.on('exit', () => {
        activeWorkers--;
        if (activeWorkers === 0 && !settled) {
          settled = true;
          resolve();
        }
      });

      dispatchNextOrShutdown();
    };

    const spawnCount = Math.min(numWorkers, taskQueue.length);
    for (let w = 1; w <= spawnCount; w++) {
      launchWorker(w);
    }
  });

  // Thread-safe deduplicated aggregation preserving timestamps & event identifiers
  const seenFingerprints = new Set<string>();
  const dedupedResults: FaultRecord[] = [];
  let duplicatesSkipped = 0;

  for (const flt of rawFaults) {
    if (seenFingerprints.has(flt.fingerprint)) {
      duplicatesSkipped++;
      continue;
    }
    seenFingerprints.add(flt.fingerprint);
    dedupedResults.push(flt);
  }

  const durationMs = Math.max(0.1, Number((performance.now() - start).toFixed(3)));
  return {
    results: dedupedResults,
    benchmark: {
      mode: 'multithreaded',
      workers: numWorkers,
      records_processed: totalProcessed,
      faults_detected: dedupedResults.length,
      duplicates_skipped: duplicatesSkipped,
      duration_ms: durationMs,
      events_per_sec: Math.round((totalProcessed / durationMs) * 1000),
    },
  };
}
