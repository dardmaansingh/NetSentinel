/**
 * POST /api/uploads/analyze
 * Authenticated user endpoint to upload historical device CSV/log files,
 * strictly validate format (rejects images/irrelevant files), process through E1->E2->E3->E4,
 * and return detected suspicious activity alerts with minimal latency.
 */

import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { getSessionUser } from '@/lib/auth';
import {
  TrafficCollectionEngine,
  validateAndParseUploadedFile,
  INVALID_HISTORICAL_EVENTS_MSG,
} from '@/engines/e1_capture';
import { LogProcessingEngine } from '@/engines/e2_worker';
import { RuleEngine } from '@/engines/e3_detection';
import { e4ManagementEngine } from '@/engines/e4_storage';
import { Alert, FaultRecord } from '@/types';

export const config = {
  api: {
    bodyParser: {
      sizeLimit: '10mb',
    },
  },
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') {
    return res.status(405).json({ detail: 'Method not allowed' });
  }

  const user = getSessionUser(req);
  if (!user) {
    return res.status(401).json({ detail: 'Authentication required to upload and analyze files.' });
  }

  try {
    await db.initialize();
    const startedMs = performance.now();

    const filename = String(req.body?.filename || '').trim();
    const contentBase64 = req.body?.contentBase64 ? String(req.body.contentBase64) : null;
    const contentText = req.body?.contentText ? String(req.body.contentText) : null;
    const requestedWorkers = Number(req.body?.workers || 4);

    if (!filename || (!contentBase64 && !contentText)) {
      return res.status(400).json({ detail: INVALID_HISTORICAL_EVENTS_MSG, code: 'INVALID_HISTORICAL_EVENTS' });
    }

    const buffer = contentBase64
      ? Buffer.from(contentBase64, 'base64')
      : Buffer.from(contentText!, 'utf-8');

    // E1 Strict Upload Validation: reject images, binaries, non-historical CSVs
    const validation = validateAndParseUploadedFile(filename, buffer);
    if (validation.valid !== true) {
      const errMsg = 'error' in validation ? validation.error : INVALID_HISTORICAL_EVENTS_MSG;
      return res.status(400).json({
        detail: errMsg,
        code: 'INVALID_HISTORICAL_EVENTS',
      });
    }

    const uploadId = `UPL-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

    // Run E1 -> E2 -> E3 -> E4 pipeline scoped cleanly to this uploaded file
    const e1 = new TrafficCollectionEngine();
    const e2 = new LogProcessingEngine({
      queueCapacity: Math.max(512, validation.records.length + 32),
      numWorkers: requestedWorkers,
      windowSeconds: 300,
    });
    const e3 = new RuleEngine();

    const collectedFaults: FaultRecord[] = [];
    const collectedAlerts: Alert[] = [];
    const seenAlertKeys = new Set<string>();

    e1.setQueueForwarder(async (syslog, raw) => {
      await e2.enqueue(syslog, raw);
    });

    e2.setProcessedLogHandler(async (normalizedLog, faults) => {
      if (faults) {
        for (const f of faults) collectedFaults.push(f);
      }
      await e3.processLog(normalizedLog);
    });

    e3.setAlertHandler((alert) => {
      const key = `${alert.rule_id}:${alert.source_ip}:${alert.alert_type}`;
      if (!seenAlertKeys.has(key)) {
        seenAlertKeys.add(key);
        collectedAlerts.push(alert);
      }
    });

    // Step E1: Capture, validate, deduplicate, and forward syslog to E2
    const e1Result = await e1.captureBatch(validation.records);

    // Wait for E2 queue to finish draining
    let guard = 0;
    while (!e2.circularQueue.isEmpty() || e2.activeWorkers > 0) {
      await new Promise(r => setTimeout(r, 10));
      guard++;
      if (guard > 300) break;
    }

    // Close E2 window -> produce per-source-IP summaries & pass JSON batch to E3
    const summaries = await e2.flushWindow(uploadId);
    await e3.detectFromSummaries(summaries, { skipCooldown: true });

    const processingMs = Math.max(1, Math.round(performance.now() - startedMs));

    // Persist upload results in E4 scoped to this user
    const uploadRecord = await e4ManagementEngine.storeUserUploadAnalysis({
      upload_id: uploadId,
      user_id: user.id,
      filename,
      file_size_bytes: buffer.length,
      total_rows: validation.records.length,
      clean_events: e1Result.cleanEvents,
      duplicates_removed: e1Result.stats.duplicates_dropped,
      summaries,
      alerts: collectedAlerts,
      processing_ms: processingMs,
    });

    return res.status(200).json({
      success: true,
      upload: uploadRecord,
      e1_stats: {
        ...e1Result.stats,
        sample_lines: e1Result.cleanEvents.slice(0, 5).map(e => e.summary_line),
      },
      summaries,
      faults: collectedFaults.slice(0, 50),
      alerts: collectedAlerts,
      events_preview: e1Result.cleanEvents.slice(0, 50),
    });
  } catch (err: unknown) {
    console.error('[Upload Analyze Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : 'Failed to analyze uploaded log file.' });
  }
}
