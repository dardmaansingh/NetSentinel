import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { TrafficCollectionEngine } from '@/engines/e1_capture';
import { LogProcessingEngine } from '@/engines/e2_worker';
import { RuleEngine } from '@/engines/e3_detection';
import { LogAlertManagementEngine } from '@/engines/e4_storage';
import { RawPacket } from '@/types';

const SCENARIOS: Record<string, { title: string; count: number; logType: string }> = {
  'high-traffic': { title: 'High Traffic Burst', count: 35, logType: 'HIGH_TRAFFIC' },
  'port-scan':    { title: 'Port Scan Simulation', count: 20, logType: 'PORT_SCAN_SIMULATION' },
  'dns-flood':    { title: 'DNS Flood Attack', count: 24, logType: 'DNS_ACTIVITY' },
  'rogue-ap':     { title: 'Rogue AP Detection', count: 8, logType: 'ROGUE_AP_DETECTED' },
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();

  const name = String(req.query.scenario ?? '');
  const info = SCENARIOS[name] ?? { title: name, count: 10, logType: 'TRAFFIC_ANOMALY' };

  try {
    await db.initialize();
    const e1 = new TrafficCollectionEngine();
    const e2 = new LogProcessingEngine({ queueCapacity: 256, numWorkers: 4 });
    const e3 = new RuleEngine();
    const e4 = new LogAlertManagementEngine();

    e1.setQueueForwarder(async (syslog, raw) => { await e2.enqueue(syslog, raw); });
    e2.setProcessedLogHandler(async (log, faults) => {
      await e4.storeLog(log);
      if (faults && faults.length > 0) await e4.storeFaults(faults);
      await e3.processLog(log);
    });
    e2.setWindowSummaryHandler(async (summaries) => {
      await e4.storeSummaries(summaries);
      await e3.detectFromSummaries(summaries);
    });
    e3.setAlertHandler(async (alert) => { await e4.storeAlert(alert); });

    const baseMs = Date.now();
    for (let i = 0; i < info.count; i++) {
      const pkt: RawPacket = {
        Timestamp: new Date(baseMs + i * 500).toISOString(),
        Source_IP: '10.99.10.25',
        Destination_IP: name === 'dns-flood' ? '192.0.2.53' : '198.51.100.80',
        Source_Port: 45000 + i,
        Destination_Port: name === 'port-scan' ? 1000 + i : name === 'dns-flood' ? 53 : 443,
        Protocol: name === 'dns-flood' ? 'UDP' : 'TCP',
        Bytes_Transferred: name === 'high-traffic' ? 15000 : 640,
        Packet_Count: name === 'high-traffic' ? 20 : 2,
        DNS_Query: name === 'dns-flood' ? `tunnel-${i}.c2-beacon.example` : '',
        Log_Type: info.logType,
        Access_Point_ID_SIMULATED: 'AP-ACA-01',
        SSID_SIMULATED: name === 'rogue-ap' ? 'Campus-Free-EvilTwin' : 'Campus-WiFi-Staff',
      };
      await e1.captureAndForward(pkt, { skipDedup: true });
    }

    while (!e2.circularQueue.isEmpty() || e2.activeWorkers > 0) {
      await new Promise(r => setTimeout(r, 15));
    }
    await e2.flushWindow();
    db.saveImmediate();

    res.status(200).json({
      status: 'triggered',
      triggered: name,
      title: info.title,
      events_generated: e4.logsStoredCount,
      alerts_generated: e4.alertsStoredCount,
      triggered_at: new Date().toISOString(),
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
