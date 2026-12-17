import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { seedInitialData } from '@/database/seed';
import { e4ManagementEngine } from '@engines/e4_storage';

// GET /api/access-points/devices — returns number of devices connected per AP + per-device RF metrics
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'GET') return res.status(405).json({ detail: 'Method not allowed' });
  try {
    await db.initialize();
    await seedInitialData();
    const items = e4ManagementEngine.getDevicesPerAccessPoint();
    const totalConnectedDevices = items.reduce((sum, ap) => sum + ap.connected_devices_count, 0);
    return res.status(200).json({
      total_aps: items.length,
      total_connected_devices: totalConnectedDevices,
      items,
    });
  } catch (err: unknown) {
    console.error('[AP Devices Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
