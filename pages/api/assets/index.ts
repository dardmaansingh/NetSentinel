import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await db.initialize();
    if (req.method === 'POST') {
      const b = req.body || {};
      const id = b.id || 'AST-' + Date.now();
      const now = new Date().toISOString();
      db.execute(
        'INSERT INTO network_assets (id, asset_type, name, hostname, ip_address, mac_address, vendor, location, description, ap_id, ssid, switch_id, switch_port, vlan_id, is_authorized, status, last_seen, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [id, b.asset_type || 'station', b.name || 'Campus Device', b.hostname || null, b.ip_address || null, b.mac_address || null, b.vendor || null, b.location || 'Campus', b.description || null, b.ap_id || null, b.ssid || null, b.switch_id || null, b.switch_port || null, b.vlan_id || null, b.is_authorized !== undefined ? (b.is_authorized ? 1 : 0) : 1, b.status || 'online', now, now, now]
      );
      const asset = db.queryOne('SELECT * FROM network_assets WHERE id = ?', [id]);
      return res.status(200).json(asset);
    }
    const assetType = req.query.asset_type;
    const page = Math.max(1, parseInt(String(req.query.page || 1), 10));
    const pageSize = Math.min(500, Math.max(1, parseInt(String(req.query.page_size || 100), 10)));
    const offset = (page - 1) * pageSize;
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (assetType) {
      where.push('asset_type = ?');
      params.push(String(assetType));
    }
    const whereSQL = where.length > 0 ? 'WHERE ' + where.join(' AND ') : '';
    const totalRow = db.queryOne<any>('SELECT count(*) as total FROM network_assets ' + whereSQL, params);
    const total = totalRow ? totalRow.total : 0;
    const rows = db.query<any>('SELECT * FROM network_assets ' + whereSQL + ' ORDER BY name ASC LIMIT ? OFFSET ?', [...params, pageSize, offset]);
    res.status(200).json({
      total,
      items: rows.map(a => ({
        id: a.id,
        asset_type: a.asset_type,
        name: a.name,
        hostname: a.hostname,
        ip_address: a.ip_address,
        mac_address: a.mac_address,
        vendor: a.vendor,
        location: a.location,
        ap_id: a.ap_id,
        ssid: a.ssid,
        switch_id: a.switch_id,
        switch_port: a.switch_port,
        vlan_id: a.vlan_id,
        is_authorized: Boolean(a.is_authorized),
        status: a.status,
        last_seen: a.last_seen,
      })),
    });
  } catch (err: unknown) {
    res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
