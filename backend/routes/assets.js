const express = require('express');
const router = express.Router();
const db = require('../database/db');

// ── Asset Inventory Endpoints ──────────────────────────────────────────────

router.get('/assets', (req, res) => {
  try {
    const assetType = req.query.asset_type;
    const isAuthorized = req.query.is_authorized;
    const page = Math.max(1, parseInt(req.query.page || 1, 10));
    const pageSize = Math.min(500, Math.max(1, parseInt(req.query.page_size || 100, 10)));
    const offset = (page - 1) * pageSize;

    const where = [];
    const params = [];
    if (assetType) {
      where.push('asset_type = ?');
      params.push(assetType);
    }
    if (isAuthorized !== undefined) {
      where.push('is_authorized = ?');
      params.push(isAuthorized === 'true' || isAuthorized === '1' ? 1 : 0);
    }

    const whereSQL = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = db.queryOne(`SELECT count(*) as total FROM network_assets ${whereSQL}`, params);
    const total = totalRow ? totalRow.total : 0;

    const rows = db.query(
      `SELECT * FROM network_assets ${whereSQL} ORDER BY name ASC LIMIT ? OFFSET ?`,
      [...params, pageSize, offset]
    );

    res.json({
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
  } catch (err) {
    console.error('[Assets Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.post('/assets', (req, res) => {
  try {
    const b = req.body;
    const id = b.id || `AST-${Date.now()}`;
    const now = new Date().toISOString();

    db.execute(
      `INSERT INTO network_assets (
        id, asset_type, name, hostname, ip_address, mac_address, vendor, location,
        description, ap_id, ssid, switch_id, switch_port, vlan_id, is_authorized,
        status, last_seen, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id, b.asset_type || 'station', b.name || 'Campus Device', b.hostname || null,
        b.ip_address || null, b.mac_address || null, b.vendor || null, b.location || 'Campus',
        b.description || null, b.ap_id || null, b.ssid || null, b.switch_id || null,
        b.switch_port || null, b.vlan_id || null, b.is_authorized !== undefined ? (b.is_authorized ? 1 : 0) : 1,
        b.status || 'online', now, now, now
      ]
    );

    const asset = db.queryOne('SELECT * FROM network_assets WHERE id = ?', [id]);
    res.json({
      id: asset.id,
      asset_type: asset.asset_type,
      name: asset.name,
      hostname: asset.hostname,
      ip_address: asset.ip_address,
      mac_address: asset.mac_address,
      vendor: asset.vendor,
      location: asset.location,
      ap_id: asset.ap_id,
      ssid: asset.ssid,
      switch_id: asset.switch_id,
      switch_port: asset.switch_port,
      vlan_id: asset.vlan_id,
      is_authorized: Boolean(asset.is_authorized),
      status: asset.status,
      last_seen: asset.last_seen,
    });
  } catch (err) {
    console.error('[Create Asset Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/assets/:id', (req, res) => {
  try {
    const asset = db.queryOne('SELECT * FROM network_assets WHERE id = ?', [req.params.id]);
    if (!asset) {
      return res.status(404).json({ detail: 'Asset not found' });
    }
    res.json({
      id: asset.id,
      asset_type: asset.asset_type,
      name: asset.name,
      hostname: asset.hostname,
      ip_address: asset.ip_address,
      mac_address: asset.mac_address,
      vendor: asset.vendor,
      location: asset.location,
      ap_id: asset.ap_id,
      ssid: asset.ssid,
      switch_id: asset.switch_id,
      switch_port: asset.switch_port,
      vlan_id: asset.vlan_id,
      is_authorized: Boolean(asset.is_authorized),
      status: asset.status,
      last_seen: asset.last_seen,
    });
  } catch (err) {
    console.error('[Get Asset Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

// ── Access Points Endpoints ──────────────────────────────────────────────────

router.get('/access-points', (req, res) => {
  try {
    const aps = db.query("SELECT * FROM network_assets WHERE asset_type = 'access_point' ORDER BY name ASC");

    const enriched = aps.map(ap => {
      const apIdentifier = ap.ap_id || ap.id;
      const countRow = db.queryOne(`
        SELECT (
          (SELECT count(*) FROM network_logs WHERE ap_id = ?) +
          (SELECT count(*) FROM network_events WHERE ap_id = ?)
        ) as total
      `, [apIdentifier, apIdentifier]);
      const eventCount = countRow ? countRow.total : 0;

      const alertRow = db.queryOne(`
        SELECT count(*) as total FROM alerts
        WHERE ap_id = ? AND status != 'resolved' AND status != 'CLOSED'
      `, [apIdentifier]);
      const alertCount = alertRow ? alertRow.total : 0;

      return {
        id: ap.id,
        asset_type: 'access_point',
        name: ap.name,
        hostname: ap.hostname,
        ip_address: ap.ip_address,
        mac_address: ap.mac_address,
        vendor: ap.vendor,
        location: ap.location,
        ap_id: ap.ap_id || ap.id,
        ssid: ap.ssid,
        switch_id: ap.switch_id,
        switch_port: ap.switch_port,
        vlan_id: ap.vlan_id,
        is_authorized: Boolean(ap.is_authorized),
        status: ap.status,
        last_seen: ap.last_seen,
        recent_event_count: eventCount,
        open_alert_count: alertCount,
      };
    });

    res.json({ total: enriched.length, items: enriched });
  } catch (err) {
    console.error('[Access Points Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/access-points/:apId/events', (req, res) => {
  try {
    const apId = req.params.apId;
    const page = Math.max(1, parseInt(req.query.page || 1, 10));
    const pageSize = Math.min(200, Math.max(1, parseInt(req.query.page_size || 50, 10)));
    const offset = (page - 1) * pageSize;

    const countRow = db.queryOne(`
      SELECT (
        (SELECT count(*) FROM network_logs WHERE ap_id = ?) +
        (SELECT count(*) FROM network_events WHERE ap_id = ?)
      ) as total
    `, [apId, apId]);
    const total = countRow ? countRow.total : 0;

    const rows = db.query(`
      SELECT * FROM (
        SELECT log_id as id, event_time as timestamp_utc, event_type, source_ip, destination_ip, protocol, dns_query as domain, simulated
        FROM network_logs WHERE ap_id = ?
        UNION ALL
        SELECT id, timestamp_utc, event_type, source_ip, destination_ip, protocol, domain, simulated
        FROM network_events WHERE ap_id = ?
      ) ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?
    `, [apId, apId, pageSize, offset]);

    res.json({
      ap_id: apId,
      total,
      items: rows.map(r => ({
        id: r.id,
        timestamp_utc: r.timestamp_utc,
        event_type: r.event_type || 'flow_record',
        source_ip: r.source_ip,
        destination_ip: r.destination_ip,
        protocol: r.protocol,
        domain: r.domain,
        simulated: Boolean(r.simulated),
      })),
    });
  } catch (err) {
    console.error('[AP Events Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/access-points/:apId/alerts', (req, res) => {
  try {
    const apId = req.params.apId;
    const rows = db.query(`
      SELECT id, alert_id, title, severity, status, first_seen
      FROM alerts
      WHERE ap_id = ?
      ORDER BY first_seen DESC
      LIMIT 50
    `, [apId]);

    res.json({
      ap_id: apId,
      items: rows.map(r => ({
        id: r.alert_id || r.id,
        title: r.title,
        severity: r.severity,
        status: r.status,
        first_seen: r.first_seen,
      })),
    });
  } catch (err) {
    console.error('[AP Alerts Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

module.exports = router;

