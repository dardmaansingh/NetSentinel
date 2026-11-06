const express = require('express');
const router = express.Router();
const db = require('../database/db');
const { e4ManagementEngine } = require('../engines/e4-management-engine');

router.get('', (req, res) => {
  try {
    const result = e4ManagementEngine.searchLogs(req.query);
    res.json(result);
  } catch (err) {
    console.error('[Events Search Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

router.get('/:id', (req, res) => {
  try {
    const eventId = req.params.id;
    let row = db.queryOne('SELECT * FROM network_logs WHERE log_id = ? OR id = ?', [eventId, eventId]);
    if (!row) {
      row = db.queryOne('SELECT * FROM network_events WHERE id = ?', [eventId]);
    }

    if (!row) {
      return res.status(404).json({ detail: 'Event not found' });
    }

    let meta = null;
    if (row.extra_metadata) {
      try { meta = JSON.parse(row.extra_metadata); } catch (_) { meta = row.extra_metadata; }
    }
    if (!meta && (row.bssid || row.rssi_dbm != null || row.frame_type)) {
      meta = {
        bssid: row.bssid,
        rssi_dbm: row.rssi_dbm,
        wifi_band: row.wifi_band,
        wifi_channel: row.wifi_channel,
        frame_type: row.frame_type,
        ap_id: row.ap_id,
        ssid: row.ssid,
        client_mac: row.client_mac,
      };
    }

    res.json({
      id: row.log_id || row.id,
      timestamp_utc: row.event_time || row.timestamp_utc,
      event_type: row.event_type || 'flow_record',
      source_type: row.source_type || 'syslog_e1',
      source_ip: row.source_ip,
      source_port: row.source_port,
      destination_ip: row.destination_ip,
      destination_port: row.destination_port,
      protocol: row.protocol,
      domain: row.dns_query || row.domain,
      dns_record_type: 'A',
      dns_response_code: 'NOERROR',
      ap_id: row.ap_id,
      ssid: row.ssid,
      bssid: row.bssid || null,
      client_mac: row.client_mac,
      rssi_dbm: row.rssi_dbm != null ? row.rssi_dbm : null,
      wifi_band: row.wifi_band || null,
      wifi_channel: row.wifi_channel != null ? row.wifi_channel : null,
      frame_type: row.frame_type || null,
      switch_id: row.ap_id,
      switch_port: row.wifi_channel ? `Ch${row.wifi_channel}` : null,
      vlan_id: row.wifi_band,
      username: '',
      authentication_result: 'SUCCESS',
      bytes_sent: row.bytes_transferred || row.bytes_sent || 0,
      bytes_received: row.bytes_received || 0,
      packets: row.packet_count || row.packets || 1,
      simulated: Boolean(row.simulated),
      extra_metadata: meta,
    });
  } catch (err) {
    console.error('[Get Event Error]', err);
    res.status(500).json({ detail: err.message });
  }
});

module.exports = router;

