const express = require('express');
const router = express.Router();
const { syntheticService } = require('../services/synthetic-generator');

router.get('/status', (req, res) => {
  res.json({
    running: syntheticService.running,
    paused: syntheticService.paused,
    events_per_second: syntheticService.eventsPerSecond,
    anomaly_rate: syntheticService.anomalyRate,
  });
});

router.post('/pause', (req, res) => {
  syntheticService.pause();
  res.json({ status: 'paused' });
});

router.post('/resume', (req, res) => {
  syntheticService.resume();
  res.json({ status: 'resumed' });
});

router.post('/rate', (req, res) => {
  const eps = req.body.events_per_second || req.body.rate || 2.0;
  syntheticService.setRate(eps);
  res.json({ events_per_second: syntheticService.eventsPerSecond });
});

router.post('/trigger/port-scan', async (req, res) => {
  const events = await syntheticService.triggerPortScan();
  res.json({ triggered: 'port_scan', events_generated: events.length });
});

router.post('/trigger/dns-spike', async (req, res) => {
  const count = req.body.count || 35;
  const events = await syntheticService.triggerDnsSpike(count);
  res.json({ triggered: 'dns_spike', events_generated: events.length });
});

router.post('/trigger/brute-force', async (req, res) => {
  const count = req.body.count || 20;
  const events = await syntheticService.triggerBruteForce(count);
  res.json({ triggered: 'brute_force', events_generated: events.length });
});

router.post('/trigger/bandwidth-anomaly', async (req, res) => {
  await syntheticService.triggerBandwidthAnomaly();
  res.json({ triggered: 'bandwidth_anomaly' });
});

module.exports = router;

