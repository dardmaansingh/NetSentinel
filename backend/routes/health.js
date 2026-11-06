const express = require('express');
const router = express.Router();

router.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    service: 'NetSentinel',
    version: '2.0.0',
    timestamp: new Date().toISOString(),
    backend_engine: 'Node.js (JavaScript / Express)',
  });
});

module.exports = router;

