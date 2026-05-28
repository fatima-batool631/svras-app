const express = require('express');
const { verifyToken } = require('../middleware/auth');
const {
  runScan,
  getScanResults,
  getScanHistory,
} = require('../controllers/scanController');

const router = express.Router();

router.use(verifyToken);

router.get('/history/:projectId', getScanHistory);
router.post('/:projectId', runScan);
router.get('/:scanId', getScanResults);

module.exports = router;
