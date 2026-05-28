const express = require('express');
const { verifyToken } = require('../middleware/auth');
const { generateReport } = require('../controllers/reportController');

const router = express.Router();

router.use(verifyToken);

router.post('/:scanId', generateReport);

module.exports = router;
