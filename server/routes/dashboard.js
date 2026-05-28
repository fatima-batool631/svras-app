const express = require('express');
const { verifyToken } = require('../middleware/auth');
const { getDashboard } = require('../controllers/dashboardController');

const router = express.Router();

router.use(verifyToken);

router.get('/:scanId', getDashboard);

module.exports = router;
