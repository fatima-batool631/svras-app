const express = require('express');
const { verifyToken, checkRole } = require('../middleware/auth');
const { getAllLogs, getLogsByUser } = require('../controllers/auditController');

const router = express.Router();

router.use(verifyToken, checkRole('admin'));

router.get('/', getAllLogs);
router.get('/:userId', getLogsByUser);

module.exports = router;
