const express = require('express');
const { verifyToken } = require('../middleware/auth');
const { deleteDependency } = require('../controllers/projectController');

const router = express.Router();

router.use(verifyToken);

router.delete('/:depId', deleteDependency);

module.exports = router;
