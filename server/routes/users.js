const express = require('express');
const { verifyToken, checkRole } = require('../middleware/auth');
const {
  getAllUsers,
  updateUserRole,
  deleteUser,
} = require('../controllers/userController');

const router = express.Router();

router.use(verifyToken, checkRole('admin'));

router.get('/', getAllUsers);
router.put('/:id/role', updateUserRole);
router.delete('/:id', deleteUser);

module.exports = router;
