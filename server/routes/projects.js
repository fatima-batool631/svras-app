const express = require('express');
const { verifyToken } = require('../middleware/auth');
const {
  createProject,
  getProjects,
  updateProject,
  deleteProject,
  addDependency,
  getDependencies,
} = require('../controllers/projectController');

const router = express.Router();

router.use(verifyToken);

router.post('/', createProject);
router.get('/', getProjects);
router.put('/:id', updateProject);
router.delete('/:id', deleteProject);
router.post('/:id/dependencies', addDependency);
router.get('/:id/dependencies', getDependencies);

module.exports = router;
