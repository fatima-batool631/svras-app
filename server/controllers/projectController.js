const Project = require('../models/Project');
const Dependency = require('../models/Dependency');
const ScanResult = require('../models/ScanResult');
const CVERecord = require('../models/CVERecord');
const Report = require('../models/Report');
const AuditLog = require('../models/AuditLog');

const createAuditLog = async (userId, action, details = '') => {
  await AuditLog.create({ userId, action, details });
};

const isAdmin = (user) => user.role === 'admin';
const isAnalyst = (user) => user.role === 'analyst';
const isDeveloper = (user) => user.role === 'developer';

const isProjectOwner = (project, userId) =>
  project.userId.toString() === userId.toString();

const getProjectById = async (projectId) => {
  return Project.findById(projectId);
};

const canAccessProject = (project, user) =>
  isAdmin(user) || isAnalyst(user) || isProjectOwner(project, user.id);

const canManageProject = (project, user) =>
  isAdmin(user) || (isDeveloper(user) && isProjectOwner(project, user.id));

const canCreateProject = (user) => isAdmin(user) || isDeveloper(user);

const cascadeDeleteProjectData = async (projectId) => {
  const scanResults = await ScanResult.find({ projectId });
  const scanIds = scanResults.map((scan) => scan._id);

  if (scanIds.length > 0) {
    await CVERecord.deleteMany({ scanId: { $in: scanIds } });
    await Report.deleteMany({ scanId: { $in: scanIds } });
    await ScanResult.deleteMany({ projectId });
  }

  await Dependency.deleteMany({ projectId });
};

const createProject = async (req, res) => {
  try {
    if (!canCreateProject(req.user)) {
      return res.status(403).json({ message: 'Only admins and developers can create projects' });
    }

    const { name, description, techStack, status } = req.body;
    const validStatuses = ['Active', 'Pending', 'Completed'];

    if (!name) {
      return res.status(400).json({ message: 'Project name is required' });
    }

    if (status && !validStatuses.includes(status)) {
      return res.status(400).json({ message: 'Invalid project status' });
    }

    const project = await Project.create({
      userId: req.user.id,
      name,
      description,
      status: status || 'Active',
      techStack: techStack || [],
    });

    await createAuditLog(
      req.user.id,
      'PROJECT_CREATED',
      `Project created: ${project.name} (${project._id})`
    );

    res.status(201).json(project);
  } catch (error) {
    res.status(500).json({ message: 'Failed to create project', error: error.message });
  }
};

const getProjects = async (req, res) => {
  try {
    const filter = isAdmin(req.user) || isAnalyst(req.user) ? {} : { userId: req.user.id };
    const projects = await Project.find(filter).sort({ createdAt: -1 });

    res.status(200).json(projects);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch projects', error: error.message });
  }
};

const updateProject = async (req, res) => {
  try {
    const project = await getProjectById(req.params.id);

    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canManageProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to update this project' });
    }

    const { name, description, techStack, status } = req.body;
    const validStatuses = ['Active', 'Pending', 'Completed'];

    if (status !== undefined && !validStatuses.includes(status)) {
      return res.status(400).json({ message: 'Invalid project status' });
    }

    if (name !== undefined) project.name = name;
    if (description !== undefined) project.description = description;
    if (status !== undefined) project.status = status;
    if (techStack !== undefined) project.techStack = techStack;

    await project.save();

    res.status(200).json(project);
  } catch (error) {
    res.status(500).json({ message: 'Failed to update project', error: error.message });
  }
};

const deleteProject = async (req, res) => {
  try {
    const project = await getProjectById(req.params.id);

    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canManageProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to delete this project' });
    }

    await cascadeDeleteProjectData(project._id);
    await Project.findByIdAndDelete(project._id);

    await createAuditLog(
      req.user.id,
      'PROJECT_DELETED',
      `Project deleted: ${project.name} (${project._id})`
    );

    res.status(200).json({ message: 'Project and related data deleted successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Failed to delete project', error: error.message });
  }
};

const addDependency = async (req, res) => {
  try {
    const project = await getProjectById(req.params.id);

    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canManageProject(project, req.user)) {
      return res.status(403).json({ message: 'Only admins and project-owning developers can add dependencies' });
    }

    const { name, version } = req.body;

    if (!name || !version) {
      return res.status(400).json({ message: 'Dependency name and version are required' });
    }

    const dependency = await Dependency.create({
      projectId: project._id,
      name,
      version,
    });

    await createAuditLog(
      req.user.id,
      'DEPENDENCY_ADDED',
      `Dependency added: ${name}@${version} to project ${project.name}`
    );

    res.status(201).json(dependency);
  } catch (error) {
    res.status(500).json({ message: 'Failed to add dependency', error: error.message });
  }
};

const getDependencies = async (req, res) => {
  try {
    const project = await getProjectById(req.params.id);

    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canAccessProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to access this project' });
    }

    const dependencies = await Dependency.find({ projectId: project._id });

    res.status(200).json(dependencies);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch dependencies', error: error.message });
  }
};

const deleteDependency = async (req, res) => {
  try {
    const dependency = await Dependency.findById(req.params.depId);

    if (!dependency) {
      return res.status(404).json({ message: 'Dependency not found' });
    }

    const project = await getProjectById(dependency.projectId);

    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canManageProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to delete this dependency' });
    }

    await Dependency.findByIdAndDelete(dependency._id);

    await createAuditLog(
      req.user.id,
      'DEPENDENCY_DELETED',
      `Dependency deleted: ${dependency.name}@${dependency.version} from project ${project.name}`
    );

    res.status(200).json({ message: 'Dependency deleted successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Failed to delete dependency', error: error.message });
  }
};

module.exports = {
  createProject,
  getProjects,
  updateProject,
  deleteProject,
  addDependency,
  getDependencies,
  deleteDependency,
};
