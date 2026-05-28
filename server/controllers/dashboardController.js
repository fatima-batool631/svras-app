const Project = require('../models/Project');
const ScanResult = require('../models/ScanResult');
const CVERecord = require('../models/CVERecord');

const isAdmin = (user) => user.role === 'admin';
const isAnalyst = (user) => user.role === 'analyst';

const isProjectOwner = (project, userId) =>
  project.userId.toString() === userId.toString();

const canAccessProject = (project, user) =>
  isAdmin(user) || isAnalyst(user) || isProjectOwner(project, user.id);

const getDashboard = async (req, res) => {
  try {
    const { scanId } = req.params;

    const scan = await ScanResult.findById(scanId);
    if (!scan) {
      return res.status(404).json({ message: 'Scan not found' });
    }

    const project = await Project.findById(scan.projectId);
    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canAccessProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to view this dashboard' });
    }

    const cveList = await CVERecord.find({ scanId: scan._id });

    const countBySeverity = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };

    cveList.forEach((cve) => {
      const key = cve.severity?.toLowerCase();
      if (key && countBySeverity[key] !== undefined) {
        countBySeverity[key]++;
      }
    });

    const severityCounts = {
      Critical: countBySeverity.critical,
      High: countBySeverity.high,
      Medium: countBySeverity.medium,
      Low: countBySeverity.low,
    };

    res.status(200).json({
      riskScore: scan.riskScore,
      totalCVEs: scan.totalCVEs,
      countBySeverity,
      severityCounts,
      cveList,
      projectName: project.name,
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch dashboard', error: error.message });
  }
};

module.exports = { getDashboard };
