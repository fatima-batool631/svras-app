const fs = require('fs');
const path = require('path');
const { jsPDF } = require('jspdf');
const Project = require('../models/Project');
const ScanResult = require('../models/ScanResult');
const CVERecord = require('../models/CVERecord');
const Report = require('../models/Report');
const AuditLog = require('../models/AuditLog');

const REPORTS_DIR = path.join(__dirname, '../reports');

const createAuditLog = async (userId, action, details = '') => {
  await AuditLog.create({ userId, action, details });
};

const isAdmin = (user) => user.role === 'admin';
const isAnalyst = (user) => user.role === 'analyst';

const isProjectOwner = (project, userId) =>
  project.userId.toString() === userId.toString();

const canAccessProject = (project, user) =>
  isAdmin(user) || isAnalyst(user) || isProjectOwner(project, user.id);

const canGenerateReport = (user) => isAdmin(user) || isAnalyst(user);

const truncateText = (text, maxLength) => {
  if (!text || text.length <= maxLength) return text || '';
  return `${text.substring(0, maxLength)}...`;
};

const buildPdf = (project, scan, cves) => {
  const doc = new jsPDF();
  let y = 20;

  doc.setFontSize(18);
  doc.text('SVRAS Vulnerability Report', 105, y, { align: 'center' });
  y += 15;

  doc.setFontSize(11);
  doc.text(`Project: ${project.name}`, 14, y);
  y += 7;
  doc.text(`Scan Date: ${new Date(scan.scannedAt).toLocaleString()}`, 14, y);
  y += 7;
  doc.text(`Risk Score: ${scan.riskScore}`, 14, y);
  y += 7;
  doc.text(`Total CVEs: ${scan.totalCVEs}`, 14, y);
  y += 12;

  doc.setFontSize(12);
  doc.text('CVE Table', 14, y);
  y += 8;

  doc.setFontSize(9);
  doc.setFont(undefined, 'bold');
  doc.text('ID', 14, y);
  doc.text('Severity', 55, y);
  doc.text('Score', 85, y);
  doc.text('Description', 110, y);
  y += 6;
  doc.setFont(undefined, 'normal');

  cves.forEach((cve) => {
    if (y > 270) {
      doc.addPage();
      y = 20;
    }

    doc.text(truncateText(cve.cveId, 22), 14, y);
    doc.text(cve.severity, 55, y);
    doc.text(String(cve.cvssScore), 85, y);

    const lines = doc.splitTextToSize(truncateText(cve.description, 120), 85);
    doc.text(lines, 110, y);
    y += Math.max(6, lines.length * 5);
  });

  y += 10;
  if (y > 250) {
    doc.addPage();
    y = 20;
  }

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  cves.forEach((cve) => {
    severityCounts[cve.severity] = (severityCounts[cve.severity] || 0) + 1;
  });

  doc.setFontSize(12);
  doc.text('Summary', 14, y);
  y += 8;
  doc.setFontSize(10);
  doc.text(
    `This report covers ${scan.totalCVEs} vulnerabilities with an average risk score of ${scan.riskScore}.`,
    14,
    y
  );
  y += 7;
  doc.text(
    `Severity breakdown: Critical (${severityCounts.CRITICAL}), High (${severityCounts.HIGH}), Medium (${severityCounts.MEDIUM}), Low (${severityCounts.LOW}), Unknown (${severityCounts.UNKNOWN}).`,
    14,
    y,
    { maxWidth: 180 }
  );

  return doc;
};

const generateReport = async (req, res) => {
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
      return res.status(403).json({ message: 'Not authorized to generate this report' });
    }

    if (!canGenerateReport(req.user)) {
      return res.status(403).json({ message: 'Only admins and analysts can generate reports' });
    }

    const cves = await CVERecord.find({ scanId: scan._id });

    const doc = buildPdf(project, scan, cves);
    const pdfBuffer = Buffer.from(doc.output('arraybuffer'));

    if (!fs.existsSync(REPORTS_DIR)) {
      fs.mkdirSync(REPORTS_DIR, { recursive: true });
    }

    const fileName = `report-${scanId}-${Date.now()}.pdf`;
    const filePath = path.join(REPORTS_DIR, fileName);
    fs.writeFileSync(filePath, pdfBuffer);

    await Report.create({
      scanId: scan._id,
      filePath,
    });

    await createAuditLog(
      req.user.id,
      'REPORT_GENERATED',
      `Report generated for project ${project.name} (scan ${scanId})`
    );

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="svras-report-${scanId}.pdf"`
    );
    res.send(pdfBuffer);
  } catch (error) {
    res.status(500).json({ message: 'Failed to generate report', error: error.message });
  }
};

module.exports = { generateReport };
