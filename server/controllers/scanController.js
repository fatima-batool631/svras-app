const axios = require('axios');
const semver = require('semver');
const Project = require('../models/Project');
const Dependency = require('../models/Dependency');
const ScanResult = require('../models/ScanResult');
const CVERecord = require('../models/CVERecord');
const AuditLog = require('../models/AuditLog');

const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const OSV_API_URL = 'https://api.osv.dev/v1/query';
const VALID_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const ECOSYSTEM = 'npm';
const REQUEST_TIMEOUT_MS = 30000;

const createAuditLog = async (userId, action, details = '') => {
  await AuditLog.create({ userId, action, details });
};

const isAdmin = (user) => user.role === 'admin';
const isAnalyst = (user) => user.role === 'analyst';

const isProjectOwner = (project, userId) =>
  project.userId.toString() === userId.toString();

const canAccessProject = (project, user) =>
  isAdmin(user) || isAnalyst(user) || isProjectOwner(project, user.id);

const canRunSecurityScan = (user) => isAdmin(user) || isAnalyst(user);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const logScan = (...args) => console.log('[vuln-scan]', ...args);
const logScanError = (...args) => console.error('[vuln-scan]', ...args);

const mapSeverity = (severity) => {
  const upper = (severity || 'UNKNOWN').toUpperCase();
  return VALID_SEVERITIES.includes(upper) ? upper : 'UNKNOWN';
};

const severityFromScore = (score = 0) => {
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  if (score > 0) return 'LOW';
  return 'UNKNOWN';
};

const createSeverityCounts = () => ({
  Critical: 0,
  High: 0,
  Medium: 0,
  Low: 0,
});

const addSeverityCount = (counts, severity) => {
  const title = mapSeverity(severity).toLowerCase().replace(/^\w/, (char) => char.toUpperCase());
  if (counts[title] !== undefined) {
    counts[title] += 1;
  }
};

const toLegacySeverityCounts = (counts) => ({
  critical: counts.Critical || 0,
  high: counts.High || 0,
  medium: counts.Medium || 0,
  low: counts.Low || 0,
});

const countSeverities = (cves) => {
  const counts = createSeverityCounts();
  cves.forEach((cve) => addSeverityCount(counts, cve.severity));
  return counts;
};

const normalizePackageName = (name = '') =>
  String(name)
    .trim()
    .replace(/^npm:/i, '')
    .replace(/^pkg:npm\//i, '')
    .replace(/^@npm\//i, '@')
    .toLowerCase();

const normalizeVersion = (version = '') => {
  const raw = String(version).trim().replace(/^npm:/i, '').replace(/^[~^<>=\s]+/, '').replace(/^v/i, '');
  const cleaned = raw.split(/\s|\|\|/)[0];
  return semver.valid(cleaned) || semver.valid(semver.coerce(cleaned)) || cleaned;
};

const normalizeDependency = (dependency) => ({
  id: dependency._id,
  name: normalizePackageName(dependency.name),
  displayName: dependency.name.trim(),
  version: normalizeVersion(dependency.version),
  rawVersion: dependency.version.trim(),
  ecosystem: ECOSYSTEM,
});

const validateDependency = (dependency) => {
  if (!dependency.name || !dependency.version) {
    throw new Error('Dependency name and version are required');
  }

  const normalized = normalizeDependency(dependency);
  if (!normalized.name || !normalized.version || !semver.valid(normalized.version)) {
    throw new Error(`Invalid npm dependency: ${dependency.name}@${dependency.version}`);
  }

  return normalized;
};

const requestWithRetry = async (request, context, maxAttempts = 3) => {
  let lastError;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const response = await request();
      logScan(`${context} succeeded`, {
        status: response.status,
        attempt,
      });
      return response;
    } catch (error) {
      lastError = error;
      const status = error.response?.status;
      const retryAfter = Number(error.response?.headers?.['retry-after']);
      const shouldRetry = status === 429 || status >= 500 || error.code === 'ECONNABORTED';

      logScanError(`${context} failed`, {
        status: status || 'NO_RESPONSE',
        attempt,
        message: error.message,
      });

      if (!shouldRetry || attempt === maxAttempts) {
        break;
      }

      const waitMs = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 1000 * attempt;
      logScan(`${context} retrying after ${waitMs}ms`);
      await sleep(waitMs);
    }
  }

  throw lastError;
};

const parseCVSS = (cve) => {
  const metrics = cve.metrics || {};
  const cvssMetric =
    metrics.cvssMetricV40?.[0] ||
    metrics.cvssMetricV31?.[0] ||
    metrics.cvssMetricV30?.[0] ||
    metrics.cvssMetricV2?.[0];

  if (!cvssMetric?.cvssData) {
    return { cvssScore: 0, severity: 'UNKNOWN' };
  }

  const { baseScore, baseSeverity } = cvssMetric.cvssData;

  return {
    cvssScore: typeof baseScore === 'number' ? baseScore : 0,
    severity: mapSeverity(baseSeverity),
  };
};

const getDescription = (cve) => {
  const english = cve.descriptions?.find((d) => d.lang === 'en');
  return english?.value || cve.descriptions?.[0]?.value || '';
};

const fetchOSV = async (dependency) => {
  const payload = {
    version: dependency.version,
    package: {
      name: dependency.name,
      ecosystem: dependency.ecosystem,
    },
  };

  logScan('Querying OSV', payload);
  const response = await requestWithRetry(
    () => axios.post(OSV_API_URL, payload, { timeout: REQUEST_TIMEOUT_MS }),
    `OSV ${dependency.name}@${dependency.version}`
  );

  const vulns = response.data?.vulns;
  if (!Array.isArray(vulns)) {
    throw new Error('OSV response validation failed: expected "vulns" array');
  }

  logScan('OSV response validated', {
    package: dependency.name,
    version: dependency.version,
    vulnerabilities: vulns.length,
  });

  return response.data;
};

const fetchNVD = async (dependency) => {
  const headers = {};
  if (process.env.NVD_API_KEY) {
    headers.apiKey = process.env.NVD_API_KEY;
  }

  const nvdKeyword = dependency.name.includes('/') ? dependency.name.split('/').pop() : dependency.name;
  const config = {
    params: {
      keywordSearch: nvdKeyword,
    },
    headers,
    timeout: REQUEST_TIMEOUT_MS,
  };

  logScan('Querying NVD fallback', {
    package: dependency.name,
    version: dependency.version,
    params: config.params,
  });

  const response = await requestWithRetry(
    () => axios.get(NVD_API_URL, config),
    `NVD ${dependency.name}@${dependency.version}`
  );

  if (!Array.isArray(response.data?.vulnerabilities)) {
    throw new Error('NVD response validation failed: expected "vulnerabilities" array');
  }

  logScan('NVD response validated', {
    package: dependency.name,
    version: dependency.version,
    totalResults: response.data.totalResults,
    vulnerabilities: response.data.vulnerabilities.length,
  });

  return response.data;
};

const getOsvSeverity = (vuln) => {
  const databaseSeverity = vuln.database_specific?.severity || vuln.ecosystem_specific?.severity;
  const mappedDatabaseSeverity = mapSeverity(databaseSeverity);
  if (mappedDatabaseSeverity !== 'UNKNOWN') {
    return mappedDatabaseSeverity;
  }

  return severityFromScore(getOsvScore(vuln));
};

const getOsvScore = (vuln) => {
  const scores = vuln.severity
    ?.map((item) => {
      const score = String(item.score || '').trim();
      return /^\d+(\.\d+)?$/.test(score) ? Number(score) : Number.NaN;
    })
    .filter((score) => Number.isFinite(score));
  return scores?.length ? Math.max(...scores) : 0;
};

const isPackageMatch = (pkg, dependency) =>
  normalizePackageName(pkg?.name) === dependency.name &&
  String(pkg?.ecosystem || '').toLowerCase() === dependency.ecosystem;

const compareVersions = (left, right) => {
  const normalizedLeft = semver.valid(left) || semver.valid(semver.coerce(left));
  const normalizedRight = semver.valid(right) || semver.valid(semver.coerce(right));

  if (!normalizedLeft || !normalizedRight) {
    return String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: 'base' });
  }

  return semver.compare(normalizedLeft, normalizedRight);
};

const eventMatchesVersion = (events, version) => {
  let introduced = '0.0.0';
  let fixed = null;
  let lastAffected = null;

  for (const event of events || []) {
    if (event.introduced !== undefined) introduced = event.introduced === '0' ? '0.0.0' : event.introduced;
    if (event.fixed !== undefined) fixed = event.fixed;
    if (event.last_affected !== undefined) lastAffected = event.last_affected;
  }

  const afterIntroduced = compareVersions(version, introduced) >= 0;
  const beforeFixed = fixed ? compareVersions(version, fixed) < 0 : true;
  const beforeLastAffected = lastAffected ? compareVersions(version, lastAffected) <= 0 : true;

  return afterIntroduced && beforeFixed && beforeLastAffected;
};

const isVersionAffectedByOSV = (vuln, dependency) => {
  const affectedPackages = vuln.affected?.filter((affected) => isPackageMatch(affected.package, dependency)) || [];

  if (affectedPackages.length === 0) {
    return false;
  }

  return affectedPackages.some((affected) => {
    if (affected.versions?.includes(dependency.version)) {
      return true;
    }

    if (affected.ranges?.length) {
      return affected.ranges.some((range) => {
        if (range.type && range.type !== 'SEMVER') return false;
        return eventMatchesVersion(range.events, dependency.version);
      });
    }

    return false;
  });
};

const parseOSVVulnerabilities = (data, dependency) => {
  const vulns = data.vulns || [];

  return vulns
    .filter((vuln) => isVersionAffectedByOSV(vuln, dependency))
    .map((vuln) => {
      const aliases = vuln.aliases || [];
      const cveId = [vuln.id, ...aliases].find((id) => /^CVE-\d{4}-\d+$/i.test(id)) || vuln.id;
      const cvssScore = getOsvScore(vuln);

      return {
        cveId,
        description: vuln.summary || vuln.details || '',
        cvssScore,
        severity: getOsvSeverity(vuln),
        dependencyName: dependency.displayName,
        dependencyVersion: dependency.version,
        ecosystem: dependency.ecosystem,
        source: 'OSV',
        aliases,
      };
    });
};

const getCpeParts = (criteria = '') => {
  const parts = criteria.split(':');
  return {
    vendor: parts[3] || '',
    product: parts[4] || '',
    version: parts[5] || '',
  };
};

const normalizeCpeToken = (token = '') => normalizePackageName(token.replace(/_/g, '-'));

const cpePackageMatches = (match, dependency) => {
  const { product } = getCpeParts(match.criteria);
  const normalizedProduct = normalizeCpeToken(product);
  const packageTail = dependency.name.split('/').pop();

  return normalizedProduct === dependency.name || normalizedProduct === packageTail;
};

const cpeVersionMatches = (match, dependency) => {
  const { version } = getCpeParts(match.criteria);
  const depVersion = dependency.version;

  if (version && version !== '*' && version !== '-' && semver.valid(semver.coerce(version))) {
    return compareVersions(depVersion, version) === 0;
  }

  if (match.versionStartIncluding && compareVersions(depVersion, match.versionStartIncluding) < 0) return false;
  if (match.versionStartExcluding && compareVersions(depVersion, match.versionStartExcluding) <= 0) return false;
  if (match.versionEndIncluding && compareVersions(depVersion, match.versionEndIncluding) > 0) return false;
  if (match.versionEndExcluding && compareVersions(depVersion, match.versionEndExcluding) >= 0) return false;

  return Boolean(
    match.versionStartIncluding ||
      match.versionStartExcluding ||
      match.versionEndIncluding ||
      match.versionEndExcluding
  );
};

const flattenCpeMatches = (nodes = []) =>
  nodes.flatMap((node) => [
    ...(node.cpeMatch || []),
    ...flattenCpeMatches(node.children || []),
  ]);

const isVersionAffectedByNVD = (cve, dependency) => {
  const matches = flattenCpeMatches(cve.configurations || []).filter((match) => match.vulnerable);
  const relevantMatches = matches.filter((match) => cpePackageMatches(match, dependency));

  if (relevantMatches.length > 0) {
    return relevantMatches.some((match) => cpeVersionMatches(match, dependency));
  }

  const description = getDescription(cve).toLowerCase();
  const mentionsPackage = description.includes(dependency.name) || description.includes(dependency.name.split('/').pop());
  const mentionsVersion = description.includes(dependency.version);

  return mentionsPackage && mentionsVersion;
};

const parseNVDVulnerabilities = (data, dependency) => {
  const vulnerabilities = data?.vulnerabilities || [];

  return vulnerabilities.filter((item) => isVersionAffectedByNVD(item.cve, dependency)).map((item) => {
    const cve = item.cve;
    const { cvssScore, severity } = parseCVSS(cve);

    return {
      cveId: cve.id,
      description: getDescription(cve),
      cvssScore,
      severity,
      dependencyName: dependency.displayName,
      dependencyVersion: dependency.version,
      ecosystem: dependency.ecosystem,
      source: 'NVD',
      aliases: [cve.id],
    };
  });
};

const dedupeVulnerabilities = (vulnerabilities) => {
  const seen = new Set();

  return vulnerabilities.filter((vuln) => {
    const key = `${vuln.dependencyName}:${vuln.dependencyVersion}:${vuln.cveId}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
};

const scanDependency = async (dependency) => {
  let osvFindings = [];

  try {
    const osvData = await fetchOSV(dependency);
    osvFindings = parseOSVVulnerabilities(osvData, dependency);
    logScan('OSV affected-version match complete', {
      package: dependency.name,
      matched: osvFindings.length,
    });
  } catch (error) {
    logScanError(`OSV lookup failed for ${dependency.name}@${dependency.version}`, error.message);
  }

  if (osvFindings.length > 0) {
    return osvFindings;
  }

  logScan('Falling back to NVD because OSV returned no matched vulnerabilities', {
    package: dependency.name,
    version: dependency.version,
  });

  const nvdData = await fetchNVD(dependency);
  const nvdFindings = parseNVDVulnerabilities(nvdData, dependency);
  logScan('NVD affected-version match complete', {
    package: dependency.name,
    matched: nvdFindings.length,
  });
  return nvdFindings;
};

const runScan = async (req, res) => {
  try {
    const { projectId } = req.params;

    const project = await Project.findById(projectId);
    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canAccessProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to scan this project' });
    }

    if (!canRunSecurityScan(req.user)) {
      return res.status(403).json({ message: 'Only admins and analysts can run vulnerability scans' });
    }

    const dependencies = await Dependency.find({ projectId: project._id });
    logScan('Starting scan', {
      projectId: project._id.toString(),
      projectName: project.name,
      dependencyCount: dependencies.length,
    });

    if (dependencies.length === 0) {
      return res.status(400).json({ message: 'No dependencies found for this project' });
    }

    const allCveRecords = [];
    const scanErrors = [];
    let scannedDependencies = 0;

    for (const dependency of dependencies) {
      try {
        const normalizedDependency = validateDependency(dependency);
        logScan('Dependency parsed', {
          input: `${dependency.name}@${dependency.version}`,
          normalized: `${normalizedDependency.name}@${normalizedDependency.version}`,
          ecosystem: normalizedDependency.ecosystem,
        });

        const findings = await scanDependency(normalizedDependency);
        scannedDependencies += 1;
        allCveRecords.push(...findings);
      } catch (error) {
        const detail = `${dependency.name}@${dependency.version}: ${error.message}`;
        scanErrors.push(detail);
        logScanError('Dependency scan failed', detail);
      }
    }

    if (scannedDependencies === 0) {
      return res.status(502).json({
        message: 'Vulnerability scan could not validate any dependency. Check API availability and dependency versions.',
        warnings: scanErrors,
      });
    }

    const dedupedRecords = dedupeVulnerabilities(allCveRecords);
    const totalCVEs = dedupedRecords.length;
    const riskScore =
      totalCVEs > 0
        ? dedupedRecords.reduce((sum, cve) => sum + cve.cvssScore, 0) / totalCVEs
        : 0;
    const severityCounts = countSeverities(dedupedRecords);

    const scan = await ScanResult.create({
      projectId: project._id,
      totalCVEs,
      riskScore: Math.round(riskScore * 100) / 100,
      severityCounts,
    });

    const cves =
      dedupedRecords.length > 0
        ? await CVERecord.insertMany(
            dedupedRecords.map((cve) => ({
              ...cve,
              scanId: scan._id,
            }))
          )
        : [];

    await createAuditLog(
      req.user.id,
      'SCAN_COMPLETED',
      `Scan completed for project ${project.name}: ${totalCVEs} CVEs found (risk score: ${scan.riskScore})`
    );

    logScan('Scan completed', {
      projectId: project._id.toString(),
      totalCVEs,
      severityCounts,
      errors: scanErrors.length,
    });

    res.status(201).json({
      scan,
      cves,
      severityCounts,
      countBySeverity: toLegacySeverityCounts(severityCounts),
      warnings: scanErrors,
    });
  } catch (error) {
    logScanError('Scan failed', error.message);
    res.status(500).json({ message: 'Scan failed', error: error.message });
  }
};

const getScanResults = async (req, res) => {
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
      return res.status(403).json({ message: 'Not authorized to view this scan' });
    }

    const cves = await CVERecord.find({ scanId: scan._id });
    const severityCounts = countSeverities(cves);

    res.status(200).json({
      scan,
      cves,
      severityCounts,
      countBySeverity: toLegacySeverityCounts(severityCounts),
    });
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch scan results', error: error.message });
  }
};

const getScanHistory = async (req, res) => {
  try {
    const { projectId } = req.params;

    const project = await Project.findById(projectId);
    if (!project) {
      return res.status(404).json({ message: 'Project not found' });
    }

    if (!canAccessProject(project, req.user)) {
      return res.status(403).json({ message: 'Not authorized to view scan history' });
    }

    const scans = await ScanResult.find({ projectId: project._id }).sort({
      scannedAt: -1,
    });

    res.status(200).json(scans);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch scan history', error: error.message });
  }
};

module.exports = { runScan, getScanResults, getScanHistory };
