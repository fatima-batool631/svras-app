const AuditLog = require('../models/AuditLog');

const getAllLogs = async (req, res) => {
  try {
    const logs = await AuditLog.find()
      .populate('userId', 'name email role')
      .sort({ timestamp: -1 });

    res.status(200).json(logs);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch audit logs', error: error.message });
  }
};

const getLogsByUser = async (req, res) => {
  try {
    const { userId } = req.params;

    const logs = await AuditLog.find({ userId })
      .populate('userId', 'name email role')
      .sort({ timestamp: -1 });

    res.status(200).json(logs);
  } catch (error) {
    res.status(500).json({ message: 'Failed to fetch user audit logs', error: error.message });
  }
};

module.exports = { getAllLogs, getLogsByUser };
