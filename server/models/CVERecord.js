const mongoose = require('mongoose');

const cveRecordSchema = new mongoose.Schema(
  {
    scanId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'ScanResult',
      required: [true, 'Scan ID is required'],
    },
    cveId: {
      type: String,
      required: [true, 'CVE ID is required'],
      trim: true,
    },
    description: {
      type: String,
      default: '',
    },
    cvssScore: {
      type: Number,
      default: 0,
      min: 0,
      max: 10,
    },
    severity: {
      type: String,
      enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'],
      default: 'UNKNOWN',
      required: true,
    },
    dependencyName: {
      type: String,
      required: [true, 'Dependency name is required'],
      trim: true,
    },
    dependencyVersion: {
      type: String,
      default: '',
      trim: true,
    },
    ecosystem: {
      type: String,
      enum: ['npm'],
      default: 'npm',
    },
    source: {
      type: String,
      enum: ['OSV', 'NVD'],
      default: 'OSV',
    },
    aliases: {
      type: [String],
      default: [],
    },
  },
  { timestamps: false }
);

module.exports = mongoose.model('CVERecord', cveRecordSchema);
