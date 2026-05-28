const mongoose = require('mongoose');

const scanResultSchema = new mongoose.Schema(
  {
    projectId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Project',
      required: [true, 'Project ID is required'],
    },
    totalCVEs: {
      type: Number,
      default: 0,
      min: 0,
    },
    riskScore: {
      type: Number,
      default: 0,
      min: 0,
      max: 100,
    },
    severityCounts: {
      Critical: { type: Number, default: 0, min: 0 },
      High: { type: Number, default: 0, min: 0 },
      Medium: { type: Number, default: 0, min: 0 },
      Low: { type: Number, default: 0, min: 0 },
    },
    scannedAt: {
      type: Date,
      default: Date.now,
    },
  },
  { timestamps: false }
);

module.exports = mongoose.model('ScanResult', scanResultSchema);
