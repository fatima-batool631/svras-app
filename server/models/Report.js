const mongoose = require('mongoose');

const reportSchema = new mongoose.Schema(
  {
    scanId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'ScanResult',
      required: [true, 'Scan ID is required'],
    },
    generatedAt: {
      type: Date,
      default: Date.now,
    },
    filePath: {
      type: String,
      required: [true, 'File path is required'],
      trim: true,
    },
  },
  { timestamps: false }
);

module.exports = mongoose.model('Report', reportSchema);
