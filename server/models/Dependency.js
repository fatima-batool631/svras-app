const mongoose = require('mongoose');

const dependencySchema = new mongoose.Schema(
  {
    projectId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Project',
      required: [true, 'Project ID is required'],
    },
    name: {
      type: String,
      required: [true, 'Dependency name is required'],
      trim: true,
    },
    version: {
      type: String,
      required: [true, 'Version is required'],
      trim: true,
    },
  },
  { timestamps: false }
);

module.exports = mongoose.model('Dependency', dependencySchema);
