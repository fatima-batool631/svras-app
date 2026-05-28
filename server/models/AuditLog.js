const mongoose = require('mongoose');

const DELETE_BLOCKED_MESSAGE = 'Delete operations are not allowed on AuditLog';

const auditLogSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'User ID is required'],
    },
    action: {
      type: String,
      required: [true, 'Action is required'],
      trim: true,
    },
    details: {
      type: String,
      default: '',
    },
    timestamp: {
      type: Date,
      default: Date.now,
    },
  },
  { timestamps: false }
);

const blockDelete = function (next) {
  next(new Error(DELETE_BLOCKED_MESSAGE));
};

auditLogSchema.pre('deleteOne', { document: true, query: false }, blockDelete);
auditLogSchema.pre('deleteOne', { document: false, query: true }, blockDelete);
auditLogSchema.pre('deleteMany', blockDelete);
auditLogSchema.pre('findOneAndDelete', blockDelete);
auditLogSchema.pre('findOneAndRemove', blockDelete);

module.exports = mongoose.model('AuditLog', auditLogSchema);
