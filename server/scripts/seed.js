require('dotenv').config();
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const connectDB = require('../config/db');
const User = require('../models/User');
const Project = require('../models/Project');

const SEED_PASSWORD = 'Password123!';

const users = [
  { name: 'Sarah Johnson', email: 'sarah@example.com', role: 'analyst' },
  { name: 'Ali Khan', email: 'ali@example.com', role: 'developer' },
  { name: 'Emma Wilson', email: 'emma@example.com', role: 'admin' },
];

const projectTemplates = [
  {
    name: 'Project Inventory Management System',
    description: 'Tracks project ownership, lifecycle status, dependencies, and release readiness across engineering teams.',
    status: 'Active',
    techStack: ['React', 'Node.js', 'MongoDB'],
  },
  {
    name: 'Vendor Risk Review Portal',
    description: 'Centralizes third-party security reviews, evidence uploads, and remediation tasks for procurement workflows.',
    status: 'Pending',
    techStack: ['Express', 'MongoDB', 'JWT'],
  },
  {
    name: 'Cloud Asset Compliance Hub',
    description: 'Monitors cloud assets, policy drift, and compliance exceptions for regulated infrastructure environments.',
    status: 'Active',
    techStack: ['Node.js', 'AWS', 'Security'],
  },
  {
    name: 'Customer Support Analytics',
    description: 'Aggregates support metrics, incident trends, and account health signals for operations leadership.',
    status: 'Completed',
    techStack: ['React', 'Charts', 'API'],
  },
  {
    name: 'Dependency Intelligence Dashboard',
    description: 'Ranks package risk, scan history, and vulnerability exposure for application security reviews.',
    status: 'Active',
    techStack: ['OSV', 'NVD', 'npm'],
  },
];

const daysAgo = (days) => {
  const date = new Date();
  date.setDate(date.getDate() - days);
  return date;
};

const seed = async () => {
  if (!process.env.MONGODB_URI) {
    throw new Error('MONGODB_URI is required to run the seed script');
  }

  await connectDB();

  const password = await bcrypt.hash(SEED_PASSWORD, 10);
  let projectCount = 0;

  for (const userData of users) {
    const user = await User.findOneAndUpdate(
      { email: userData.email },
      {
        $set: {
          name: userData.name,
          email: userData.email,
          password,
          role: userData.role,
        },
        $setOnInsert: {
          createdAt: daysAgo(90),
        },
      },
      { new: true, upsert: true }
    );

    for (const [index, template] of projectTemplates.entries()) {
      const createdAt = daysAgo(index * 9 + users.findIndex((item) => item.email === userData.email) * 3 + 4);

      await Project.findOneAndUpdate(
        { userId: user._id, name: template.name },
        {
          $set: {
            userId: user._id,
            name: template.name,
            description: template.description,
            status: template.status,
            techStack: template.techStack,
          },
          $setOnInsert: {
            createdAt,
          },
        },
        { new: true, upsert: true }
      );
      projectCount += 1;
    }
  }

  console.log('Seed complete');
  console.log(`Users ensured: ${users.length}`);
  console.log(`Projects ensured: ${projectCount}`);
  console.log('Sample credentials:');
  users.forEach((user) => {
    console.log(`- ${user.email} / ${SEED_PASSWORD}`);
  });
};

seed()
  .catch((error) => {
    console.error('Seed failed:', error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    await mongoose.connection.close();
  });
