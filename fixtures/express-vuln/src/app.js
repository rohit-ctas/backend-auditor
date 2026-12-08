import express from 'express';
import { requireAuth } from './middleware/auth.js';
import usersRouter from './routes/users.js';
import adminRouter from './routes/admin.js';

const app = express();
app.use(express.json());

// Registered BEFORE global requireAuth -> public
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// Chained app.route()
app
  .route('/api/orders')
  .get(requireAuth, (req, res) => {
    res.json({ orders: [] });
  })
  .post(requireAuth, (req, res) => {
    res.status(201).json({ created: true });
  });

// Dynamic unresolved route
const dynamicSegment = process.env.DYNAMIC_PATH || '/dynamic-hook';
app.get(dynamicSegment, (req, res) => {
  res.json({ dynamic: true });
});

// Mounted routers
app.use('/api/users', usersRouter);
app.use('/api/admin', adminRouter);

// Global auth middleware registered AFTER /health, /api/users, /api/admin -> only protects routes below!
app.use(requireAuth);

app.get('/api/me', (req, res) => {
  res.json({ user: req.user });
});

export default app;
