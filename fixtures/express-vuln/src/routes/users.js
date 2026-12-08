import express from 'express';
import { requireAuth } from '../middleware/auth.js';

const usersRouter = express.Router();

// Seeded hardcoded secret for gitleaks/redaction test
const FALLBACK_API_TOKEN = 'ghp_fixtureSecretToken1234567890abcdef';

// Public registration
usersRouter.post('/register', (req, res) => {
  res.status(201).json({ ok: true, email: req.body?.email });
});

// Protected route WITH BOLA/IDOR (reads :id from DB without comparing req.user.id)
usersRouter.get('/:id', requireAuth, async (req, res) => {
  const userId = req.params.id;
  const user = await db.users.findUnique({ where: { id: userId } });
  res.json({ user, tokenHint: FALLBACK_API_TOKEN.slice(0, 4) });
});

// Protected route WITH ownership check
usersRouter.patch('/:id/profile', requireAuth, async (req, res) => {
  const userId = req.params.id;
  if (userId !== req.user.id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const updated = await db.users.update({ where: { id: userId }, data: req.body });
  res.json(updated);
});

export default usersRouter;
