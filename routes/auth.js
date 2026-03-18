const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { body, validationResult } = require('express-validator');
const { query } = require('../config/database');
const { authLimiter, noCache } = require('../middleware/security');
const { authenticate } = require('../middleware/auth');

// ============================================
// Token generators
// ============================================
const generateAccessToken = (userId) => {
  return jwt.sign(
    { userId, lastSeenUpdate: Date.now() },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRE || '15m' }
  );
};

const generateRefreshToken = () => {
  return crypto.randomBytes(64).toString('hex');
};

// ============================================
// REGISTER
// POST /api/auth/register
// ============================================
router.post('/register',
  authLimiter,
  noCache,
  [
    body('username')
      .trim()
      .isLength({ min: 4, max: 32 })
      .withMessage('Username must be 4-32 characters.')
      .matches(/^[a-zA-Z0-9_]+$/)
      .withMessage('Username can only contain letters, numbers, and underscores.'),
    body('password')
      .isLength({ min: 6, max: 128 })
      .withMessage('Password must be 6-128 characters.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ error: errors.array()[0].msg });
    }

    const { username, password } = req.body;

    try {
      // Check if username taken
      const existing = await query(
        'SELECT id FROM users WHERE LOWER(username) = LOWER($1)',
        [username]
      );

      if (existing.rows.length > 0) {
        return res.status(409).json({ error: 'Username already taken.' });
      }

      // Hash password
      const passwordHash = await bcrypt.hash(password, 12);

      // Create user
      const result = await query(
        'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username, created_at',
        [username, passwordHash]
      );

      const user = result.rows[0];

      // Generate tokens
      const accessToken = generateAccessToken(user.id);
      const refreshToken = generateRefreshToken();
      const refreshHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

      await query(
        `INSERT INTO refresh_tokens (user_id, token_hash, expires_at, ip_address, user_agent)
         VALUES ($1, $2, NOW() + INTERVAL '7 days', $3, $4)`,
        [user.id, refreshHash, req.ip, req.headers['user-agent']?.substring(0, 200)]
      );

      res.status(201).json({
        message: 'Account created successfully.',
        user: {
          id: user.id,
          username: user.username,
        },
        accessToken,
        refreshToken,
      });
    } catch (error) {
      console.error('Register error:', error);
      res.status(500).json({ error: 'Registration failed. Please try again.' });
    }
  }
);

// ============================================
// LOGIN
// POST /api/auth/login
// ============================================
router.post('/login',
  authLimiter,
  noCache,
  [
    body('username').trim().notEmpty().withMessage('Username required.'),
    body('password').notEmpty().withMessage('Password required.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ error: errors.array()[0].msg });
    }

    const { username, password } = req.body;

    try {
      const result = await query(
        `SELECT id, username, password_hash, avatar_url, is_banned, login_attempts, locked_until
         FROM users WHERE LOWER(username) = LOWER($1)`,
        [username]
      );

      if (result.rows.length === 0) {
        // Timing-safe: still do bcrypt work to prevent user enumeration
        await bcrypt.compare(password, '$2a$12$invalidhashtopreventtimingattacks1234567890');
        return res.status(401).json({ error: 'Invalid username or password.' });
      }

      const user = result.rows[0];

      // Check if banned
      if (user.is_banned) {
        return res.status(403).json({ error: 'Account suspended.' });
      }

      // Check if locked
      if (user.locked_until && new Date(user.locked_until) > new Date()) {
        const waitMinutes = Math.ceil((new Date(user.locked_until) - new Date()) / 60000);
        return res.status(429).json({ error: `Account locked. Try again in ${waitMinutes} minutes.` });
      }

      // Verify password
      const passwordValid = await bcrypt.compare(password, user.password_hash);

      if (!passwordValid) {
        const attempts = user.login_attempts + 1;
        let lockUntil = null;

        if (attempts >= 5) {
          lockUntil = new Date(Date.now() + 15 * 60 * 1000);
          await query(
            'UPDATE users SET login_attempts = $1, locked_until = $2 WHERE id = $3',
            [attempts, lockUntil, user.id]
          );
          return res.status(429).json({ error: 'Too many failed attempts. Account locked for 15 minutes.' });
        }

        await query(
          'UPDATE users SET login_attempts = $1 WHERE id = $2',
          [attempts, user.id]
        );

        return res.status(401).json({ error: 'Invalid username or password.' });
      }

      // Reset login attempts
      await query(
        'UPDATE users SET login_attempts = 0, locked_until = NULL, last_seen = NOW() WHERE id = $1',
        [user.id]
      );

      // Generate tokens
      const accessToken = generateAccessToken(user.id);
      const refreshToken = generateRefreshToken();
      const refreshHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

      // Invalidate old refresh tokens (keep max 5 devices)
      await query(
        `DELETE FROM refresh_tokens WHERE user_id = $1 AND id NOT IN (
           SELECT id FROM refresh_tokens WHERE user_id = $1 ORDER BY created_at DESC LIMIT 4
         )`,
        [user.id]
      );

      await query(
        `INSERT INTO refresh_tokens (user_id, token_hash, expires_at, ip_address, user_agent)
         VALUES ($1, $2, NOW() + INTERVAL '7 days', $3, $4)`,
        [user.id, refreshHash, req.ip, req.headers['user-agent']?.substring(0, 200)]
      );

      res.json({
        message: 'Login successful.',
        user: {
          id: user.id,
          username: user.username,
          avatarUrl: user.avatar_url,
        },
        accessToken,
        refreshToken,
      });
    } catch (error) {
      console.error('Login error:', error);
      res.status(500).json({ error: 'Login failed. Please try again.' });
    }
  }
);

// ============================================
// REFRESH TOKEN
// POST /api/auth/refresh
// ============================================
router.post('/refresh', noCache, async (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(401).json({ error: 'Refresh token required.' });
  }

  try {
    const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

    const result = await query(
      `SELECT rt.user_id, u.username, u.avatar_url, u.is_banned
       FROM refresh_tokens rt
       JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1 AND rt.expires_at > NOW()`,
      [tokenHash]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid or expired refresh token.' });
    }

    const { user_id, username, avatar_url, is_banned } = result.rows[0];

    if (is_banned) {
      return res.status(403).json({ error: 'Account suspended.' });
    }

    const newAccessToken = generateAccessToken(user_id);
    const newRefreshToken = generateRefreshToken();
    const newRefreshHash = crypto.createHash('sha256').update(newRefreshToken).digest('hex');

    // Rotate refresh token
    await query('DELETE FROM refresh_tokens WHERE token_hash = $1', [tokenHash]);
    await query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at, ip_address, user_agent)
       VALUES ($1, $2, NOW() + INTERVAL '7 days', $3, $4)`,
      [user_id, newRefreshHash, req.ip, req.headers['user-agent']?.substring(0, 200)]
    );

    res.json({
      user: { id: user_id, username, avatarUrl: avatar_url },
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
    });
  } catch (error) {
    console.error('Refresh error:', error);
    res.status(500).json({ error: 'Token refresh failed.' });
  }
});

// ============================================
// LOGOUT
// POST /api/auth/logout
// ============================================
router.post('/logout', authenticate, noCache, async (req, res) => {
  const { refreshToken } = req.body;

  try {
    if (refreshToken) {
      const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');
      await query('DELETE FROM refresh_tokens WHERE token_hash = $1 AND user_id = $2', [tokenHash, req.user.id]);
    }
    res.json({ message: 'Logged out successfully.' });
  } catch (error) {
    res.status(500).json({ error: 'Logout failed.' });
  }
});

module.exports = router;
