const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const { body, param, validationResult } = require('express-validator');
const { query } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { upload, processAvatar, deleteFile } = require('../middleware/upload');
const { uploadLimiter } = require('../middleware/security');

// ============================================
// GET own profile
// GET /api/users/me
// ============================================
router.get('/me', authenticate, async (req, res) => {
  try {
    const result = await query(
      `SELECT id, username, avatar_url, bio, is_verified, last_seen, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (result.rows.length === 0) return res.status(404).json({ error: 'User not found.' });

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error('Get profile error:', error);
    res.status(500).json({ error: 'Failed to get profile.' });
  }
});

// ============================================
// GET user profile by username (public)
// GET /api/users/:username
// ============================================
router.get('/:username',
  [param('username').trim().isLength({ min: 4, max: 32 }).matches(/^[a-zA-Z0-9_]+$/)],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid username.' });

    try {
      const result = await query(
        `SELECT id, username, avatar_url, bio, is_verified,
                CASE WHEN last_seen > NOW() - INTERVAL '5 minutes' THEN true ELSE false END as is_online,
                last_seen, created_at
         FROM users WHERE LOWER(username) = LOWER($1) AND is_banned = FALSE`,
        [req.params.username]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({ error: 'User not found.' });
      }

      const user = result.rows[0];

      // Get post count
      const postCount = await query(
        'SELECT COUNT(*) as count FROM posts WHERE user_id = $1 AND status = $2',
        [user.id, 'active']
      );

      res.json({
        user: {
          ...user,
          postCount: parseInt(postCount.rows[0].count),
        }
      });
    } catch (error) {
      console.error('Get user error:', error);
      res.status(500).json({ error: 'Failed to get user.' });
    }
  }
);

// ============================================
// UPDATE profile
// PUT /api/users/me
// ============================================
router.put('/me',
  authenticate,
  [
    body('bio').optional().isLength({ max: 500 }).withMessage('Bio max 500 characters.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: errors.array()[0].msg });

    const { bio } = req.body;

    try {
      const result = await query(
        'UPDATE users SET bio = $1 WHERE id = $2 RETURNING id, username, avatar_url, bio',
        [bio || null, req.user.id]
      );

      res.json({ user: result.rows[0], message: 'Profile updated.' });
    } catch (error) {
      console.error('Update profile error:', error);
      res.status(500).json({ error: 'Failed to update profile.' });
    }
  }
);

// ============================================
// UPLOAD AVATAR
// POST /api/users/me/avatar
// ============================================
router.post('/me/avatar',
  authenticate,
  uploadLimiter,
  upload.single('avatar'),
  async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No image provided.' });

    try {
      // Get current avatar to delete
      const current = await query('SELECT avatar_url FROM users WHERE id = $1', [req.user.id]);
      const oldAvatar = current.rows[0]?.avatar_url;

      const avatarUrl = await processAvatar(req.file.buffer, req.user.id);

      await query('UPDATE users SET avatar_url = $1 WHERE id = $2', [avatarUrl, req.user.id]);

      // Delete old avatar
      if (oldAvatar && !oldAvatar.startsWith('http')) {
        deleteFile(oldAvatar);
      }

      res.json({ avatarUrl, message: 'Avatar updated.' });
    } catch (error) {
      console.error('Avatar upload error:', error);
      res.status(500).json({ error: 'Failed to upload avatar.' });
    }
  }
);

// ============================================
// CHANGE PASSWORD
// PUT /api/users/me/password
// ============================================
router.put('/me/password',
  authenticate,
  [
    body('currentPassword').notEmpty().withMessage('Current password required.'),
    body('newPassword').isLength({ min: 6, max: 128 }).withMessage('New password must be 6-128 characters.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: errors.array()[0].msg });

    const { currentPassword, newPassword } = req.body;

    try {
      const result = await query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
      const user = result.rows[0];

      const valid = await bcrypt.compare(currentPassword, user.password_hash);
      if (!valid) return res.status(401).json({ error: 'Current password is incorrect.' });

      const newHash = await bcrypt.hash(newPassword, 12);
      await query('UPDATE users SET password_hash = $1 WHERE id = $2', [newHash, req.user.id]);

      // Invalidate all refresh tokens
      await query('DELETE FROM refresh_tokens WHERE user_id = $1', [req.user.id]);

      res.json({ message: 'Password changed. Please log in again.' });
    } catch (error) {
      console.error('Change password error:', error);
      res.status(500).json({ error: 'Failed to change password.' });
    }
  }
);

// ============================================
// Search users
// GET /api/users/search?q=username
// ============================================
router.get('/search/query', async (req, res) => {
  const { q } = req.query;
  if (!q || q.length < 2) return res.status(400).json({ error: 'Search query too short.' });

  const cleanQ = q.replace(/[^a-zA-Z0-9_]/g, '').substring(0, 32);

  try {
    const result = await query(
      `SELECT id, username, avatar_url,
              CASE WHEN last_seen > NOW() - INTERVAL '5 minutes' THEN true ELSE false END as is_online
       FROM users
       WHERE LOWER(username) LIKE LOWER($1) AND is_banned = FALSE
       ORDER BY last_seen DESC LIMIT 10`,
      [`${cleanQ}%`]
    );

    res.json({ users: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Search failed.' });
  }
});

module.exports = router;
