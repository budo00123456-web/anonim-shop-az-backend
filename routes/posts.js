const express = require('express');
const router = express.Router();
const { body, param, query: queryValidator, validationResult } = require('express-validator');
const { query } = require('../config/database');
const { authenticate, optionalAuth } = require('../middleware/auth');
const { upload, processPostImage, deleteFile } = require('../middleware/upload');
const { uploadLimiter, generalLimiter } = require('../middleware/security');

const CATEGORIES = ['general', 'electronics', 'clothing', 'food', 'services', 'vehicles', 'property', 'other'];

// ============================================
// GET all posts (feed)
// GET /api/posts?page=1&category=electronics&search=phone
// ============================================
router.get('/', optionalAuth, async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page) || 1);
  const limit = Math.min(20, parseInt(req.query.limit) || 12);
  const offset = (page - 1) * limit;
  const category = CATEGORIES.includes(req.query.category) ? req.query.category : null;
  const search = req.query.search?.replace(/[^a-zA-Z0-9 \u0400-\u04FF]/g, '').substring(0, 100);

  try {
    let whereClause = "p.status = 'active'";
    const params = [];
    let paramIndex = 1;

    if (category) {
      whereClause += ` AND p.category = $${paramIndex++}`;
      params.push(category);
    }

    if (search && search.trim()) {
      whereClause += ` AND (p.title ILIKE $${paramIndex} OR p.description ILIKE $${paramIndex})`;
      params.push(`%${search.trim()}%`);
      paramIndex++;
    }

    const countResult = await query(
      `SELECT COUNT(*) as total FROM posts p WHERE ${whereClause}`,
      params
    );

    const result = await query(
      `SELECT p.id, p.title, p.description, p.price, p.currency, p.category,
              p.images, p.is_anonymous, p.views, p.created_at,
              CASE WHEN p.is_anonymous THEN NULL ELSE u.username END as username,
              CASE WHEN p.is_anonymous THEN NULL ELSE u.avatar_url END as user_avatar,
              CASE WHEN p.is_anonymous THEN NULL ELSE u.id END as user_id
       FROM posts p
       JOIN users u ON u.id = p.user_id
       WHERE ${whereClause}
       ORDER BY p.created_at DESC
       LIMIT $${paramIndex++} OFFSET $${paramIndex}`,
      [...params, limit, offset]
    );

    const total = parseInt(countResult.rows[0].total);

    res.json({
      posts: result.rows,
      pagination: {
        total,
        page,
        limit,
        pages: Math.ceil(total / limit),
        hasMore: offset + limit < total,
      }
    });
  } catch (error) {
    console.error('Get posts error:', error);
    res.status(500).json({ error: 'Failed to get posts.' });
  }
});

// ============================================
// GET single post
// GET /api/posts/:id
// ============================================
router.get('/:id',
  [param('id').isUUID().withMessage('Invalid post ID.')],
  optionalAuth,
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid post ID.' });

    try {
      const result = await query(
        `SELECT p.id, p.title, p.description, p.price, p.currency, p.category,
                p.images, p.is_anonymous, p.views, p.status, p.created_at, p.user_id,
                CASE WHEN p.is_anonymous THEN NULL ELSE u.username END as username,
                CASE WHEN p.is_anonymous THEN NULL ELSE u.avatar_url END as user_avatar,
                CASE WHEN p.is_anonymous THEN NULL ELSE u.id END as poster_user_id
         FROM posts p
         JOIN users u ON u.id = p.user_id
         WHERE p.id = $1 AND p.status != 'deleted'`,
        [req.params.id]
      );

      if (result.rows.length === 0) return res.status(404).json({ error: 'Post not found.' });

      const post = result.rows[0];

      // Check if requester is owner
      const isOwner = req.user && req.user.id === post.user_id;
      if (!isOwner) {
        post.user_id = undefined; // don't expose user_id to non-owners
      }

      // Increment views
      query('UPDATE posts SET views = views + 1 WHERE id = $1', [req.params.id]).catch(() => {});

      res.json({ post, isOwner });
    } catch (error) {
      console.error('Get post error:', error);
      res.status(500).json({ error: 'Failed to get post.' });
    }
  }
);

// ============================================
// CREATE post
// POST /api/posts
// ============================================
router.post('/',
  authenticate,
  uploadLimiter,
  upload.array('images', 5),
  [
    body('title').trim().isLength({ min: 3, max: 200 }).withMessage('Title must be 3-200 characters.'),
    body('description').optional().isLength({ max: 2000 }).withMessage('Description max 2000 chars.'),
    body('price').optional().isFloat({ min: 0, max: 999999 }).withMessage('Invalid price.'),
    body('currency').optional().isIn(['AZN', 'USD', 'EUR']).withMessage('Invalid currency.'),
    body('category').optional().isIn(CATEGORIES).withMessage('Invalid category.'),
    body('isAnonymous').optional().isBoolean(),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: errors.array()[0].msg });

    const { title, description, price, currency, category, isAnonymous } = req.body;

    try {
      // Process images
      const imageUrls = [];
      if (req.files && req.files.length > 0) {
        for (const file of req.files) {
          const url = await processPostImage(file.buffer);
          imageUrls.push(url);
        }
      }

      const result = await query(
        `INSERT INTO posts (user_id, title, description, price, currency, category, images, is_anonymous)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, title, description, price, currency, category, images, is_anonymous, created_at`,
        [
          req.user.id, title, description || null,
          price ? parseFloat(price) : null,
          currency || 'AZN',
          category || 'general',
          imageUrls,
          isAnonymous !== 'false' && isAnonymous !== false,
        ]
      );

      res.status(201).json({ post: result.rows[0], message: 'Post created.' });
    } catch (error) {
      console.error('Create post error:', error);
      res.status(500).json({ error: 'Failed to create post.' });
    }
  }
);

// ============================================
// UPDATE post
// PUT /api/posts/:id
// ============================================
router.put('/:id',
  authenticate,
  [
    param('id').isUUID(),
    body('title').optional().trim().isLength({ min: 3, max: 200 }),
    body('description').optional().isLength({ max: 2000 }),
    body('price').optional().isFloat({ min: 0, max: 999999 }),
    body('status').optional().isIn(['active', 'sold', 'hidden']),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: errors.array()[0].msg });

    try {
      const existing = await query(
        'SELECT user_id FROM posts WHERE id = $1 AND status != $2',
        [req.params.id, 'deleted']
      );

      if (existing.rows.length === 0) return res.status(404).json({ error: 'Post not found.' });
      if (existing.rows[0].user_id !== req.user.id) return res.status(403).json({ error: 'Not authorized.' });

      const { title, description, price, status } = req.body;

      const result = await query(
        `UPDATE posts SET
          title = COALESCE($1, title),
          description = COALESCE($2, description),
          price = COALESCE($3, price),
          status = COALESCE($4, status)
         WHERE id = $5
         RETURNING id, title, description, price, currency, category, status, images`,
        [title || null, description || null, price ? parseFloat(price) : null, status || null, req.params.id]
      );

      res.json({ post: result.rows[0], message: 'Post updated.' });
    } catch (error) {
      console.error('Update post error:', error);
      res.status(500).json({ error: 'Failed to update post.' });
    }
  }
);

// ============================================
// DELETE post
// DELETE /api/posts/:id
// ============================================
router.delete('/:id',
  authenticate,
  [param('id').isUUID()],
  async (req, res) => {
    try {
      const existing = await query(
        'SELECT user_id, images FROM posts WHERE id = $1',
        [req.params.id]
      );

      if (existing.rows.length === 0) return res.status(404).json({ error: 'Post not found.' });
      if (existing.rows[0].user_id !== req.user.id) return res.status(403).json({ error: 'Not authorized.' });

      // Soft delete
      await query('UPDATE posts SET status = $1 WHERE id = $2', ['deleted', req.params.id]);

      // Delete images
      const images = existing.rows[0].images || [];
      images.forEach(img => deleteFile(img));

      res.json({ message: 'Post deleted.' });
    } catch (error) {
      console.error('Delete post error:', error);
      res.status(500).json({ error: 'Failed to delete post.' });
    }
  }
);

// ============================================
// GET user's own posts
// GET /api/posts/user/my
// ============================================
router.get('/user/my', authenticate, async (req, res) => {
  try {
    const result = await query(
      `SELECT id, title, price, currency, category, images, status, views, is_anonymous, created_at
       FROM posts WHERE user_id = $1 AND status != 'deleted'
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ posts: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get posts.' });
  }
});

// ============================================
// GET user posts by username
// GET /api/posts/user/:username
// ============================================
router.get('/user/:username', async (req, res) => {
  const username = req.params.username.replace(/[^a-zA-Z0-9_]/g, '').substring(0, 32);

  try {
    const userResult = await query(
      'SELECT id FROM users WHERE LOWER(username) = LOWER($1) AND is_banned = FALSE',
      [username]
    );

    if (userResult.rows.length === 0) return res.status(404).json({ error: 'User not found.' });

    const result = await query(
      `SELECT id, title, price, currency, category, images, views, created_at
       FROM posts WHERE user_id = $1 AND status = 'active' AND is_anonymous = FALSE
       ORDER BY created_at DESC LIMIT 20`,
      [userResult.rows[0].id]
    );

    res.json({ posts: result.rows });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get posts.' });
  }
});

module.exports = router;
